package trafficintel

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Context struct {
	Protocol      string
	DestinationIP string
	Port          uint16
	Domains       []string
	Local         bool
}

type domainRule struct {
	suffix, category, service, provider, basis string
	confidence                                 float64
}

// These are deliberately narrow infrastructure matches. Broad domains such as
// google.com, facebook.com, apple.com, and icloud.com are excluded because they
// cannot distinguish advertising or messaging from unrelated product traffic.
var domainRules = []domainRule{
	{"ess.apple.com", "messaging", "iMessage", "Apple", "Observed Apple ESS service domain used by Messages identity or delivery infrastructure", 0.94},
	{"push.apple.com", "messaging", "Apple Push Notifications", "Apple", "Observed APNs domain; APNs carries iMessage and other application notifications", 0.84},
	{"whatsapp.net", "messaging", "WhatsApp", "Meta", "Observed WhatsApp service domain", 0.93},
	{"signal.org", "messaging", "Signal", "Signal", "Observed Signal service domain", 0.93},
	{"whispersystems.org", "messaging", "Signal", "Signal", "Observed Signal service infrastructure domain", 0.91},
	{"telegram.org", "messaging", "Telegram", "Telegram", "Observed Telegram service domain", 0.91},

	{"doubleclick.net", "advertising", "Google Ads", "Google", "Observed domain dedicated to advertising delivery or measurement", 0.96},
	{"googlesyndication.com", "advertising", "Google Ads", "Google", "Observed domain dedicated to advertising delivery", 0.96},
	{"googleadservices.com", "advertising", "Google Ads", "Google", "Observed domain dedicated to advertising conversion or delivery", 0.96},
	{"googletagservices.com", "advertising", "Google Ads", "Google", "Observed domain dedicated to advertising tags", 0.94},
	{"amazon-adsystem.com", "advertising", "Amazon Ads", "Amazon", "Observed domain dedicated to advertising delivery or measurement", 0.96},
	{"adsrvr.org", "advertising", "The Trade Desk", "The Trade Desk", "Observed programmatic advertising infrastructure domain", 0.96},
	{"rubiconproject.com", "advertising", "Magnite", "Magnite", "Observed programmatic advertising infrastructure domain", 0.95},
	{"pubmatic.com", "advertising", "PubMatic", "PubMatic", "Observed programmatic advertising infrastructure domain", 0.95},
	{"openx.net", "advertising", "OpenX", "OpenX", "Observed programmatic advertising infrastructure domain", 0.95},
	{"criteo.com", "advertising", "Criteo", "Criteo", "Observed advertising infrastructure domain", 0.94},
	{"criteo.net", "advertising", "Criteo", "Criteo", "Observed advertising infrastructure domain", 0.94},

	{"app-measurement.com", "analytics", "Google Analytics for Firebase", "Google", "Observed mobile application measurement domain", 0.95},
	{"google-analytics.com", "analytics", "Google Analytics", "Google", "Observed analytics collection domain", 0.95},
	{"scorecardresearch.com", "analytics", "Comscore", "Comscore", "Observed audience measurement domain", 0.94},
	{"segment.io", "analytics", "Twilio Segment", "Twilio", "Observed analytics collection domain", 0.9},
	{"mixpanel.com", "analytics", "Mixpanel", "Mixpanel", "Observed product analytics domain", 0.9},

	{"appsflyer.com", "attribution", "AppsFlyer", "AppsFlyer", "Observed mobile advertising attribution domain", 0.95},
	{"adjust.com", "attribution", "Adjust", "AppLovin", "Observed mobile advertising attribution domain", 0.94},
	{"branch.io", "attribution", "Branch", "Branch", "Observed mobile linking or advertising attribution domain", 0.9},
	{"singular.net", "attribution", "Singular", "Singular", "Observed mobile advertising attribution domain", 0.94},
	{"kochava.com", "attribution", "Kochava", "Kochava", "Observed mobile advertising attribution domain", 0.94},
}

var applePushPrefixes = mustPrefixes(
	"17.0.0.0/8",
	"2403:300::/32",
	"2620:149::/32",
	"2a01:b740::/32",
)

func Classify(context Context) []contracts.TrafficClassification {
	classifications := make([]contracts.TrafficClassification, 0, 2)
	seen := map[string]bool{}
	for _, rawDomain := range context.Domains {
		domain := normalizeDomain(rawDomain)
		if domain == "" {
			continue
		}
		for _, rule := range domainRules {
			if !matchesSuffix(domain, rule.suffix) {
				continue
			}
			key := rule.category + "\x00" + rule.service
			if seen[key] {
				continue
			}
			seen[key] = true
			classifications = append(classifications, contracts.TrafficClassification{
				Category: rule.category, Service: rule.service, Provider: rule.provider,
				Domain: domain, Confidence: rule.confidence, Basis: rule.basis,
			})
		}
	}

	protocol := strings.ToLower(strings.TrimSpace(context.Protocol))
	if protocol == "tcp" && context.Port == 5223 && addressInPrefixes(context.DestinationIP, applePushPrefixes) && !seen["messaging\x00Apple Push Notifications"] {
		classifications = append(classifications, contracts.TrafficClassification{
			Category: "messaging", Service: "Apple Push Notifications", Provider: "Apple", Confidence: 0.72,
			Basis: "TCP 5223 to an Apple network; APNs carries iMessage and other application notifications",
		})
	}
	if protocol == "tcp" && context.Port == 5297 && context.Local && !seen["messaging\x00Messages local service"] {
		classifications = append(classifications, contracts.TrafficClassification{
			Category: "messaging", Service: "Possible Messages local service", Provider: "Apple", Confidence: 0.58,
			Basis: "Local TCP 5297 is documented for Messages, but a port-only match is not application proof",
		})
	}

	sort.SliceStable(classifications, func(i, j int) bool {
		if classifications[i].Confidence == classifications[j].Confidence {
			return classifications[i].Service < classifications[j].Service
		}
		return classifications[i].Confidence > classifications[j].Confidence
	})
	return classifications
}

func matchesSuffix(domain, suffix string) bool {
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func normalizeDomain(value string) string {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || strings.HasPrefix(value, "sha256:") {
		return ""
	}
	return value
}

func mustPrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}

func addressInPrefixes(raw string, prefixes []netip.Prefix) bool {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
