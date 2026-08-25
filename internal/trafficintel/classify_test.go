package trafficintel

import "testing"

func TestClassifyUsesNarrowDomainMatches(t *testing.T) {
	classified := Classify(Context{Protocol: "tcp", Port: 443, DestinationIP: "203.0.113.20", Domains: []string{"ads.example.doubleclick.net"}})
	if len(classified) != 1 || classified[0].Category != "advertising" || classified[0].Service != "Google Ads" {
		t.Fatalf("classification=%#v", classified)
	}
	if broad := Classify(Context{Protocol: "tcp", Port: 443, Domains: []string{"www.google.com", "www.apple.com"}}); len(broad) != 0 {
		t.Fatalf("broad product domains were classified: %#v", broad)
	}
}

func TestClassifyDistinguishesIMessageFromSharedAPNs(t *testing.T) {
	imessage := Classify(Context{Protocol: "tcp", Port: 443, Domains: []string{"identity.ess.apple.com"}})
	if len(imessage) != 1 || imessage[0].Service != "iMessage" || imessage[0].Confidence < 0.9 {
		t.Fatalf("iMessage classification=%#v", imessage)
	}
	apns := Classify(Context{Protocol: "tcp", Port: 5223, DestinationIP: "17.188.20.15"})
	if len(apns) != 1 || apns[0].Service != "Apple Push Notifications" || apns[0].Confidence >= 0.9 {
		t.Fatalf("APNs classification=%#v", apns)
	}
}

func TestClassifyRejectsOpaqueHTTPSAndUnrelatedPortReuse(t *testing.T) {
	if classified := Classify(Context{Protocol: "tcp", Port: 443, DestinationIP: "203.0.113.20"}); len(classified) != 0 {
		t.Fatalf("opaque HTTPS was classified: %#v", classified)
	}
	if classified := Classify(Context{Protocol: "tcp", Port: 5223, DestinationIP: "203.0.113.20"}); len(classified) != 0 {
		t.Fatalf("non-Apple 5223 traffic was classified: %#v", classified)
	}
}
