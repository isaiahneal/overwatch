package postgres

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestPeriodicitySeparatesBeaconCadenceFromIrregularTraffic(t *testing.T) {
	start := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	regular := []time.Time{start, start.Add(60 * time.Second), start.Add(121 * time.Second), start.Add(180 * time.Second), start.Add(240 * time.Second)}
	mean, jitter := periodicity(regular)
	if math.Abs(mean.Seconds()-60) > 1 || jitter > 0.02 {
		t.Fatalf("regular mean=%s jitter=%f", mean, jitter)
	}
	irregular := []time.Time{start, start.Add(10 * time.Second), start.Add(4 * time.Minute), start.Add(4*time.Minute + 12*time.Second), start.Add(20 * time.Minute)}
	_, irregularJitter := periodicity(irregular)
	if irregularJitter < 0.5 {
		t.Fatalf("irregular jitter=%f", irregularJitter)
	}
}

func TestNetworkRolesTreatsExplicitGlobalIPv6DirectionAsOutbound(t *testing.T) {
	event := contracts.Event{
		Direction:   "outbound",
		Source:      contracts.Endpoint{IP: "2001:db8::10", Port: 52000},
		Destination: contracts.Endpoint{IP: "2606:4700:4700::1111", Port: 443},
	}
	initiator, responder, outbound := networkRoles(event)
	if !outbound || initiator.IP != event.Source.IP || responder.IP != event.Destination.IP {
		t.Fatalf("roles initiator=%s responder=%s outbound=%t", initiator.IP, responder.IP, outbound)
	}
}

func TestDNSTunnelHeuristicRequiresLengthAndEntropy(t *testing.T) {
	if dnsTunnelLike("api.github.com") {
		t.Fatal("ordinary domain flagged")
	}
	suspicious := "j2kf9q0w8e7r6t5y4u3i2o1pasdfghjklzxcvbnm9876543210.example.test"
	if !dnsTunnelLike(suspicious) {
		t.Fatalf("encoded-looking domain was not flagged; entropy=%f", shannonEntropy(suspicious))
	}
	if normalizeDomain("sha256:deadbeef") != "" {
		t.Fatal("redacted domain must not become display attribution")
	}
}

func TestRawAdvertisingIdentifiersAreRejectedAtStorageBoundary(t *testing.T) {
	if !rawAdvertisingIdentifierPresent(map[string]any{"idfa": "00000000-0000-0000-0000-000000000000"}) {
		t.Fatal("raw IDFA was not recognized")
	}
	if rawAdvertisingIdentifierPresent(map[string]any{"advertising_id_hashes": []any{map[string]any{"kind": "idfa", "hash": "sha256:abc"}}}) {
		t.Fatal("hashed identifier envelope was treated as a raw identifier")
	}
	if !validAdvertisingIdentifier("gaid", "sha256:"+strings.Repeat("a", 64)) {
		t.Fatal("valid advertising identifier hash was rejected")
	}
}
