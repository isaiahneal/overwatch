package postgres

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/adapters"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV12SuricataAdapterMetadataPersistsDNSAndJA4(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}

	parse := func(name string) contracts.Event {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "fixtures", "suricata", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		event, err := adapters.ParseSuricataEVE(raw, adapters.Options{SensorID: "sensor-suricata-storage", Version: "8.0"})
		if err != nil {
			t.Fatalf("parse %s fixture: %v", name, err)
		}
		return event
	}

	dns := parse("dns")
	dnsResult, err := store.Ingest(ctx, dns)
	if err != nil {
		t.Fatalf("ingest Suricata DNS: %v", err)
	}
	if dnsResult.AssetID == "" {
		t.Fatal("Suricata DNS response did not resolve the client asset")
	}
	var queryName, queryType, responseCode string
	if err := store.Pool().QueryRow(ctx, `SELECT query_name,query_type,response_code FROM dns_observations WHERE event_id=$1`, dns.EventID).Scan(&queryName, &queryType, &responseCode); err != nil {
		t.Fatalf("read persisted DNS observation: %v", err)
	}
	if queryName != "updates.example.test" || queryType != "A" || responseCode != "NOERROR" {
		t.Fatalf("persisted DNS observation=%q %q %q", queryName, queryType, responseCode)
	}
	var resolutionDomain, resolutionAddress string
	if err := store.Pool().QueryRow(ctx, `SELECT domain,host(address) FROM domain_resolutions WHERE sensor_id=$1`, dns.SensorID).Scan(&resolutionDomain, &resolutionAddress); err != nil {
		t.Fatalf("read persisted DNS resolution: %v", err)
	}
	if resolutionDomain != "updates.example.test" || resolutionAddress != "203.0.113.20" {
		t.Fatalf("persisted DNS resolution=%q %q", resolutionDomain, resolutionAddress)
	}
	var clientIP string
	var ttl int
	if err := store.Pool().QueryRow(ctx, `SELECT host(client_ip),ttl_seconds FROM domain_attribution_evidence WHERE event_id=$1 AND attribution_source='client-scoped-dns'`, dns.EventID).Scan(&clientIP, &ttl); err != nil {
		t.Fatalf("read persisted DNS attribution: %v", err)
	}
	if clientIP != dns.Source.IP || ttl != 300 {
		t.Fatalf("DNS attribution client=%q ttl=%d", clientIP, ttl)
	}

	// Native aggregation emits the same bounded protocol facts in both flow
	// directions. Storage must use its preserved initiator, not the responder
	// that happens to be the source of this directional event.
	reverseDNS := dns
	reverseDNS.EventID = "evt-suricata-storage-reverse-dns"
	reverseDNS.IdempotencyKey = "sensor-suricata-storage:reverse-dns"
	reverseDNS.Source, reverseDNS.Destination = reverseDNS.Destination, reverseDNS.Source
	reverseDNS.Metadata = make(map[string]any, len(dns.Metadata)+3)
	for key, value := range dns.Metadata {
		reverseDNS.Metadata[key] = value
	}
	reverseDNS.Metadata["flow_initiator_ip"] = dns.Source.IP
	reverseDNS.Metadata["flow_initiator_port"] = int(dns.Source.Port)
	reverseDNS.Metadata["flow_initiator_inferred"] = false
	reverseResult, err := store.Ingest(ctx, reverseDNS)
	if err != nil {
		t.Fatalf("ingest reverse aggregate DNS: %v", err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT host(client_ip) FROM domain_attribution_evidence WHERE event_id=$1 AND attribution_source='client-scoped-dns'`, reverseDNS.EventID).Scan(&clientIP); err != nil {
		t.Fatalf("read reverse aggregate DNS attribution: %v", err)
	}
	if clientIP != dns.Source.IP {
		t.Fatalf("reverse aggregate DNS attributed to %q want initiator %q", clientIP, dns.Source.IP)
	}
	if reverseResult.AssetID != dnsResult.AssetID {
		t.Fatalf("reverse aggregate asset=%q want reliable client asset %q", reverseResult.AssetID, dnsResult.AssetID)
	}
	var reverseEvidenceAsset string
	if err := store.Pool().QueryRow(ctx, `SELECT COALESCE(asset_id,'') FROM domain_attribution_evidence WHERE event_id=$1 AND attribution_source='client-scoped-dns'`, reverseDNS.EventID).Scan(&reverseEvidenceAsset); err != nil {
		t.Fatalf("read reverse aggregate DNS evidence asset: %v", err)
	}
	if reverseEvidenceAsset != dnsResult.AssetID {
		t.Fatalf("reverse DNS evidence asset=%q want %q", reverseEvidenceAsset, dnsResult.AssetID)
	}

	laterClientFlow := dns
	laterClientFlow.EventID = "evt-suricata-storage-client-flow"
	laterClientFlow.IdempotencyKey = "sensor-suricata-storage:client-flow"
	laterClientFlow.ObservedAt = dns.ObservedAt.Add(time.Minute)
	laterClientFlow.Transport = "tcp"
	laterClientFlow.Source = dns.Source
	laterClientFlow.Destination = contracts.Endpoint{IP: "203.0.113.20", Port: 443}
	laterClientFlow.Direction = "outbound"
	laterClientFlow.CommunityID = ""
	laterClientFlow.Metadata = map[string]any{}
	laterResult, err := store.Ingest(ctx, laterClientFlow)
	if err != nil {
		t.Fatalf("ingest later client flow: %v", err)
	}
	if laterResult.AssetID != dnsResult.AssetID {
		t.Fatalf("later client flow asset=%q want DNS client asset %q", laterResult.AssetID, dnsResult.AssetID)
	}
	var copiedDomain, copiedAsset string
	if err := store.Pool().QueryRow(ctx, `SELECT normalized_domain,COALESCE(asset_id,'') FROM domain_attribution_evidence WHERE event_id=$1 AND selected`, laterClientFlow.EventID).Scan(&copiedDomain, &copiedAsset); err != nil {
		t.Fatalf("read later flow DNS attribution: %v", err)
	}
	if copiedDomain != "updates.example.test" || copiedAsset != dnsResult.AssetID {
		t.Fatalf("later flow attribution domain=%q asset=%q", copiedDomain, copiedAsset)
	}

	for _, name := range []string{"tls", "quic"} {
		event := parse(name)
		if _, err := store.Ingest(ctx, event); err != nil {
			t.Fatalf("ingest Suricata %s: %v", name, err)
		}
		var domain string
		if err := store.Pool().QueryRow(ctx, `SELECT destination_domain FROM ja4_observations WHERE sensor_id=$1 AND ja4=$2`, event.SensorID, event.JA4).Scan(&domain); err != nil {
			t.Fatalf("read %s JA4 attribution: %v", name, err)
		}
		wantDomain := "updates.example.test"
		if name == "quic" {
			wantDomain = "media.example.test"
		}
		if domain != wantDomain {
			t.Fatalf("%s JA4 destination domain=%q want %q", name, domain, wantDomain)
		}
	}

	var evidenceCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM suricata_evidence WHERE sensor_id=$1`, dns.SensorID).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount != 4 {
		t.Fatalf("Suricata evidence rows=%d want 4", evidenceCount)
	}
}
