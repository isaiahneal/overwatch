package capture

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestDecodeTCPMetadataWithoutPayload(t *testing.T) {
	ethernet := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ipv4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{192, 168, 1, 10}, DstIP: []byte{1, 1, 1, 1}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 51000, DstPort: 443, SYN: true}
	if err := tcp.SetNetworkLayerForChecksum(ipv4); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ipv4, tcp, gopacket.Payload([]byte("must-not-be-retained"))); err != nil {
		t.Fatal(err)
	}
	event, ok := Decode(buffer.Bytes(), time.Unix(1, 0), DecodeOptions{SensorID: "sensor", Interface: "en0"})
	if !ok || event.Transport != "tcp" || event.Direction != "outbound" || event.Bytes != uint64(len(buffer.Bytes())) {
		t.Fatalf("unexpected event: %+v", event)
	}
	if _, exists := event.Metadata["payload"]; exists {
		t.Fatal("payload retained")
	}
}

func TestDecodeTLSClientHelloRetainsOnlyRedactableServerName(t *testing.T) {
	clientHello := tlsClientHelloFixture("identity.ess.apple.com")
	ethernet := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ipv4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{192, 168, 1, 10}, DstIP: []byte{17, 188, 20, 15}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 51000, DstPort: 443, ACK: true, PSH: true}
	if err := tcp.SetNetworkLayerForChecksum(ipv4); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ipv4, tcp, gopacket.Payload(clientHello)); err != nil {
		t.Fatal(err)
	}
	event, ok := Decode(buffer.Bytes(), time.Unix(1, 0), DecodeOptions{SensorID: "sensor", Interface: "en0"})
	if !ok || event.Metadata["tls_server_name"] != "identity.ess.apple.com" || event.Metadata["application_protocol"] != "tls" {
		t.Fatalf("TLS metadata=%#v", event.Metadata)
	}
	redacted, ok := Decode(buffer.Bytes(), time.Unix(1, 0), DecodeOptions{SensorID: "sensor", Interface: "en0", RedactDomains: true})
	if !ok || !strings.HasPrefix(redacted.Metadata["tls_server_name"].(string), "sha256:") {
		t.Fatalf("redacted TLS metadata=%#v", redacted.Metadata)
	}
	if _, retained := event.Metadata["payload"]; retained {
		t.Fatal("TLS payload retained")
	}
}

func tlsClientHelloFixture(serverName string) []byte {
	name := []byte(serverName)
	serverNameData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	serverNameData = append(serverNameData, name...)
	serverNameExtension := []byte{0, 0, byte(len(serverNameData) >> 8), byte(len(serverNameData))}
	serverNameExtension = append(serverNameExtension, serverNameData...)
	extensions := []byte{byte(len(serverNameExtension) >> 8), byte(len(serverNameExtension))}
	extensions = append(extensions, serverNameExtension...)
	body := make([]byte, 0, 64+len(name))
	body = append(body, 3, 3)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session ID length
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0) // compression methods
	body = append(body, extensions...)
	handshake := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func TestSyntheticDiscoveryFixture(t *testing.T) {
	var protocols = map[string]int{}
	stats, err := ReplayPCAP(filepath.Join("..", "..", "fixtures", "pcaps", "overwatch-discovery.pcap"), DecodeOptions{SensorID: "sensor-fixture", Interface: "fixture0", IncludeDNS: true}, func(event contracts.Event) error {
		protocols[event.Transport]++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packets != 8 || stats.Events != 8 || protocols["arp"] != 1 || protocols["tcp"] != 1 || protocols["udp"] < 5 {
		t.Fatalf("stats=%+v protocols=%v", stats, protocols)
	}
}

func TestDecodeDNSResponseRetainsBoundedDomainToAddressEvidence(t *testing.T) {
	ethernet := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ipv4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{1, 1, 1, 1}, DstIP: []byte{192, 168, 1, 10}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 53, DstPort: 53000}
	if err := udp.SetNetworkLayerForChecksum(ipv4); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{ID: 42, QR: true, Questions: []layers.DNSQuestion{{Name: []byte("updates.example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}, Answers: []layers.DNSResourceRecord{{Name: []byte("updates.example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: []byte{203, 0, 113, 20}, TTL: 60}}}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ipv4, udp, dns); err != nil {
		t.Fatal(err)
	}
	event, ok := Decode(buffer.Bytes(), time.Unix(1, 0), DecodeOptions{SensorID: "sensor", IncludeDNS: true})
	if !ok {
		t.Fatal("DNS response did not decode")
	}
	resolutions, ok := event.Metadata["dns_resolutions"].([]map[string]any)
	if !ok || len(resolutions) != 1 || resolutions[0]["domain"] != "updates.example.test" || resolutions[0]["address"] != "203.0.113.20" {
		t.Fatalf("resolutions=%#v", event.Metadata["dns_resolutions"])
	}
	redacted, ok := Decode(buffer.Bytes(), time.Unix(1, 0), DecodeOptions{SensorID: "sensor", IncludeDNS: true, RedactDomains: true})
	if !ok || redacted.Metadata["dns_resolutions"] != nil || !strings.HasPrefix(redacted.Metadata["dns_question"].(string), "sha256:") {
		t.Fatalf("redaction failed: %#v", redacted.Metadata)
	}
}

func TestClassifyDirectionRecognizesInterfaceGlobalAddress(t *testing.T) {
	local := []string{"2600:4040:2a07:1e00::152"}
	if direction := classifyDirection(local[0], "2606:4700:4700::1111", local); direction != "outbound" {
		t.Fatalf("global interface source classified as %s", direction)
	}
	if direction := classifyDirection("2606:4700:4700::1111", local[0], local); direction != "inbound" {
		t.Fatalf("global interface destination classified as %s", direction)
	}
}

func TestClassifyDirectionTreatsAdministrativeMulticastAsLocal(t *testing.T) {
	if direction := classifyDirection("192.168.1.10", "239.255.255.250", nil); direction != "east-west" {
		t.Fatalf("multicast destination classified as %s", direction)
	}
}

func TestClassifyDirectionTreatsDHCPBroadcastAsLocal(t *testing.T) {
	if direction := classifyDirection("0.0.0.0", "255.255.255.255", nil); direction != "east-west" {
		t.Fatalf("DHCP broadcast classified as %s", direction)
	}
}

func BenchmarkSyntheticPCAPReplay(b *testing.B) {
	path := filepath.Join("..", "..", "fixtures", "pcaps", "overwatch-discovery.pcap")
	b.ReportAllocs()
	for index := 0; index < b.N; index++ {
		if _, err := ReplayPCAP(path, DecodeOptions{SensorID: "sensor-benchmark", IncludeDNS: true}, func(contracts.Event) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func TestReplayPCAPIsIdempotent(t *testing.T) {
	ethernet := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeARP}
	arp := &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 1, SourceHwAddress: ethernet.SrcMAC, SourceProtAddress: []byte{192, 168, 1, 10}, DstHwAddress: ethernet.DstMAC, DstProtAddress: []byte{192, 168, 1, 1}}
	packet := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(packet, gopacket.SerializeOptions{FixLengths: true}, ethernet, arp); err != nil {
		t.Fatal(err)
	}
	var pcap bytes.Buffer
	writer := pcapgo.NewWriter(&pcap)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(10, 0)
	if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: stamp, CaptureLength: len(packet.Bytes()), Length: len(packet.Bytes())}, packet.Bytes()); err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(pcap.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	data, info, err := reader.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	first, ok := Decode(data, info.Timestamp, DecodeOptions{SensorID: "sensor"})
	second, ok2 := Decode(data, info.Timestamp, DecodeOptions{SensorID: "sensor"})
	if !ok || !ok2 || first.IdempotencyKey != second.IdempotencyKey || first.Transport != "arp" {
		t.Fatalf("replay not deterministic: first=%+v second=%+v", first, second)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = Decode(data, time.Unix(1, 0), DecodeOptions{SensorID: "fuzz"})
	})
}

func FuzzTLSClientHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 1, 0, 0, 0})
	f.Add([]byte("not a TLS record"))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<20 {
			return
		}
		name := tlsClientHelloServerName(payload)
		if len(name) > 253 || strings.ContainsAny(name, "\x00 /\\") {
			t.Fatalf("unsafe SNI returned %q", name)
		}
	})
}
