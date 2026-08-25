package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type DecodeOptions struct {
	SensorID       string
	Interface      string
	IncludeDNS     bool
	RedactDomains  bool
	LocalAddresses []string
}

type ReplayStats struct {
	Packets     uint64 `json:"packets"`
	Events      uint64 `json:"events"`
	ParseErrors uint64 `json:"parse_errors"`
	Bytes       uint64 `json:"bytes"`
}

func ReplayPCAP(path string, options DecodeOptions, emit func(contracts.Event) error) (ReplayStats, error) {
	file, err := os.Open(path)
	if err != nil {
		return ReplayStats{}, fmt.Errorf("open PCAP: %w", err)
	}
	defer file.Close()
	reader, err := pcapgo.NewReader(file)
	if err != nil {
		return ReplayStats{}, fmt.Errorf("read PCAP header: %w", err)
	}
	var stats ReplayStats
	for {
		data, captureInfo, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("read PCAP packet: %w", err)
		}
		stats.Packets++
		stats.Bytes += uint64(len(data))
		if len(data) > 1<<20 {
			stats.ParseErrors++
			continue
		}
		event, ok := Decode(data, captureInfo.Timestamp, options)
		if !ok {
			stats.ParseErrors++
			continue
		}
		if err := emit(event); err != nil {
			return stats, err
		}
		stats.Events++
	}
	return stats, nil
}

func Decode(data []byte, observedAt time.Time, options DecodeOptions) (contracts.Event, bool) {
	packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: false, NoCopy: true, SkipDecodeRecovery: false})
	if packet.ErrorLayer() != nil {
		return contracts.Event{}, false
	}
	digest := sha256.Sum256(append([]byte(observedAt.UTC().Format(time.RFC3339Nano)), data...))
	key := hex.EncodeToString(digest[:16])
	event := contracts.Event{
		SchemaVersion: contracts.SchemaVersion, EventID: "evt-" + key, IdempotencyKey: options.SensorID + ":pcap:" + key,
		SensorID: options.SensorID, Kind: contracts.EventNetworkObservation, ObservedAt: observedAt.UTC(), Interface: options.Interface,
		Packets: 1, Bytes: uint64(len(data)), Observation: "pcap", Evidence: []contracts.Evidence{{ID: "evidence-" + key, Source: "pcap", Summary: "Decoded packet metadata; payload was not retained", Confidence: 1}}, Metadata: map[string]any{},
	}
	if ethernetLayer := packet.Layer(layers.LayerTypeEthernet); ethernetLayer != nil {
		ethernet := ethernetLayer.(*layers.Ethernet)
		event.Source.MAC = ethernet.SrcMAC.String()
		event.Destination.MAC = ethernet.DstMAC.String()
	}
	if vlanLayer := packet.Layer(layers.LayerTypeDot1Q); vlanLayer != nil {
		event.VLAN = int(vlanLayer.(*layers.Dot1Q).VLANIdentifier)
	}
	if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
		arp := arpLayer.(*layers.ARP)
		event.IPVersion = 4
		event.Transport = "arp"
		event.Source.IP = net.IP(arp.SourceProtAddress).String()
		event.Destination.IP = net.IP(arp.DstProtAddress).String()
		event.Source.MAC = net.HardwareAddr(arp.SourceHwAddress).String()
		event.Metadata["arp_operation"] = uint16(arp.Operation)
	}
	if ipv4Layer := packet.Layer(layers.LayerTypeIPv4); ipv4Layer != nil {
		ipv4 := ipv4Layer.(*layers.IPv4)
		event.IPVersion = 4
		event.Source.IP = ipv4.SrcIP.String()
		event.Destination.IP = ipv4.DstIP.String()
	}
	if ipv6Layer := packet.Layer(layers.LayerTypeIPv6); ipv6Layer != nil {
		ipv6 := ipv6Layer.(*layers.IPv6)
		event.IPVersion = 6
		event.Source.IP = ipv6.SrcIP.String()
		event.Destination.IP = ipv6.DstIP.String()
	}
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		event.Transport = "tcp"
		event.Source.Port = uint16(tcp.SrcPort)
		event.Destination.Port = uint16(tcp.DstPort)
		event.TCPFlags = tcpFlags(tcp)
		if serverName := tlsClientHelloServerName(tcp.Payload); serverName != "" {
			event.Metadata["tls_server_name"] = privacyDomain(serverName, options.RedactDomains)
			event.Metadata["application_protocol"] = "tls"
		}
	}
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		event.Transport = "udp"
		event.Source.Port = uint16(udp.SrcPort)
		event.Destination.Port = uint16(udp.DstPort)
		if udp.SrcPort == 5353 || udp.DstPort == 5353 {
			event.Metadata["discovery_protocol"] = "mdns"
		}
		if udp.SrcPort == 1900 || udp.DstPort == 1900 {
			event.Metadata["discovery_protocol"] = "ssdp"
		}
	}
	if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil && options.IncludeDNS {
		dns := dnsLayer.(*layers.DNS)
		event.Metadata["dns_id"] = dns.ID
		event.Metadata["dns_response"] = dns.QR
		event.Metadata["dns_response_code"] = dns.ResponseCode.String()
		if len(dns.Questions) > 0 {
			name := privacyDomain(string(dns.Questions[0].Name), options.RedactDomains)
			event.Metadata["dns_question"] = name
			event.Metadata["dns_question_type"] = dns.Questions[0].Type.String()
		}
		if dns.QR && !options.RedactDomains {
			resolutions := make([]map[string]any, 0, len(dns.Answers))
			question := ""
			if len(dns.Questions) > 0 {
				question = privacyDomain(string(dns.Questions[0].Name), false)
			}
			for _, answer := range dns.Answers {
				if answer.Type != layers.DNSTypeA && answer.Type != layers.DNSTypeAAAA {
					continue
				}
				address := answer.IP.String()
				if net.ParseIP(address) == nil {
					continue
				}
				domain := privacyDomain(string(answer.Name), false)
				if domain == "" {
					domain = question
				}
				if domain == "" {
					continue
				}
				resolutions = append(resolutions, map[string]any{"domain": domain, "address": address, "ttl": answer.TTL})
				if question != "" && question != domain {
					resolutions = append(resolutions, map[string]any{"domain": question, "address": address, "ttl": answer.TTL})
				}
			}
			if len(resolutions) > 0 {
				event.Metadata["dns_resolutions"] = resolutions
			}
		}
	}
	if dhcpLayer := packet.Layer(layers.LayerTypeDHCPv4); dhcpLayer != nil {
		dhcp := dhcpLayer.(*layers.DHCPv4)
		event.Metadata["discovery_protocol"] = "dhcp"
		event.Metadata["dhcp_transaction_id"] = dhcp.Xid
		if len(dhcp.ClientHWAddr) > 0 {
			event.Metadata["dhcp_client_mac"] = strings.ToLower(dhcp.ClientHWAddr.String())
		}
		if address := dhcp.YourClientIP.String(); address != "<nil>" && net.ParseIP(address) != nil && address != "0.0.0.0" {
			event.Metadata["dhcp_assigned_ip"] = address
		}
		for _, option := range dhcp.Options {
			switch option.Type {
			case layers.DHCPOptMessageType:
				if len(option.Data) == 1 {
					event.Metadata["dhcp_type"] = strings.ToLower(layers.DHCPMsgType(option.Data[0]).String())
				}
			case layers.DHCPOptServerID:
				if len(option.Data) == net.IPv4len {
					event.Metadata["dhcp_server_ip"] = net.IP(option.Data).String()
				}
			case layers.DHCPOptDNS:
				servers := make([]string, 0, len(option.Data)/net.IPv4len)
				for offset := 0; offset+net.IPv4len <= len(option.Data) && len(servers) < 8; offset += net.IPv4len {
					servers = append(servers, net.IP(option.Data[offset:offset+net.IPv4len]).String())
				}
				if len(servers) > 0 {
					event.Metadata["dhcp_dns_servers"] = servers
				}
			}
		}
	}
	if solicitation := packet.Layer(layers.LayerTypeICMPv6NeighborSolicitation); solicitation != nil {
		event.Metadata["discovery_protocol"] = "ipv6_neighbor_solicitation"
		event.Metadata["nd_target"] = solicitation.(*layers.ICMPv6NeighborSolicitation).TargetAddress.String()
	}
	if advertisement := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement); advertisement != nil {
		event.Metadata["discovery_protocol"] = "ipv6_neighbor_advertisement"
		event.Metadata["nd_target"] = advertisement.(*layers.ICMPv6NeighborAdvertisement).TargetAddress.String()
	}
	if advertisement := packet.Layer(layers.LayerTypeICMPv6RouterAdvertisement); advertisement != nil {
		router := advertisement.(*layers.ICMPv6RouterAdvertisement)
		event.Metadata["discovery_protocol"] = "ipv6_router_advertisement"
		event.Metadata["ipv6_router_lifetime_seconds"] = router.RouterLifetime
		event.Metadata["ipv6_router_managed_address"] = router.ManagedAddressConfig()
		event.Metadata["ipv6_router_other_config"] = router.OtherConfig()
	}
	if event.Transport == "" && event.Source.IP == "" {
		return contracts.Event{}, false
	}
	event.Direction = classifyDirection(event.Source.IP, event.Destination.IP, options.LocalAddresses)
	return event, true
}

// tlsClientHelloServerName extracts only the cleartext SNI from a complete TLS
// ClientHello contained in one captured TCP segment. It never retains record
// bytes and intentionally returns no guess for fragmented or malformed input.
func tlsClientHelloServerName(payload []byte) string {
	if len(payload) < 5 || payload[0] != 22 {
		return ""
	}
	recordLength := int(payload[3])<<8 | int(payload[4])
	if recordLength < 4 || recordLength > len(payload)-5 {
		return ""
	}
	handshake := payload[5 : 5+recordLength]
	if len(handshake) < 4 || handshake[0] != 1 {
		return ""
	}
	handshakeLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if handshakeLength > len(handshake)-4 || handshakeLength < 34 {
		return ""
	}
	body := handshake[4 : 4+handshakeLength]
	offset := 34 // legacy version plus random
	if offset >= len(body) {
		return ""
	}
	sessionLength := int(body[offset])
	offset++
	if offset+sessionLength+2 > len(body) {
		return ""
	}
	offset += sessionLength
	cipherLength := int(body[offset])<<8 | int(body[offset+1])
	offset += 2
	if cipherLength < 2 || offset+cipherLength+1 > len(body) {
		return ""
	}
	offset += cipherLength
	compressionLength := int(body[offset])
	offset++
	if offset+compressionLength+2 > len(body) {
		return ""
	}
	offset += compressionLength
	extensionsLength := int(body[offset])<<8 | int(body[offset+1])
	offset += 2
	if extensionsLength > len(body)-offset {
		return ""
	}
	end := offset + extensionsLength
	for offset+4 <= end {
		extensionType := int(body[offset])<<8 | int(body[offset+1])
		extensionLength := int(body[offset+2])<<8 | int(body[offset+3])
		offset += 4
		if extensionLength > end-offset {
			return ""
		}
		if extensionType == 0 {
			return serverNameFromExtension(body[offset : offset+extensionLength])
		}
		offset += extensionLength
	}
	return ""
}

func serverNameFromExtension(extension []byte) string {
	if len(extension) < 5 {
		return ""
	}
	listLength := int(extension[0])<<8 | int(extension[1])
	if listLength > len(extension)-2 {
		return ""
	}
	for offset, end := 2, 2+listLength; offset+3 <= end; {
		nameType := extension[offset]
		nameLength := int(extension[offset+1])<<8 | int(extension[offset+2])
		offset += 3
		if nameLength == 0 || nameLength > end-offset {
			return ""
		}
		if nameType == 0 {
			name := string(extension[offset : offset+nameLength])
			if strings.ContainsAny(name, "\x00 /\\") {
				return ""
			}
			return name
		}
		offset += nameLength
	}
	return ""
}

func privacyDomain(value string, redact bool) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if name == "" {
		return ""
	}
	if redact {
		hash := sha256.Sum256([]byte(name))
		return "sha256:" + hex.EncodeToString(hash[:8])
	}
	return name
}

func classifyDirection(source, destination string, localAddresses []string) string {
	sourceIP, destinationIP := net.ParseIP(source), net.ParseIP(destination)
	if sourceIP == nil || destinationIP == nil {
		return "unknown"
	}
	sourceLocal := isLocal(sourceIP) || containsAddress(localAddresses, sourceIP)
	destinationLocal := isLocal(destinationIP) || containsAddress(localAddresses, destinationIP)
	switch {
	case sourceLocal && destinationLocal:
		return "east-west"
	case sourceLocal:
		return "outbound"
	case destinationLocal:
		return "inbound"
	default:
		return "external"
	}
}

func containsAddress(addresses []string, target net.IP) bool {
	for _, address := range addresses {
		if parsed := net.ParseIP(address); parsed != nil && parsed.Equal(target) {
			return true
		}
	}
	return false
}

func isLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.IPv4bcast)
}

func tcpFlags(tcp *layers.TCP) uint16 {
	var flags uint16
	values := []struct {
		set bool
		bit uint16
	}{{tcp.FIN, 1}, {tcp.SYN, 2}, {tcp.RST, 4}, {tcp.PSH, 8}, {tcp.ACK, 16}, {tcp.URG, 32}, {tcp.ECE, 64}, {tcp.CWR, 128}, {tcp.NS, 256}}
	for _, value := range values {
		if value.set {
			flags |= value.bit
		}
	}
	return flags
}
