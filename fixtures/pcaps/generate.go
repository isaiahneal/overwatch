//go:build ignore

// This program deterministically generates the legally safe synthetic PCAP
// fixture used by Overwatch tests and demos. Run from the repository root with:
//
//	go run fixtures/pcaps/generate.go
package main

import (
	"log"
	"net"
	"os"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

var (
	sourceMAC       = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10}
	destinationMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	sourceIPv4      = net.IP{192, 168, 50, 10}
	destinationIPv4 = net.IP{192, 168, 50, 1}
)

func main() {
	file, err := os.Create("fixtures/pcaps/overwatch-discovery.pcap")
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		log.Fatal(err)
	}
	base := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	packets := [][]gopacket.SerializableLayer{
		arp(),
		ipv6NeighborDiscovery(),
		dhcp(),
		dns(53000, 53, "overwatch.test"),
		dns(5353, 5353, "studio-server.local"),
		udp(54000, 1900, gopacket.Payload("M-SEARCH * HTTP/1.1\r\nST:ssdp:all\r\n\r\n")),
		tcp(),
		udp(55000, 443, gopacket.Payload{0xc0, 0x00, 0x00, 0x01}),
	}
	for index, layers := range packets {
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, layers...); err != nil {
			log.Fatal(err)
		}
		data := buffer.Bytes()
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(index) * time.Millisecond), CaptureLength: len(data), Length: len(data)}, data); err != nil {
			log.Fatal(err)
		}
	}
}

func ethernet(kind layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: sourceMAC, DstMAC: destinationMAC, EthernetType: kind}
}

func ipv4(protocol layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, TTL: 64, Protocol: protocol, SrcIP: sourceIPv4, DstIP: destinationIPv4}
}

func arp() []gopacket.SerializableLayer {
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeARP), &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest, SourceHwAddress: sourceMAC, SourceProtAddress: sourceIPv4, DstHwAddress: make([]byte, 6), DstProtAddress: destinationIPv4}}
}

func ipv6NeighborDiscovery() []gopacket.SerializableLayer {
	source := net.ParseIP("fe80::10")
	destination := net.ParseIP("ff02::1:ff00:1")
	ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: source, DstIP: destination}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborSolicitation, 0)}
	_ = icmp.SetNetworkLayerForChecksum(ip)
	neighbor := &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1")}
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeIPv6), ip, icmp, neighbor}
}

func dhcp() []gopacket.SerializableLayer {
	ip := ipv4(layers.IPProtocolUDP)
	udpLayer := &layers.UDP{SrcPort: 68, DstPort: 67}
	_ = udpLayer.SetNetworkLayerForChecksum(ip)
	dhcpLayer := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x4f564552, ClientHWAddr: sourceMAC, Options: layers.DHCPOptions{{Type: layers.DHCPOptMessageType, Length: 1, Data: []byte{byte(layers.DHCPMsgTypeDiscover)}}, {Type: layers.DHCPOptEnd}}}
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeIPv4), ip, udpLayer, dhcpLayer}
}

func dns(sourcePort, destinationPort layers.UDPPort, name string) []gopacket.SerializableLayer {
	ip := ipv4(layers.IPProtocolUDP)
	udpLayer := &layers.UDP{SrcPort: sourcePort, DstPort: destinationPort}
	_ = udpLayer.SetNetworkLayerForChecksum(ip)
	dnsLayer := &layers.DNS{ID: 0x4f56, RD: true, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}, QDCount: 1}
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeIPv4), ip, udpLayer, dnsLayer}
}

func udp(sourcePort, destinationPort layers.UDPPort, payload gopacket.Payload) []gopacket.SerializableLayer {
	ip := ipv4(layers.IPProtocolUDP)
	udpLayer := &layers.UDP{SrcPort: sourcePort, DstPort: destinationPort}
	_ = udpLayer.SetNetworkLayerForChecksum(ip)
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeIPv4), ip, udpLayer, payload}
}

func tcp() []gopacket.SerializableLayer {
	ip := ipv4(layers.IPProtocolTCP)
	tcpLayer := &layers.TCP{SrcPort: 56000, DstPort: 22, SYN: true, Seq: 1, Window: 65535}
	_ = tcpLayer.SetNetworkLayerForChecksum(ip)
	return []gopacket.SerializableLayer{ethernet(layers.EthernetTypeIPv4), ip, tcpLayer}
}
