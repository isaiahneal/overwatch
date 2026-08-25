# Synthetic PCAP fixtures

`overwatch-discovery.pcap` is generated entirely from deterministic code in
`generate.go`; it contains no captured user or third-party traffic. It includes
ARP, IPv6 Neighbor Discovery, DHCP, DNS, mDNS, SSDP, TCP, and UDP/QUIC-shaped
metadata packets. The fixture and generator are dedicated to the public domain
under CC0-1.0.

Regenerate it from the repository root with `go run fixtures/pcaps/generate.go`.
