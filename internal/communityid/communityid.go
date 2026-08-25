// Package communityid implements the Community ID v1 flow hash for native
// Overwatch metadata. It intentionally covers the transport protocols for
// which Overwatch has a complete five-tuple; source-provided IDs remain
// authoritative for other protocols such as ICMP.
package communityid

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- SHA-1 is mandated by the Community ID v1 interoperability specification.
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strings"
)

// FlowV1 returns the seed-zero Community ID for a TCP, UDP, or SCTP flow. An
// empty result means the tuple cannot be represented safely and should remain
// unattributed rather than receiving a private, non-interoperable identifier.
func FlowV1(sourceIP, destinationIP string, sourcePort, destinationPort uint16, transport string) string {
	protocol, supported := map[string]byte{"tcp": 6, "udp": 17, "sctp": 132}[strings.ToLower(strings.TrimSpace(transport))]
	if !supported {
		return ""
	}
	source, sourceErr := netip.ParseAddr(sourceIP)
	destination, destinationErr := netip.ParseAddr(destinationIP)
	if sourceErr != nil || destinationErr != nil || source.BitLen() != destination.BitLen() {
		return ""
	}
	source = source.Unmap()
	destination = destination.Unmap()
	if source.BitLen() != destination.BitLen() {
		return ""
	}
	sourceBytes := source.AsSlice()
	destinationBytes := destination.AsSlice()
	comparison := bytes.Compare(sourceBytes, destinationBytes)
	if comparison > 0 || (comparison == 0 && sourcePort > destinationPort) {
		sourceBytes, destinationBytes = destinationBytes, sourceBytes
		sourcePort, destinationPort = destinationPort, sourcePort
	}

	input := make([]byte, 0, 2+len(sourceBytes)+len(destinationBytes)+6)
	input = binary.BigEndian.AppendUint16(input, 0)
	input = append(input, sourceBytes...)
	input = append(input, destinationBytes...)
	input = append(input, protocol, 0)
	input = binary.BigEndian.AppendUint16(input, sourcePort)
	input = binary.BigEndian.AppendUint16(input, destinationPort)
	digest := sha1.Sum(input) // #nosec G401 -- required for Community ID v1 compatibility with Suricata and Zeek.
	return "1:" + base64.StdEncoding.EncodeToString(digest[:])
}
