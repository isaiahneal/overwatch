package enrichment

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
)

const (
	DefaultMaxOUIEntries = 100_000
	maximumOUIBytes      = 32 << 20
)

type OUIEntry struct {
	Prefix       string `json:"prefix"`
	PrefixBits   int    `json:"prefix_bits"`
	Organization string `json:"organization"`
}

type OUIMatch struct {
	OUIEntry
	Found                 bool `json:"found"`
	LocallyAdministered   bool `json:"locally_administered"`
	Multicast             bool `json:"multicast"`
	PotentiallyRandomized bool `json:"potentially_randomized"`
}

type ouiPrefix struct {
	value [6]byte
	bits  int
	entry OUIEntry
}

type OUIDatabase struct {
	entries []ouiPrefix
}

// ParseOUI parses IEEE Registry CSV files for MA-L, MA-M, MA-S, and IAB
// assignments. More-specific prefixes are preferred during lookup.
func ParseOUI(reader io.Reader, maximumEntries int) (*OUIDatabase, error) {
	if maximumEntries <= 0 || maximumEntries > DefaultMaxOUIEntries {
		return nil, fmt.Errorf("OUI entry limit must be between 1 and %d", DefaultMaxOUIEntries)
	}
	raw, err := readBounded(reader, maximumOUIBytes)
	if err != nil {
		return nil, err
	}
	csvReader := csv.NewReader(bytes.NewReader(raw))
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return nil, fmt.Errorf("read OUI CSV header: %w", err)
	}
	indexes := make(map[string]int, len(header))
	for index, name := range header {
		indexes[normalizeCSVHeader(name)] = index
	}
	assignmentIndex, assignmentOK := indexes["assignment"]
	organizationIndex, organizationOK := indexes["organizationname"]
	if !assignmentOK || !organizationOK {
		return nil, errors.New("OUI CSV requires Assignment and Organization Name columns")
	}

	entries := make([]ouiPrefix, 0, min(maximumEntries, 4096))
	seen := make(map[string]string)
	for line := 2; ; line++ {
		record, readErr := csvReader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read OUI CSV line %d: %w", line, readErr)
		}
		if assignmentIndex >= len(record) || organizationIndex >= len(record) {
			return nil, fmt.Errorf("OUI CSV line %d is missing required columns", line)
		}
		organization := strings.TrimSpace(record[organizationIndex])
		if organization == "" || len(organization) > 512 {
			return nil, fmt.Errorf("OUI CSV line %d has invalid organization", line)
		}
		prefix, err := parseOUIPrefix(record[assignmentIndex])
		if err != nil {
			return nil, fmt.Errorf("OUI CSV line %d: %w", line, err)
		}
		identity := fmt.Sprintf("%x/%d", prefix.value, prefix.bits)
		if previous, exists := seen[identity]; exists {
			if previous != organization {
				return nil, fmt.Errorf("OUI CSV line %d conflicts with an earlier assignment", line)
			}
			continue
		}
		if len(entries) >= maximumEntries {
			return nil, fmt.Errorf("OUI dataset exceeds %d entries", maximumEntries)
		}
		prefix.entry.Organization = organization
		entries = append(entries, prefix)
		seen[identity] = organization
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].bits != entries[j].bits {
			return entries[i].bits > entries[j].bits
		}
		if entries[i].value != entries[j].value {
			return string(entries[i].value[:]) < string(entries[j].value[:])
		}
		return entries[i].entry.Organization < entries[j].entry.Organization
	})
	return &OUIDatabase{entries: entries}, nil
}

func (database *OUIDatabase) Len() int {
	if database == nil {
		return 0
	}
	return len(database.entries)
}

func (database *OUIDatabase) Lookup(raw string) (OUIMatch, error) {
	hardware, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hardware) != 6 {
		return OUIMatch{}, errors.New("MAC address must be a 48-bit address")
	}
	result := OUIMatch{
		LocallyAdministered:   hardware[0]&0x02 != 0,
		Multicast:             hardware[0]&0x01 != 0,
		PotentiallyRandomized: hardware[0]&0x02 != 0 && hardware[0]&0x01 == 0,
	}
	// IEEE assignments are not reliable attribution for locally administered
	// or group addresses, even when their leading bytes happen to match.
	if result.LocallyAdministered || result.Multicast || database == nil {
		return result, nil
	}
	var address [6]byte
	copy(address[:], hardware)
	for _, prefix := range database.entries {
		if prefixMatches(address, prefix.value, prefix.bits) {
			result.OUIEntry = prefix.entry
			result.Found = true
			return result, nil
		}
	}
	return result, nil
}

func parseOUIPrefix(raw string) (ouiPrefix, error) {
	compact := strings.NewReplacer("-", "", ":", "", ".", "", " ", "").Replace(strings.TrimSpace(raw))
	compact = strings.ToUpper(compact)
	if len(compact) < 6 || len(compact) > 12 {
		return ouiPrefix{}, errors.New("assignment must contain 24 to 48 prefix bits")
	}
	for _, character := range compact {
		if !((character >= '0' && character <= '9') || (character >= 'A' && character <= 'F')) {
			return ouiPrefix{}, errors.New("assignment contains non-hex characters")
		}
	}
	bits := len(compact) * 4
	if bits != 24 && bits != 28 && bits != 36 {
		return ouiPrefix{}, errors.New("assignment must be an IEEE 24, 28, or 36-bit prefix")
	}
	if len(compact)%2 != 0 {
		compact += "0"
	}
	decoded, err := hex.DecodeString(compact)
	if err != nil {
		return ouiPrefix{}, fmt.Errorf("decode assignment: %w", err)
	}
	var value [6]byte
	copy(value[:], decoded)
	for bit := bits; bit < 48; bit++ {
		value[bit/8] &^= 1 << (7 - uint(bit%8))
	}
	prefixText := strings.ToUpper(strings.TrimSpace(raw))
	prefixText = strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(prefixText)
	return ouiPrefix{value: value, bits: bits, entry: OUIEntry{Prefix: prefixText, PrefixBits: bits}}, nil
}

func prefixMatches(address, prefix [6]byte, bits int) bool {
	wholeBytes := bits / 8
	for index := 0; index < wholeBytes; index++ {
		if address[index] != prefix[index] {
			return false
		}
	}
	remaining := bits % 8
	if remaining == 0 {
		return true
	}
	mask := byte(0xff << (8 - remaining))
	return address[wholeBytes]&mask == prefix[wholeBytes]&mask
}

func normalizeCSVHeader(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.NewReplacer(" ", "", "_", "", "-", "").Replace(value)
}
