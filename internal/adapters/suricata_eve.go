package adapters

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const (
	maximumAdapterTextBytes = 4096
	maximumAdapterListItems = 32
)

var supportedSuricataTypes = map[string]bool{
	"alert": true, "flow": true, "dns": true, "tls": true, "quic": true,
	"anomaly": true, "stats": true, "dhcp": true, "fileinfo": true,
}

type suricataEnvelope struct {
	Timestamp       string           `json:"timestamp"`
	EventType       string           `json:"event_type"`
	FlowID          uint64           `json:"flow_id"`
	TransactionID   uint64           `json:"tx_id"`
	SourceIP        string           `json:"src_ip"`
	SourcePort      uint16           `json:"src_port"`
	DestinationIP   string           `json:"dest_ip"`
	DestinationPort uint16           `json:"dest_port"`
	Protocol        string           `json:"proto"`
	Application     string           `json:"app_proto"`
	Interface       string           `json:"in_iface"`
	CommunityID     string           `json:"community_id"`
	Alert           suricataAlert    `json:"alert"`
	DNS             suricataDNS      `json:"dns"`
	TLS             suricataTLS      `json:"tls"`
	QUIC            suricataQUIC     `json:"quic"`
	Anomaly         suricataAnomaly  `json:"anomaly"`
	Stats           suricataStats    `json:"stats"`
	DHCP            suricataDHCP     `json:"dhcp"`
	FileInfo        suricataFileInfo `json:"fileinfo"`
}

type suricataAlert struct {
	Action      string              `json:"action"`
	Group       int                 `json:"gid"`
	SignatureID int                 `json:"signature_id"`
	Revision    int                 `json:"rev"`
	Signature   string              `json:"signature"`
	Category    string              `json:"category"`
	Severity    int                 `json:"severity"`
	References  []string            `json:"references"`
	Metadata    map[string][]string `json:"metadata"`
}

type suricataDNS struct {
	Type    string              `json:"type"`
	ID      uint16              `json:"id"`
	RRName  string              `json:"rrname"`
	RRType  string              `json:"rrtype"`
	RCode   string              `json:"rcode"`
	Answers []suricataDNSAnswer `json:"answers"`
}

type suricataDNSAnswer struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
	RData  string `json:"rdata"`
	TTL    uint32 `json:"ttl"`
}

type suricataTLS struct {
	Subject     string      `json:"subject"`
	Issuer      string      `json:"issuerdn"`
	Serial      string      `json:"serial"`
	Fingerprint string      `json:"fingerprint"`
	Version     string      `json:"version"`
	SNI         string      `json:"sni"`
	JA3         suricataJA3 `json:"ja3"`
	JA3S        suricataJA3 `json:"ja3s"`
	JA4         string      `json:"ja4"`
	JA4S        string      `json:"ja4s"`
	NotBefore   string      `json:"notbefore"`
	NotAfter    string      `json:"notafter"`
}

// Suricata represents JA3 and JA3S as {hash,string} objects. The string form
// remains accepted for older producers that emitted only a fingerprint value.
type suricataJA3 struct {
	Hash   string `json:"hash"`
	String string `json:"string"`
}

func (fingerprint *suricataJA3) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var legacy string
	if err := json.Unmarshal(raw, &legacy); err == nil {
		fingerprint.Hash = legacy
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value struct {
		Hash   string `json:"hash"`
		String string `json:"string"`
	}
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("JA3 value must be text or a hash/string object: %w", err)
	}
	if value.Hash == "" && value.String == "" {
		return errors.New("JA3 hash/string object is empty")
	}
	fingerprint.Hash, fingerprint.String = value.Hash, value.String
	return nil
}

type suricataQUIC struct {
	Version   string `json:"version"`
	SNI       string `json:"sni"`
	UserAgent string `json:"ua"`
	JA4       string `json:"ja4"`
	JA4S      string `json:"ja4s"`
}

type suricataAnomaly struct {
	Type  string `json:"type"`
	Event string `json:"event"`
	Layer string `json:"layer"`
}

type suricataStats struct {
	Uptime  uint64 `json:"uptime"`
	Capture struct {
		KernelPackets uint64 `json:"kernel_packets"`
		KernelDrops   uint64 `json:"kernel_drops"`
		Errors        uint64 `json:"errors"`
	} `json:"capture"`
	Decoder struct {
		Packets uint64 `json:"pkts"`
		Bytes   uint64 `json:"bytes"`
		Invalid uint64 `json:"invalid"`
	} `json:"decoder"`
	Flow struct {
		MemoryBytes uint64 `json:"memuse"`
	} `json:"flow"`
}

type suricataDHCP struct {
	Type        string `json:"type"`
	ClientMAC   string `json:"client_mac"`
	AssignedIP  string `json:"assigned_ip"`
	RequestedIP string `json:"requested_ip"`
	Hostname    string `json:"hostname"`
	ClientID    string `json:"client_id"`
	LeaseTime   uint64 `json:"lease_time"`
}

type suricataFileInfo struct {
	Filename string `json:"filename"`
	Size     uint64 `json:"size"`
	State    string `json:"state"`
	Stored   bool   `json:"stored"`
	MD5      string `json:"md5"`
	SHA1     string `json:"sha1"`
	SHA256   string `json:"sha256"`
	Magic    string `json:"magic"`
	Gaps     bool   `json:"gaps"`
}

// ParseSuricataEVE normalizes the bounded metadata-bearing EVE records used by
// Overwatch. Unknown JSON fields are ignored, and raw packets, payloads, HTTP
// bodies, and file contents are never copied into the normalized event.
func ParseSuricataEVE(raw []byte, options Options) (contracts.Event, error) {
	if err := validateRaw(raw, options); err != nil {
		return contracts.Event{}, err
	}
	options.SensorID = strings.TrimSpace(options.SensorID)
	options.Version = strings.TrimSpace(options.Version)
	var header struct {
		EventType string `json:"event_type"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return contracts.Event{}, fmt.Errorf("decode Suricata EVE JSON: %w", err)
	}
	header.EventType = strings.ToLower(strings.TrimSpace(header.EventType))
	if !supportedSuricataTypes[header.EventType] {
		return contracts.Event{}, fmt.Errorf("unsupported Suricata event_type %q", header.EventType)
	}
	if header.EventType == "flow" {
		return ParseSuricataFlow(raw, options)
	}

	var record suricataEnvelope
	if err := json.Unmarshal(raw, &record); err != nil {
		return contracts.Event{}, fmt.Errorf("decode Suricata EVE JSON: %w", err)
	}
	observedAt, err := time.Parse(time.RFC3339Nano, record.Timestamp)
	if err != nil {
		return contracts.Event{}, fmt.Errorf("parse Suricata timestamp: %w", err)
	}
	if record.EventType = strings.ToLower(strings.TrimSpace(record.EventType)); record.EventType != header.EventType {
		return contracts.Event{}, errors.New("Suricata event_type changed during decode")
	}
	if err := validateSuricataCommon(&record); err != nil {
		return contracts.Event{}, err
	}

	metadata := map[string]any{
		"adapter":             "suricata",
		"adapter_version":     adapterVersion(options),
		"suricata_event_type": record.EventType,
		"eve_event_type":      record.EventType,
		"payload_retained":    false,
		"content_retained":    false,
	}
	if record.FlowID != 0 {
		metadata["suricata_flow_id"] = fmt.Sprint(record.FlowID)
		metadata["flow_id"] = record.FlowID
	}
	if record.TransactionID != 0 {
		metadata["transaction_id"] = record.TransactionID
	}
	if record.CommunityID != "" {
		metadata["community_id"] = record.CommunityID
		metadata["community_flow_id"] = record.CommunityID
	}
	if record.Application != "" {
		metadata["application_protocol"] = record.Application
	}
	if record.Interface != "" {
		metadata["interface"] = record.Interface
	}

	health, summary, err := normalizeSuricataType(&record, metadata)
	if err != nil {
		return contracts.Event{}, err
	}
	if _, present := metadata["dns_response"].(bool); present && (record.SourcePort == 53 || record.DestinationPort == 53) {
		initiatorIP, initiatorPort := record.SourceIP, record.SourcePort
		if record.SourcePort == 53 && record.DestinationPort != 53 {
			initiatorIP, initiatorPort = record.DestinationIP, record.DestinationPort
		}
		metadata["flow_initiator_ip"] = initiatorIP
		metadata["flow_initiator_port"] = int(initiatorPort)
		metadata["flow_initiator_inferred"] = false
	}
	identifier := suricataEVEIdentifier(&record, observedAt.UTC(), options.SensorID)
	event := contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        "evt-adapter-" + identifier,
		IdempotencyKey: options.SensorID + ":suricata:" + record.EventType + ":" + identifier,
		SensorID:       options.SensorID,
		Kind:           contracts.EventNetworkObservation,
		ObservedAt:     observedAt.UTC(),
		Interface:      record.Interface,
		Transport:      normalizeSuricataProtocol(record.Protocol),
		Source:         contracts.Endpoint{IP: record.SourceIP, Port: record.SourcePort},
		Destination:    contracts.Endpoint{IP: record.DestinationIP, Port: record.DestinationPort},
		Direction:      classifyDirection(record.SourceIP, record.DestinationIP),
		Observation:    "suricata-eve/" + record.EventType + "/v1",
		CommunityID:    record.CommunityID,
		Evidence:       []contracts.Evidence{{ID: "evidence-adapter-" + identifier, Source: "suricata", Summary: summary, Confidence: 0.95}},
		Metadata:       metadata,
	}
	if record.EventType == "tls" {
		event.JA4 = record.TLS.JA4
	} else if record.EventType == "quic" {
		event.JA4 = record.QUIC.JA4
	}
	if health != nil {
		event.Kind = contracts.EventSensorHealth
		event.Health = health
		event.Source = contracts.Endpoint{}
		event.Destination = contracts.Endpoint{}
		event.Direction = ""
		event.Transport = ""
	} else {
		if sourceIP := net.ParseIP(record.SourceIP); sourceIP != nil {
			event.IPVersion = 6
			if sourceIP.To4() != nil {
				event.IPVersion = 4
			}
		}
		if record.EventType == "dhcp" && event.Source.IP == "" {
			event.Source.MAC = record.DHCP.ClientMAC
		}
	}
	return event, nil
}

func suricataEVEIdentifier(record *suricataEnvelope, observedAt time.Time, sensorID string) string {
	sourceIP, destinationIP := record.SourceIP, record.DestinationIP
	if parsed := net.ParseIP(sourceIP); parsed != nil {
		sourceIP = parsed.String()
	}
	if parsed := net.ParseIP(destinationIP); parsed != nil {
		destinationIP = parsed.String()
	}
	parts := []string{
		sensorID,
		record.EventType,
		observedAt.UTC().Format(time.RFC3339Nano),
		fmt.Sprint(record.FlowID),
		fmt.Sprint(record.TransactionID),
		sourceIP,
		fmt.Sprint(record.SourcePort),
		destinationIP,
		fmt.Sprint(record.DestinationPort),
		record.Protocol,
	}
	switch record.EventType {
	case "alert":
		parts = append(parts, fmt.Sprint(record.Alert.Group), fmt.Sprint(record.Alert.SignatureID), fmt.Sprint(record.Alert.Revision), record.Alert.Action)
	case "dns":
		parts = append(parts, record.DNS.Type, fmt.Sprint(record.DNS.ID), strings.ToLower(strings.TrimSuffix(record.DNS.RRName, ".")), strings.ToUpper(record.DNS.RRType))
		answers := make([]string, 0, len(record.DNS.Answers))
		for _, answer := range record.DNS.Answers {
			answers = append(answers, strings.Join([]string{strings.ToLower(strings.TrimSuffix(answer.RRName, ".")), strings.ToUpper(answer.RRType), answer.RData, fmt.Sprint(answer.TTL)}, "\x01"))
		}
		sort.Strings(answers)
		parts = append(parts, answers...)
	case "tls":
		parts = append(parts, strings.ToLower(strings.TrimSuffix(record.TLS.SNI, ".")), record.TLS.JA4, record.TLS.Fingerprint)
	case "quic":
		parts = append(parts, strings.ToLower(strings.TrimSuffix(record.QUIC.SNI, ".")), record.QUIC.JA4, record.QUIC.Version)
	case "anomaly":
		parts = append(parts, record.Anomaly.Type, record.Anomaly.Event, record.Anomaly.Layer)
	case "dhcp":
		parts = append(parts, record.DHCP.Type, record.DHCP.ClientMAC, record.DHCP.AssignedIP, record.DHCP.RequestedIP)
	case "fileinfo":
		parts = append(parts, record.FileInfo.Filename, record.FileInfo.SHA256, fmt.Sprint(record.FileInfo.Size), record.FileInfo.State)
	case "stats":
		parts = append(parts,
			fmt.Sprint(record.Stats.Uptime),
			fmt.Sprint(record.Stats.Capture.KernelPackets),
			fmt.Sprint(record.Stats.Capture.KernelDrops),
			fmt.Sprint(record.Stats.Capture.Errors),
			fmt.Sprint(record.Stats.Decoder.Packets),
			fmt.Sprint(record.Stats.Decoder.Bytes),
			fmt.Sprint(record.Stats.Decoder.Invalid),
		)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(digest[:16])
}

func validateSuricataCommon(record *suricataEnvelope) error {
	var err error
	for label, target := range map[string]*string{
		"community_id": &record.CommunityID,
		"app_proto":    &record.Application,
		"in_iface":     &record.Interface,
	} {
		maximum := 256
		if label == "community_id" {
			maximum = 192
		} else if label == "in_iface" {
			maximum = 128
		}
		*target, err = boundedAdapterText(label, *target, maximum)
		if err != nil {
			return err
		}
	}
	if record.EventType == "stats" {
		return nil
	}
	record.SourceIP = strings.TrimSpace(record.SourceIP)
	record.DestinationIP = strings.TrimSpace(record.DestinationIP)
	var sourceAddress, destinationAddress net.IP
	if record.EventType == "dhcp" && record.SourceIP == "" {
		mac, parseErr := net.ParseMAC(strings.TrimSpace(record.DHCP.ClientMAC))
		if parseErr != nil {
			return errors.New("Suricata DHCP event requires a valid source IP or client MAC")
		}
		record.DHCP.ClientMAC = strings.ToLower(mac.String())
	} else if sourceAddress = net.ParseIP(record.SourceIP); sourceAddress == nil {
		return errors.New("Suricata EVE event requires a valid source IP")
	}
	if record.DestinationIP != "" {
		destinationAddress = net.ParseIP(record.DestinationIP)
		if destinationAddress == nil {
			return errors.New("Suricata EVE destination IP is invalid")
		}
		if sourceAddress != nil && (sourceAddress.To4() == nil) != (destinationAddress.To4() == nil) {
			return errors.New("Suricata EVE endpoints use different IP families")
		}
	}
	record.Protocol = normalizeSuricataProtocol(record.Protocol)
	if record.Protocol == "" {
		return errors.New("Suricata EVE event has an unsupported protocol")
	}
	if sourceAddress != nil && (record.Protocol == "icmp" && sourceAddress.To4() == nil || record.Protocol == "icmpv6" && sourceAddress.To4() != nil) {
		return errors.New("Suricata EVE ICMP protocol does not match the IP family")
	}
	if (record.Protocol == "tcp" || record.Protocol == "udp") && (record.SourcePort == 0 || record.DestinationPort == 0) {
		return errors.New("Suricata TCP/UDP event requires nonzero ports")
	}
	return nil
}

func normalizeSuricataType(record *suricataEnvelope, metadata map[string]any) (*contracts.SensorHealth, string, error) {
	switch record.EventType {
	case "alert":
		var err error
		if record.Alert.Signature, err = boundedAdapterText("alert.signature", record.Alert.Signature, 1024); err != nil {
			return nil, "", err
		}
		if record.Alert.Category, err = boundedAdapterText("alert.category", record.Alert.Category, 256); err != nil {
			return nil, "", err
		}
		if record.Alert.Action, err = boundedAdapterText("alert.action", record.Alert.Action, 64); err != nil {
			return nil, "", err
		}
		if record.Alert.SignatureID <= 0 || record.Alert.Severity < 1 || record.Alert.Severity > 255 || record.Alert.Signature == "" {
			return nil, "", errors.New("Suricata alert requires signature_id, signature, and bounded positive severity")
		}
		references, ruleMetadata, err := normalizeSuricataAlertDetails(record.Alert.References, record.Alert.Metadata)
		if err != nil {
			return nil, "", err
		}
		metadata["alert_signature_id"] = record.Alert.SignatureID
		metadata["alert_group_id"] = record.Alert.Group
		metadata["alert_revision"] = record.Alert.Revision
		metadata["alert_signature"] = record.Alert.Signature
		metadata["alert_category"] = record.Alert.Category
		metadata["alert_severity"] = record.Alert.Severity
		metadata["alert_action"] = record.Alert.Action
		metadata["signature_id"] = record.Alert.SignatureID
		metadata["signature_revision"] = record.Alert.Revision
		metadata["signature"] = record.Alert.Signature
		metadata["category"] = record.Alert.Category
		metadata["severity"] = record.Alert.Severity
		metadata["action"] = record.Alert.Action
		metadata["references"] = references
		metadata["rule_metadata"] = ruleMetadata
		return nil, "Suricata alert metadata normalized without packet payload retention: " + record.Alert.Signature, nil
	case "dns":
		return nil, "Suricata DNS metadata normalized without DNS payload retention", normalizeSuricataDNS(&record.DNS, metadata)
	case "tls":
		return nil, "Suricata TLS handshake metadata normalized without encrypted content", normalizeSuricataTLS(&record.TLS, metadata)
	case "quic":
		return nil, "Suricata QUIC handshake metadata normalized without encrypted content", normalizeSuricataQUIC(&record.QUIC, metadata)
	case "anomaly":
		for label, pair := range map[string]*string{"anomaly.type": &record.Anomaly.Type, "anomaly.event": &record.Anomaly.Event, "anomaly.layer": &record.Anomaly.Layer} {
			value, err := boundedAdapterText(label, *pair, 512)
			if err != nil {
				return nil, "", err
			}
			*pair = value
		}
		if record.Anomaly.Type == "" || record.Anomaly.Event == "" {
			return nil, "", errors.New("Suricata anomaly requires type and event")
		}
		metadata["anomaly_type"] = record.Anomaly.Type
		metadata["anomaly_event"] = record.Anomaly.Event
		metadata["anomaly_layer"] = record.Anomaly.Layer
		return nil, "Suricata protocol anomaly metadata normalized", nil
	case "stats":
		metadata["stats_uptime_seconds"] = record.Stats.Uptime
		metadata["capture_kernel_packets"] = record.Stats.Capture.KernelPackets
		metadata["capture_kernel_drops"] = record.Stats.Capture.KernelDrops
		metadata["capture_errors"] = record.Stats.Capture.Errors
		metadata["decoder_packets"] = record.Stats.Decoder.Packets
		metadata["decoder_bytes"] = record.Stats.Decoder.Bytes
		metadata["decoder_invalid"] = record.Stats.Decoder.Invalid
		metadata["flow_memory_bytes"] = record.Stats.Flow.MemoryBytes
		state := "running"
		if record.Stats.Capture.KernelDrops > 0 || record.Stats.Capture.Errors > 0 || record.Stats.Decoder.Invalid > 0 {
			state = "degraded"
		}
		return &contracts.SensorHealth{
			CaptureState:   state,
			CoverageMode:   contracts.CoverageAdapterImport,
			Capabilities:   []contracts.SensorCapability{contracts.CapabilitySuricataImport},
			PacketDrops:    record.Stats.Capture.KernelDrops,
			DecodeFailures: record.Stats.Decoder.Invalid,
		}, "Suricata bounded runtime counters normalized", nil
	case "dhcp":
		return nil, "Suricata DHCP lease metadata normalized without raw identifiers or payloads", normalizeSuricataDHCP(&record.DHCP, metadata)
	case "fileinfo":
		return nil, "Suricata file metadata normalized without file content retention", normalizeSuricataFileInfo(&record.FileInfo, metadata)
	default:
		return nil, "", fmt.Errorf("unsupported Suricata event_type %q", record.EventType)
	}
}

func normalizeSuricataAlertDetails(references []string, values map[string][]string) ([]string, []string, error) {
	if len(references) > maximumAdapterListItems || len(values) > maximumAdapterListItems {
		return nil, nil, fmt.Errorf("Suricata alert references and metadata are limited to %d items", maximumAdapterListItems)
	}
	normalizedReferences := make([]string, len(references))
	for index, reference := range references {
		value, err := boundedAdapterText(fmt.Sprintf("alert.references[%d]", index), reference, 1024)
		if err != nil || value == "" {
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("alert.references[%d] is empty", index)
		}
		normalizedReferences[index] = value
	}
	sort.Strings(normalizedReferences)

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	flattened := make([]string, 0, len(keys))
	for _, rawKey := range keys {
		key, err := boundedAdapterText("alert.metadata key", rawKey, 128)
		if err != nil || key == "" {
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, errors.New("Suricata alert metadata contains an empty key")
		}
		items := values[rawKey]
		if len(items) > maximumAdapterListItems || len(flattened)+len(items) > maximumAdapterListItems {
			return nil, nil, fmt.Errorf("Suricata alert metadata is limited to %d flattened values", maximumAdapterListItems)
		}
		for index, item := range items {
			value, valueErr := boundedAdapterText(fmt.Sprintf("alert.metadata.%s[%d]", key, index), item, 1024)
			if valueErr != nil {
				return nil, nil, valueErr
			}
			flattened = append(flattened, key+"="+value)
		}
	}
	return normalizedReferences, flattened, nil
}

func normalizeSuricataDNS(record *suricataDNS, metadata map[string]any) error {
	var err error
	for label, pair := range map[string]*string{"dns.type": &record.Type, "dns.rrtype": &record.RRType, "dns.rcode": &record.RCode} {
		value, boundErr := boundedAdapterText(label, *pair, 1024)
		if boundErr != nil {
			return boundErr
		}
		*pair = value
	}
	record.RRName, err = boundedAdapterText("dns.rrname", record.RRName, 253)
	if err != nil {
		return err
	}
	if record.RRName == "" && len(record.Answers) == 0 {
		return errors.New("Suricata DNS event requires rrname or answers")
	}
	if len(record.Answers) > maximumAdapterListItems {
		return fmt.Errorf("dns.answers exceeds %d items", maximumAdapterListItems)
	}
	answers := make([]map[string]any, 0, len(record.Answers))
	resolutions := make([]map[string]any, 0, len(record.Answers))
	resolutionKeys := make(map[string]bool, len(record.Answers))
	question := strings.ToLower(strings.TrimSuffix(record.RRName, "."))
	questionType := strings.ToUpper(record.RRType)
	for index := range record.Answers {
		answer := &record.Answers[index]
		for label, pair := range map[string]*string{"rrtype": &answer.RRType, "rdata": &answer.RData} {
			*pair, err = boundedAdapterText(fmt.Sprintf("dns.answers[%d].%s", index, label), *pair, 1024)
			if err != nil {
				return err
			}
		}
		answer.RRName, err = boundedAdapterText(fmt.Sprintf("dns.answers[%d].rrname", index), answer.RRName, 253)
		if err != nil {
			return err
		}
		answerName := strings.ToLower(strings.TrimSuffix(answer.RRName, "."))
		answerType := strings.ToUpper(answer.RRType)
		answerData := strings.TrimSpace(answer.RData)
		answers = append(answers, map[string]any{"rrname": answerName, "rrtype": answerType, "rdata": answerData, "ttl": answer.TTL})
		if question == "" {
			question = answerName
		}
		if questionType == "" {
			questionType = answerType
		}
		address := net.ParseIP(answerData)
		if address == nil || answerType == "A" && address.To4() == nil || answerType == "AAAA" && address.To4() != nil || answerType != "A" && answerType != "AAAA" {
			continue
		}
		domain := answerName
		if domain == "" {
			domain = question
		}
		if domain == "" {
			continue
		}
		canonicalAddress := address.String()
		identity := domain + "\x00" + canonicalAddress
		if resolutionKeys[identity] {
			continue
		}
		resolutionKeys[identity] = true
		resolutions = append(resolutions, map[string]any{"domain": domain, "address": canonicalAddress, "ttl": int(answer.TTL)})
	}
	record.RRName = question
	record.RRType = questionType
	record.RCode = strings.ToUpper(record.RCode)
	metadata["dns_type"] = record.Type
	metadata["dns_id"] = record.ID
	metadata["dns_rrname"] = question
	metadata["dns_rrtype"] = questionType
	metadata["dns_rcode"] = record.RCode
	metadata["dns_answers"] = answers
	// Keep the evidence-oriented Suricata keys above and also publish the
	// canonical native-capture contract consumed by storage.
	metadata["dns_question"] = question
	metadata["dns_question_type"] = questionType
	metadata["dns_response"] = strings.EqualFold(record.Type, "answer") || strings.EqualFold(record.Type, "response")
	metadata["dns_response_code"] = record.RCode
	if len(resolutions) > 0 {
		metadata["dns_resolutions"] = resolutions
	}
	return nil
}

func normalizeSuricataTLS(record *suricataTLS, metadata map[string]any) error {
	fields := map[string]*string{
		"tls.subject": &record.Subject, "tls.issuerdn": &record.Issuer, "tls.serial": &record.Serial,
		"tls.fingerprint": &record.Fingerprint, "tls.version": &record.Version, "tls.sni": &record.SNI,
		"tls.ja4": &record.JA4, "tls.ja4s": &record.JA4S,
		"tls.notbefore": &record.NotBefore, "tls.notafter": &record.NotAfter,
	}
	for label, pair := range fields {
		maximum := maximumAdapterTextBytes
		switch label {
		case "tls.sni":
			maximum = 253
		case "tls.version", "tls.notbefore", "tls.notafter":
			maximum = 128
		case "tls.serial", "tls.fingerprint":
			maximum = 512
		case "tls.ja4", "tls.ja4s":
			maximum = 192
		}
		value, err := boundedAdapterText(label, *pair, maximum)
		if err != nil {
			return err
		}
		*pair = value
	}
	if err := normalizeSuricataJA3("tls.ja3", &record.JA3); err != nil {
		return err
	}
	if err := normalizeSuricataJA3("tls.ja3s", &record.JA3S); err != nil {
		return err
	}
	if record.JA4 != "" && len(record.JA4) < 8 || record.JA4S != "" && len(record.JA4S) < 8 {
		return errors.New("Suricata TLS JA4 values must be between 8 and 192 bytes")
	}
	if record.SNI == "" && record.Fingerprint == "" && record.JA4 == "" && record.JA4S == "" {
		return errors.New("Suricata TLS event requires SNI, fingerprint, or JA4 metadata")
	}
	metadata["tls_subject"] = record.Subject
	metadata["tls_issuer"] = record.Issuer
	metadata["tls_serial"] = record.Serial
	metadata["tls_fingerprint"] = record.Fingerprint
	metadata["tls_version"] = record.Version
	serverName := strings.ToLower(strings.TrimSuffix(record.SNI, "."))
	metadata["tls_sni"] = serverName
	metadata["tls_server_name"] = serverName
	metadata["ja3"] = record.JA3.Hash
	metadata["ja3_string"] = record.JA3.String
	metadata["ja3s"] = record.JA3S.Hash
	metadata["ja3s_string"] = record.JA3S.String
	metadata["ja4"] = record.JA4
	metadata["ja4s"] = record.JA4S
	metadata["tls_not_before"] = record.NotBefore
	metadata["tls_not_after"] = record.NotAfter
	return nil
}

func normalizeSuricataJA3(label string, fingerprint *suricataJA3) error {
	var err error
	if fingerprint.Hash, err = boundedAdapterText(label+".hash", fingerprint.Hash, 192); err != nil {
		return err
	}
	if fingerprint.String, err = boundedAdapterText(label+".string", fingerprint.String, maximumAdapterTextBytes); err != nil {
		return err
	}
	return nil
}

func normalizeSuricataQUIC(record *suricataQUIC, metadata map[string]any) error {
	for label, pair := range map[string]*string{"quic.version": &record.Version, "quic.sni": &record.SNI, "quic.ua": &record.UserAgent, "quic.ja4": &record.JA4, "quic.ja4s": &record.JA4S} {
		maximum := 1024
		if label == "quic.sni" {
			maximum = 253
		} else if label == "quic.ja4" || label == "quic.ja4s" {
			maximum = 192
		}
		value, err := boundedAdapterText(label, *pair, maximum)
		if err != nil {
			return err
		}
		*pair = value
	}
	if record.JA4 != "" && len(record.JA4) < 8 || record.JA4S != "" && len(record.JA4S) < 8 {
		return errors.New("Suricata QUIC JA4 values must be between 8 and 192 bytes")
	}
	if record.Version == "" && record.SNI == "" && record.JA4 == "" {
		return errors.New("Suricata QUIC event requires version, SNI, or JA4 metadata")
	}
	metadata["quic_version"] = record.Version
	serverName := strings.ToLower(strings.TrimSuffix(record.SNI, "."))
	metadata["quic_sni"] = serverName
	metadata["quic_server_name"] = serverName
	metadata["quic_user_agent"] = record.UserAgent
	metadata["ja4"] = record.JA4
	metadata["ja4s"] = record.JA4S
	return nil
}

func normalizeSuricataDHCP(record *suricataDHCP, metadata map[string]any) error {
	for label, pair := range map[string]*string{"dhcp.type": &record.Type, "dhcp.assigned_ip": &record.AssignedIP, "dhcp.requested_ip": &record.RequestedIP, "dhcp.hostname": &record.Hostname, "dhcp.client_id": &record.ClientID} {
		value, err := boundedAdapterText(label, *pair, 512)
		if err != nil {
			return err
		}
		*pair = value
	}
	for label, value := range map[string]string{"assigned_ip": record.AssignedIP, "requested_ip": record.RequestedIP} {
		if value != "" && net.ParseIP(value) == nil {
			return fmt.Errorf("dhcp.%s is invalid", label)
		}
	}
	mac, err := net.ParseMAC(strings.TrimSpace(record.ClientMAC))
	if record.Type == "" || err != nil {
		return errors.New("Suricata DHCP event requires type and client_mac")
	}
	record.ClientMAC = strings.ToLower(mac.String())
	metadata["dhcp_type"] = record.Type
	metadata["dhcp_client_mac"] = record.ClientMAC
	metadata["dhcp_assigned_ip"] = record.AssignedIP
	metadata["dhcp_requested_ip"] = record.RequestedIP
	metadata["dhcp_hostname"] = record.Hostname
	metadata["dhcp_client_id"] = record.ClientID
	metadata["dhcp_lease_seconds"] = record.LeaseTime
	return nil
}

func normalizeSuricataFileInfo(record *suricataFileInfo, metadata map[string]any) error {
	for label, pair := range map[string]*string{"fileinfo.filename": &record.Filename, "fileinfo.state": &record.State, "fileinfo.md5": &record.MD5, "fileinfo.sha1": &record.SHA1, "fileinfo.sha256": &record.SHA256, "fileinfo.magic": &record.Magic} {
		value, err := boundedAdapterText(label, *pair, maximumAdapterTextBytes)
		if err != nil {
			return err
		}
		*pair = value
	}
	if record.Filename == "" && record.SHA256 == "" {
		return errors.New("Suricata fileinfo requires filename or sha256")
	}
	for label, hash := range map[string]string{"md5": record.MD5, "sha1": record.SHA1, "sha256": record.SHA256} {
		if hash != "" && !isLowerHex(hash, map[string]int{"md5": 32, "sha1": 40, "sha256": 64}[label]) {
			return fmt.Errorf("fileinfo.%s is not a canonical lowercase hex digest", label)
		}
	}
	metadata["file_name"] = record.Filename
	metadata["file_size"] = record.Size
	metadata["file_state"] = record.State
	metadata["file_md5"] = record.MD5
	metadata["file_sha1"] = record.SHA1
	metadata["file_sha256"] = record.SHA256
	metadata["file_magic"] = record.Magic
	metadata["file_gaps"] = record.Gaps
	metadata["content_retained"] = false
	return nil
}

func normalizeSuricataProtocol(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "tcp", "udp", "icmp", "icmpv6":
		return strings.ToLower(strings.TrimSpace(value))
	case "ipv6-icmp":
		return "icmpv6"
	default:
		return ""
	}
}

func boundedAdapterText(label, value string, maximum int) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) > maximum || !utf8.ValidString(value) {
		return "", fmt.Errorf("%s exceeds the %d-byte UTF-8 limit", label, maximum)
	}
	for _, character := range value {
		if character < 0x20 {
			return "", fmt.Errorf("%s contains control characters", label)
		}
	}
	return value, nil
}

func adapterVersion(options Options) string {
	version := strings.TrimSpace(options.Version)
	if version == "" {
		return "unknown"
	}
	return version
}

func isLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, character := range value {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}
