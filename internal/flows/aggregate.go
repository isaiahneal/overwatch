package flows

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/communityid"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

// ErrTableFull is retained for source compatibility. Add no longer returns it;
// capacity pressure produces an explicit partial flush instead.
var ErrTableFull = errors.New("flow table is full")

const (
	FlushReasonIdleTimeout   = "idle-timeout"
	FlushReasonActiveTimeout = "active-timeout"
	FlushReasonCapacity      = "capacity"
	FlushReasonShutdown      = "shutdown"
	FlushReasonManual        = "manual"

	// A DNS packet can carry many answers, and a long-lived UDP flow can carry
	// many packets. Keep only a small, deterministic prefix of unique
	// domain/address pairs so aggregation remains bounded independently of flow
	// duration.
	maximumFlowDNSResolutions = 32
)

var flowScalarMetadataKeys = []string{
	"application_protocol",
	"discovery_protocol",
	"dns_id",
	"dns_question",
	"dns_question_type",
	"dns_response_code",
	"tls_client_hello",
	"tls_client_hello_version",
	"tls_server_name",
	"dhcp_transaction_id",
	"dhcp_client_mac",
	"dhcp_assigned_ip",
	"dhcp_type",
	"dhcp_server_ip",
}

// Stats is a bounded snapshot of flow-table pressure. CapacityFlushes counts
// evicted bidirectional entries, not the number of directional events emitted.
type Stats struct {
	Current         int     `json:"current"`
	Capacity        int     `json:"capacity"`
	Utilization     float64 `json:"utilization"`
	CapacityFlushes uint64  `json:"capacity_flushes"`
}

type endpoint struct {
	ip   string
	port uint16
}

type directionTotals struct {
	packets   uint64
	bytes     uint64
	tcpFlags  uint16
	direction string
	observed  bool
}

type entry struct {
	key       string
	base      contracts.Event
	firstSeen time.Time
	lastSeen  time.Time
	forward   directionTotals
	reverse   directionTotals
}

type flushSemantics struct {
	reason          string
	partial         bool
	captureComplete bool
}

var (
	idleFlush     = flushSemantics{reason: FlushReasonIdleTimeout, captureComplete: true}
	activeFlush   = flushSemantics{reason: FlushReasonActiveTimeout, partial: true}
	capacityFlush = flushSemantics{reason: FlushReasonCapacity, partial: true}
	shutdownFlush = flushSemantics{reason: FlushReasonShutdown, partial: true}
	manualFlush   = flushSemantics{reason: FlushReasonManual, partial: true}
)

// Aggregator is a bounded, deterministic, bidirectional flow table. It retains
// metadata only and emits normalized aggregate events on idle/active expiry or
// forced shutdown flush.
type Aggregator struct {
	mu              sync.Mutex
	maximum         int
	idleTimeout     time.Duration
	activeTimeout   time.Duration
	table           map[string]*entry
	capacityFlushes uint64
}

func New(maximum int, idleTimeout, activeTimeout time.Duration) (*Aggregator, error) {
	if maximum < 1 || idleTimeout <= 0 || activeTimeout < idleTimeout {
		return nil, errors.New("flow limits require maximum > 0 and active timeout >= idle timeout > 0")
	}
	return &Aggregator{maximum: maximum, idleTimeout: idleTimeout, activeTimeout: activeTimeout, table: make(map[string]*entry, min(maximum, 4096))}, nil
}

// Add updates one flow and returns entries expired by this event's clock. When
// a new flow arrives at capacity, the least-recently-active entry is flushed
// deterministically instead of dropping the new observation.
func (aggregator *Aggregator) Add(event contracts.Event) ([]contracts.Event, error) {
	if event.Source.IP == "" || event.Destination.IP == "" || event.Transport == "" || event.ObservedAt.IsZero() {
		return nil, errors.New("flow event requires endpoints, transport, and observed_at")
	}
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	flushed := aggregator.flushExpiredLocked(event.ObservedAt)
	key, forward := canonicalKey(event)
	item := aggregator.table[key]
	if item == nil {
		if len(aggregator.table) >= aggregator.maximum {
			flushed = append(flushed, aggregator.flushCapacityLocked()...)
		}
		base := event
		if !forward {
			base.Source, base.Destination = base.Destination, base.Source
		}
		base.Metadata = make(map[string]any, len(flowScalarMetadataKeys)+12)
		mergeFlowMetadata(base.Metadata, event.Metadata)
		normalizeFlowIdentifiers(&base, event)
		if base.CommunityID == "" {
			base.CommunityID = communityid.FlowV1(event.Source.IP, event.Destination.IP, event.Source.Port, event.Destination.Port, event.Transport)
		}
		if base.CommunityID != "" {
			base.Metadata["community_id"] = base.CommunityID
			base.Metadata["community_flow_id"] = base.CommunityID
		}
		setInitiatorMetadata(base.Metadata, event)
		item = &entry{key: key, base: base, firstSeen: event.ObservedAt, lastSeen: event.ObservedAt}
		item.base.Packets, item.base.Bytes, item.base.TCPFlags = 0, 0, 0
		aggregator.table[key] = item
	} else {
		mergeFlowMetadata(item.base.Metadata, event.Metadata)
		normalizeFlowIdentifiers(&item.base, event)
		if metadataBool(item.base.Metadata, "flow_initiator_inferred") && reliableInitiator(event) {
			setInitiatorMetadata(item.base.Metadata, event)
		}
	}
	if event.ObservedAt.Before(item.firstSeen) {
		item.firstSeen = event.ObservedAt
	}
	if event.ObservedAt.After(item.lastSeen) {
		item.lastSeen = event.ObservedAt
	}
	totals := &item.forward
	if !forward {
		totals = &item.reverse
	}
	totals.packets += event.Packets
	totals.bytes += event.Bytes
	totals.tcpFlags |= event.TCPFlags
	totals.observed = true
	if totals.direction == "" {
		totals.direction = event.Direction
	}
	return flushed, nil
}

func (aggregator *Aggregator) FlushExpired(now time.Time) []contracts.Event {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return aggregator.flushExpiredLocked(now)
}

func (aggregator *Aggregator) FlushAll() []contracts.Event {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return aggregator.flushAllLocked(shutdownFlush)
}

// FlushManual emits a deterministic operator-requested partial snapshot while
// preserving FlushAll's shutdown semantics for existing callers.
func (aggregator *Aggregator) FlushManual() []contracts.Event {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return aggregator.flushAllLocked(manualFlush)
}

func (aggregator *Aggregator) flushAllLocked(semantics flushSemantics) []contracts.Event {
	keys := make([]string, 0, len(aggregator.table))
	for key := range aggregator.table {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return aggregator.flushKeysLocked(keys, semantics)
}

func (aggregator *Aggregator) Len() int {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return len(aggregator.table)
}

// Stats returns a consistent pressure snapshot without exposing the table.
func (aggregator *Aggregator) Stats() Stats {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	current := len(aggregator.table)
	return Stats{
		Current:         current,
		Capacity:        aggregator.maximum,
		Utilization:     float64(current) / float64(aggregator.maximum),
		CapacityFlushes: aggregator.capacityFlushes,
	}
}

func (aggregator *Aggregator) flushExpiredLocked(now time.Time) []contracts.Event {
	idleKeys := make([]string, 0)
	activeKeys := make([]string, 0)
	for key, item := range aggregator.table {
		if now.Sub(item.lastSeen) >= aggregator.idleTimeout {
			idleKeys = append(idleKeys, key)
		} else if now.Sub(item.firstSeen) >= aggregator.activeTimeout {
			activeKeys = append(activeKeys, key)
		}
	}
	sort.Strings(idleKeys)
	sort.Strings(activeKeys)
	result := aggregator.flushKeysLocked(idleKeys, idleFlush)
	return append(result, aggregator.flushKeysLocked(activeKeys, activeFlush)...)
}

func (aggregator *Aggregator) flushCapacityLocked() []contracts.Event {
	var candidate *entry
	for _, item := range aggregator.table {
		if candidate == nil || item.lastSeen.Before(candidate.lastSeen) ||
			(item.lastSeen.Equal(candidate.lastSeen) && (item.firstSeen.Before(candidate.firstSeen) ||
				(item.firstSeen.Equal(candidate.firstSeen) && item.key < candidate.key))) {
			candidate = item
		}
	}
	if candidate == nil {
		return nil
	}
	aggregator.capacityFlushes++
	return aggregator.flushKeysLocked([]string{candidate.key}, capacityFlush)
}

func (aggregator *Aggregator) flushKeysLocked(keys []string, semantics flushSemantics) []contracts.Event {
	result := make([]contracts.Event, 0, len(keys)*2)
	for _, key := range keys {
		item, ok := aggregator.table[key]
		if !ok {
			continue
		}
		result = append(result, item.events(semantics)...)
		delete(aggregator.table, key)
	}
	return result
}

func (item *entry) events(semantics flushSemantics) []contracts.Event {
	result := make([]contracts.Event, 0, 2)
	appendDirection := func(label string, totals directionTotals, reverse bool) {
		if !totals.observed {
			return
		}
		event := item.base
		if reverse {
			event.Source, event.Destination = event.Destination, event.Source
		}
		event.ObservedAt = item.lastSeen
		event.Packets, event.Bytes, event.TCPFlags = totals.packets, totals.bytes, totals.tcpFlags
		event.Direction = totals.direction
		event.Observation = "flow-aggregate/pcap"
		event.Metadata = cloneMetadata(event.Metadata)
		event.Metadata["flow_first_seen"] = item.firstSeen.UTC().Format(time.RFC3339Nano)
		event.Metadata["flow_last_seen"] = item.lastSeen.UTC().Format(time.RFC3339Nano)
		event.Metadata["aggregate_direction"] = label
		event.Metadata["partial"] = semantics.partial
		event.Metadata["capture_complete"] = semantics.captureComplete
		event.Metadata["flush_reason"] = semantics.reason
		event.Partial = semantics.partial
		event.CaptureComplete = semantics.captureComplete
		event.FlushReason = semantics.reason
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s", item.key, item.firstSeen.UTC().Format(time.RFC3339Nano), item.lastSeen.UTC().Format(time.RFC3339Nano), label, semantics.reason)))
		identifier := hex.EncodeToString(digest[:16])
		event.EventID = "evt-flow-" + identifier
		event.IdempotencyKey = event.SensorID + ":flow:" + identifier
		result = append(result, event)
	}
	appendDirection("forward", item.forward, false)
	appendDirection("reverse", item.reverse, true)
	return result
}

func canonicalKey(event contracts.Event) (string, bool) {
	a := endpoint{canonicalFlowIP(event.Source.IP), event.Source.Port}
	b := endpoint{canonicalFlowIP(event.Destination.IP), event.Destination.Port}
	forward := true
	if b.ip < a.ip || (b.ip == a.ip && b.port < a.port) {
		a, b = b, a
		forward = false
	}
	return fmt.Sprintf("%s|%s|%s:%d|%s:%d|%d", event.SensorID, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN), forward
}

func canonicalFlowIP(value string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return strings.TrimSpace(value)
	}
	return address.Unmap().String()
}

func cloneMetadata(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+6)
	for key, value := range source {
		result[key] = value
	}
	return result
}

// mergeFlowMetadata copies only protocol facts produced by native capture.
// Arbitrary packet metadata is intentionally excluded: a stream of packets
// must not expand the aggregate map or smuggle payload-shaped values past the
// metadata-only privacy boundary. Scalar facts use first-nonempty semantics;
// response metadata is monotonic and DNS resolutions are deduplicated under a
// hard cap.
func mergeFlowMetadata(destination, source map[string]any) {
	if len(source) == 0 {
		return
	}
	for _, key := range flowScalarMetadataKeys {
		if !flowMetadataEmpty(destination[key]) {
			continue
		}
		if value, ok := boundedFlowMetadataValue(key, source[key]); ok {
			destination[key] = value
		}
	}

	previouslyResponse := metadataBool(destination, "dns_response")
	if response, ok := source["dns_response"].(bool); ok {
		if _, exists := destination["dns_response"]; !exists || response {
			destination["dns_response"] = response
		}
		// A response code carried by an actual answer is stronger than the
		// placeholder code in the preceding query. Preserve the first answer
		// code if retransmissions follow.
		if response && !previouslyResponse {
			if value, valid := boundedFlowMetadataValue("dns_response_code", source["dns_response_code"]); valid {
				destination["dns_response_code"] = value
			}
		}
	}
	mergeFlowDNSResolutions(destination, source)
	if _, exists := destination["dhcp_dns_servers"]; !exists {
		if servers := boundedFlowDNSServers(source["dhcp_dns_servers"]); len(servers) > 0 {
			destination["dhcp_dns_servers"] = servers
		}
	}
}

func boundedFlowMetadataValue(key string, value any) (any, bool) {
	switch key {
	case "application_protocol", "discovery_protocol", "dns_question_type", "dns_response_code", "tls_client_hello_version", "dhcp_type":
		return boundedFlowString(value, 128)
	case "dns_question", "tls_server_name":
		return boundedFlowString(value, 253)
	case "dhcp_client_mac", "dhcp_assigned_ip", "dhcp_server_ip":
		return boundedFlowString(value, 64)
	case "dns_id", "dhcp_transaction_id":
		switch value.(type) {
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			return value, true
		}
	case "tls_client_hello":
		if typed, ok := value.(bool); ok {
			return typed, true
		}
	}
	return nil, false
}

func boundedFlowString(value any, maximum int) (string, bool) {
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	text = strings.TrimSpace(text)
	if text == "" || len(text) > maximum {
		return "", false
	}
	return text, true
}

func flowMetadataEmpty(value any) bool {
	if value == nil {
		return true
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) == ""
	}
	return false
}

func mergeFlowDNSResolutions(destination, source map[string]any) {
	merged := make([]map[string]any, 0, maximumFlowDNSResolutions)
	seen := make(map[string]bool, maximumFlowDNSResolutions)
	appendItems := func(value any) {
		if len(merged) >= maximumFlowDNSResolutions {
			return
		}
		var items []map[string]any
		switch typed := value.(type) {
		case []map[string]any:
			items = typed
		case []any:
			items = make([]map[string]any, 0, min(len(typed), maximumFlowDNSResolutions))
			for _, item := range typed {
				if object, ok := item.(map[string]any); ok {
					items = append(items, object)
					if len(items) == maximumFlowDNSResolutions {
						break
					}
				}
			}
		default:
			return
		}
		for _, item := range items {
			resolution, identity, ok := boundedFlowDNSResolution(item)
			if !ok || seen[identity] {
				continue
			}
			seen[identity] = true
			merged = append(merged, resolution)
			if len(merged) == maximumFlowDNSResolutions {
				break
			}
		}
	}
	appendItems(destination["dns_resolutions"])
	appendItems(source["dns_resolutions"])
	if len(merged) > 0 {
		destination["dns_resolutions"] = merged
	}
}

func boundedFlowDNSResolution(source map[string]any) (map[string]any, string, bool) {
	domain, ok := boundedFlowString(source["domain"], 253)
	if !ok || strings.HasPrefix(strings.ToLower(domain), "sha256:") {
		return nil, "", false
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	addressText, ok := boundedFlowString(source["address"], 64)
	if !ok {
		return nil, "", false
	}
	address := net.ParseIP(addressText)
	if address == nil {
		return nil, "", false
	}
	canonicalAddress := address.String()
	ttl := boundedFlowTTL(source["ttl"])
	return map[string]any{"domain": domain, "address": canonicalAddress, "ttl": ttl}, domain + "\x00" + canonicalAddress, true
}

func boundedFlowTTL(value any) int {
	var ttl uint64
	valid := true
	switch typed := value.(type) {
	case int:
		if typed >= 0 {
			ttl = uint64(typed)
		} else {
			valid = false
		}
	case int64:
		if typed >= 0 {
			ttl = uint64(typed)
		} else {
			valid = false
		}
	case uint:
		ttl = uint64(typed)
	case uint16:
		ttl = uint64(typed)
	case uint32:
		ttl = uint64(typed)
	case uint64:
		ttl = typed
	case float64:
		if typed >= 0 && math.Trunc(typed) == typed && typed <= float64(^uint64(0)) {
			ttl = uint64(typed)
		} else {
			valid = false
		}
	default:
		valid = false
	}
	if !valid {
		return 300
	}
	if ttl > 604800 {
		return 604800
	}
	return int(ttl)
}

func boundedFlowDNSServers(value any) []string {
	const maximumServers = 8
	var values []string
	switch typed := value.(type) {
	case []string:
		values = typed
	case []any:
		values = make([]string, 0, min(len(typed), maximumServers))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				values = append(values, text)
			}
			if len(values) == maximumServers {
				break
			}
		}
	}
	result := make([]string, 0, min(len(values), maximumServers))
	seen := make(map[string]bool, maximumServers)
	for _, value := range values {
		address := net.ParseIP(strings.TrimSpace(value))
		if address == nil || seen[address.String()] {
			continue
		}
		seen[address.String()] = true
		result = append(result, address.String())
		if len(result) == maximumServers {
			break
		}
	}
	return result
}

func normalizeFlowIdentifiers(base *contracts.Event, event contracts.Event) {
	if len(base.CommunityID) > 192 {
		base.CommunityID = ""
	}
	if base.CommunityID == "" {
		base.CommunityID = firstBoundedFlowString(192, event.CommunityID, metadataStringValue(event.Metadata, "community_id"), metadataStringValue(event.Metadata, "community_flow_id"))
	}
	if base.CommunityID != "" {
		base.Metadata["community_id"] = base.CommunityID
		base.Metadata["community_flow_id"] = base.CommunityID
	}
	if len(base.JA4) < 8 || len(base.JA4) > 192 {
		base.JA4 = ""
	}
	if base.JA4 == "" {
		base.JA4 = firstBoundedFlowString(192, event.JA4, metadataStringValue(event.Metadata, "ja4"), metadataStringValue(event.Metadata, "ja4_fingerprint"))
		if len(base.JA4) < 8 {
			base.JA4 = ""
		}
	}
	if base.JA4 != "" {
		base.Metadata["ja4"] = base.JA4
	}
}

func firstBoundedFlowString(maximum int, values ...string) string {
	for _, value := range values {
		if bounded, ok := boundedFlowString(value, maximum); ok {
			return bounded
		}
	}
	return ""
}

func metadataStringValue(metadata map[string]any, key string) string {
	value, _ := metadata[key].(string)
	return value
}

func setInitiatorMetadata(metadata map[string]any, event contracts.Event) {
	initiator := event.Source
	if response, present := event.Metadata["dns_response"].(bool); present && response {
		initiator = event.Destination
	}
	metadata["flow_initiator_ip"] = initiator.IP
	metadata["flow_initiator_port"] = int(initiator.Port)
	metadata["flow_initiator_inferred"] = !reliableInitiator(event)
}

func reliableInitiator(event contracts.Event) bool {
	if _, present := event.Metadata["dns_response"].(bool); present {
		// DNS's QR bit establishes query/response roles without relying on which
		// datagram happened to be captured first.
		return true
	}
	if !strings.EqualFold(event.Transport, "tcp") {
		// A first-seen UDP or other non-handshake packet may be a response from a
		// midstream capture. Preserve the endpoint ordering, but keep the role
		// explicitly inferred until an adapter supplies stronger direction facts.
		return false
	}
	const (
		tcpSYN = uint16(2)
		tcpACK = uint16(16)
	)
	return event.TCPFlags&tcpSYN != 0 && event.TCPFlags&tcpACK == 0
}

func metadataBool(metadata map[string]any, key string) bool {
	value, _ := metadata[key].(bool)
	return value
}
