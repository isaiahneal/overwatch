package flows

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var ErrTableFull = errors.New("flow table is full")

type endpoint struct {
	ip   string
	port uint16
}

type directionTotals struct {
	packets   uint64
	bytes     uint64
	tcpFlags  uint16
	direction string
}

type entry struct {
	key       string
	base      contracts.Event
	firstSeen time.Time
	lastSeen  time.Time
	forward   directionTotals
	reverse   directionTotals
}

// Aggregator is a bounded, deterministic, bidirectional flow table. It retains
// metadata only and emits normalized aggregate events on idle/active expiry or
// forced shutdown flush.
type Aggregator struct {
	mu            sync.Mutex
	maximum       int
	idleTimeout   time.Duration
	activeTimeout time.Duration
	table         map[string]*entry
}

func New(maximum int, idleTimeout, activeTimeout time.Duration) (*Aggregator, error) {
	if maximum < 1 || idleTimeout <= 0 || activeTimeout < idleTimeout {
		return nil, errors.New("flow limits require maximum > 0 and active timeout >= idle timeout > 0")
	}
	return &Aggregator{maximum: maximum, idleTimeout: idleTimeout, activeTimeout: activeTimeout, table: make(map[string]*entry, min(maximum, 4096))}, nil
}

// Add updates one flow and returns any entries expired by this event's clock.
// If the table remains full after expiry, the new flow is rejected explicitly.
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
			return flushed, ErrTableFull
		}
		base := event
		if !forward {
			base.Source, base.Destination = base.Destination, base.Source
		}
		base.Metadata = cloneMetadata(event.Metadata)
		setInitiatorMetadata(base.Metadata, event)
		item = &entry{key: key, base: base, firstSeen: event.ObservedAt, lastSeen: event.ObservedAt}
		item.base.Packets, item.base.Bytes, item.base.TCPFlags = 0, 0, 0
		aggregator.table[key] = item
	} else if metadataBool(item.base.Metadata, "flow_initiator_inferred") && reliableInitiator(event) {
		setInitiatorMetadata(item.base.Metadata, event)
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
	keys := make([]string, 0, len(aggregator.table))
	for key := range aggregator.table {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return aggregator.flushKeysLocked(keys)
}

func (aggregator *Aggregator) Len() int {
	aggregator.mu.Lock()
	defer aggregator.mu.Unlock()
	return len(aggregator.table)
}

func (aggregator *Aggregator) flushExpiredLocked(now time.Time) []contracts.Event {
	keys := make([]string, 0)
	for key, item := range aggregator.table {
		if now.Sub(item.lastSeen) >= aggregator.idleTimeout || item.lastSeen.Sub(item.firstSeen) >= aggregator.activeTimeout {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return aggregator.flushKeysLocked(keys)
}

func (aggregator *Aggregator) flushKeysLocked(keys []string) []contracts.Event {
	result := make([]contracts.Event, 0, len(keys)*2)
	for _, key := range keys {
		item, ok := aggregator.table[key]
		if !ok {
			continue
		}
		result = append(result, item.events()...)
		delete(aggregator.table, key)
	}
	return result
}

func (item *entry) events() []contracts.Event {
	result := make([]contracts.Event, 0, 2)
	appendDirection := func(label string, totals directionTotals, reverse bool) {
		if totals.packets == 0 && totals.bytes == 0 {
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
		digest := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", item.key, item.firstSeen.UTC().Format(time.RFC3339Nano), item.lastSeen.UTC().Format(time.RFC3339Nano), label)))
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
	a := endpoint{event.Source.IP, event.Source.Port}
	b := endpoint{event.Destination.IP, event.Destination.Port}
	forward := true
	if b.ip < a.ip || (b.ip == a.ip && b.port < a.port) {
		a, b = b, a
		forward = false
	}
	return fmt.Sprintf("%s|%s|%s:%d|%s:%d|%d", event.SensorID, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN), forward
}

func cloneMetadata(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+6)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func setInitiatorMetadata(metadata map[string]any, event contracts.Event) {
	metadata["flow_initiator_ip"] = event.Source.IP
	metadata["flow_initiator_port"] = int(event.Source.Port)
	metadata["flow_initiator_inferred"] = !reliableInitiator(event)
}

func reliableInitiator(event contracts.Event) bool {
	if !strings.EqualFold(event.Transport, "tcp") {
		return true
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
