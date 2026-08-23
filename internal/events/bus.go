package events

import (
	"encoding/json"
	"sync"
)

type Message struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type Subscription struct {
	C      <-chan []byte
	cancel func()
}

func (subscription Subscription) Close() { subscription.cancel() }

// Bus is a bounded best-effort live-update fanout. Durable truth remains in
// PostgreSQL; a slow SSE client is disconnected instead of blocking ingestion.
type Bus struct {
	mu          sync.Mutex
	nextID      uint64
	subscribers map[uint64]chan []byte
	capacity    int
}

func NewBus(capacity int) *Bus {
	if capacity < 1 {
		capacity = 16
	}
	return &Bus{subscribers: map[uint64]chan []byte{}, capacity: capacity}
}

func (bus *Bus) Publish(kind string, data any) {
	payload, err := json.Marshal(Message{Type: kind, Data: data})
	if err != nil {
		return
	}
	bus.mu.Lock()
	defer bus.mu.Unlock()
	for id, channel := range bus.subscribers {
		select {
		case channel <- payload:
		default:
			close(channel)
			delete(bus.subscribers, id)
		}
	}
}

func (bus *Bus) Subscribe() Subscription {
	bus.mu.Lock()
	defer bus.mu.Unlock()
	bus.nextID++
	id := bus.nextID
	channel := make(chan []byte, bus.capacity)
	bus.subscribers[id] = channel
	return Subscription{C: channel, cancel: func() {
		bus.mu.Lock()
		defer bus.mu.Unlock()
		if existing, ok := bus.subscribers[id]; ok {
			delete(bus.subscribers, id)
			close(existing)
		}
	}}
}
