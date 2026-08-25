package command

import (
	"errors"
	"fmt"
	"sync"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

// sensorDeliveryQueue is the sensor's bounded handoff between capture/parser
// work and control-plane delivery. A full queue applies backpressure; it never
// discards an event. Enqueue returns success only after the delivery worker has
// crossed the durable spool boundary. A terminal persistence failure rejects
// every later buffered caller without consuming its event as accepted work.
type sensorDeliveryQueue struct {
	events  chan queuedSensorEvent
	failed  chan struct{}
	done    chan struct{}
	metrics *sensorRuntimeMetrics

	mu       sync.Mutex
	err      error
	closed   bool
	failOne  sync.Once
	closeOne sync.Once
	pending  sync.WaitGroup
}

type queuedSensorEvent struct {
	event  contracts.Event
	result chan error
}

var errSensorDeliveryQueueClosed = errors.New("sensor delivery queue is closed")

func newSensorDeliveryQueue(capacity int, metrics *sensorRuntimeMetrics, deliver func(contracts.Event) error) *sensorDeliveryQueue {
	queue := &sensorDeliveryQueue{
		events:  make(chan queuedSensorEvent, max(1, capacity)),
		failed:  make(chan struct{}),
		done:    make(chan struct{}),
		metrics: metrics,
	}
	go func() {
		defer close(queue.done)
		var terminalErr error
		for queued := range queue.events {
			queue.metrics.SetEventQueueEntries(len(queue.events))
			if terminalErr == nil {
				terminalErr = deliver(queued.event)
			}
			if terminalErr != nil {
				queue.mu.Lock()
				if queue.err == nil {
					queue.err = fmt.Errorf("deliver queued sensor event: %w", terminalErr)
				}
				terminalErr = queue.err
				queue.mu.Unlock()
				queue.failOne.Do(func() { close(queue.failed) })
			}
			queued.result <- terminalErr
			close(queued.result)
			queue.pending.Done()
		}
		queue.metrics.SetEventQueueEntries(0)
	}()
	return queue
}

func (queue *sensorDeliveryQueue) Enqueue(event contracts.Event) error {
	queue.mu.Lock()
	if queue.closed {
		err := queue.err
		queue.mu.Unlock()
		if err != nil {
			return err
		}
		return errSensorDeliveryQueueClosed
	}
	if queue.err != nil {
		err := queue.err
		queue.mu.Unlock()
		return err
	}
	queue.pending.Add(1)
	queue.mu.Unlock()

	queued := queuedSensorEvent{event: event, result: make(chan error, 1)}
	select {
	case queue.events <- queued:
		queue.metrics.SetEventQueueEntries(len(queue.events))
	case <-queue.failed:
		queue.pending.Done()
		return queue.Err()
	}
	return <-queued.result
}

func (queue *sensorDeliveryQueue) Wait() error {
	queue.pending.Wait()
	return queue.Err()
}

func (queue *sensorDeliveryQueue) Err() error {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	return queue.err
}

func (queue *sensorDeliveryQueue) Close() error {
	queue.closeOne.Do(func() {
		queue.mu.Lock()
		queue.closed = true
		queue.mu.Unlock()
		_ = queue.Wait()
		close(queue.events)
		<-queue.done
	})
	return queue.Err()
}
