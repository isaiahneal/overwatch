package command

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const sensorReplayBatchLimit = 64

func boundedSensorReplayLimit(queueCapacity int) int {
	return min(max(1, queueCapacity), sensorReplayBatchLimit)
}

// durableSensorDelivery writes every event to disk before attempting network
// delivery. Replaying from that single ordered source prevents a newly captured
// event from bypassing evidence accumulated during an outage.
type durableSensorDelivery struct {
	ctx         context.Context
	spool       *spool.Spool
	replayLimit int
	metrics     *sensorRuntimeMetrics
	send        func(context.Context, contracts.Event) error
	report      func(error)
}

func (delivery durableSensorDelivery) Deliver(event contracts.Event) error {
	if err := delivery.spool.Enqueue(event); err != nil {
		if errors.Is(err, spool.ErrFull) {
			return fmt.Errorf("%w; backpressure stopped capture rather than dropping old evidence", err)
		}
		return fmt.Errorf("persist sensor event before delivery: %w", err)
	}

	var transportErr error
	_, replayErr := delivery.spool.ReplayLimit(delivery.ctx, max(1, delivery.replayLimit), func(ctx context.Context, queued contracts.Event) error {
		if err := delivery.send(ctx, queued); err != nil {
			transportErr = err
			return err
		}
		delivery.metrics.MarkDelivered(queued, time.Now().UTC())
		return nil
	})
	if replayErr == nil {
		return nil
	}
	if transportErr != nil {
		if delivery.report != nil {
			delivery.report(fmt.Errorf("control plane unavailable; ordered evidence remains in the durable spool: %w", transportErr))
		}
		return nil
	}
	if errors.Is(replayErr, context.Canceled) && delivery.ctx.Err() != nil {
		// Shutdown may cancel transport while the event is already durable.
		return nil
	}
	return fmt.Errorf("replay durable sensor spool: %w", replayErr)
}
