package events

import "testing"

func TestSlowSubscriberIsDisconnected(t *testing.T) {
	bus := NewBus(1)
	subscription := bus.Subscribe()
	bus.Publish("first", 1)
	bus.Publish("second", 2)
	if _, ok := <-subscription.C; !ok {
		// The buffered first message may be discarded when the subscriber closes;
		// closure is the required bounded behavior.
		return
	}
	if _, ok := <-subscription.C; ok {
		t.Fatal("slow subscriber remained connected")
	}
}
