package flows

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkFlowAggregationWorkload measures complete, fixed-size batches at
// the representative scales used by the v1.2 release gate. Each observation
// has a distinct canonical flow key. The production default capacity bounds
// resident state at 2,048 entries, so the larger cases also exercise partial
// least-recently-active flushing rather than allocating an unbounded table.
func BenchmarkFlowAggregationWorkload(b *testing.B) {
	for _, flowCount := range []int{1_000, 10_000, 100_000} {
		b.Run(fmt.Sprintf("flows_%d", flowCount), func(b *testing.B) {
			b.ReportAllocs()
			base := time.Unix(1_700_000_000, 0).UTC()
			for iteration := 0; iteration < b.N; iteration++ {
				aggregator, err := New(2_048, time.Hour, 2*time.Hour)
				if err != nil {
					b.Fatal(err)
				}
				flushed := 0
				for index := 0; index < flowCount; index++ {
					source := fmt.Sprintf("10.%d.%d.%d", index>>16&0xff, index>>8&0xff, index&0xff)
					event := flowEvent(base, source, "203.0.113.10", uint16(1_024+index%60_000), 443)
					events, addErr := aggregator.Add(event)
					if addErr != nil {
						b.Fatal(addErr)
					}
					flushed += len(events)
				}
				flushed += len(aggregator.FlushAll())
				if flushed != flowCount {
					b.Fatalf("flushed=%d want=%d", flushed, flowCount)
				}
			}
		})
	}
}

// BenchmarkFlowTableCapacityPressure isolates the steady-state saturated
// table: every new canonical flow forces one deterministic partial flush while
// resident memory remains capped at the configured 2,048 entries.
func BenchmarkFlowTableCapacityPressure(b *testing.B) {
	const capacity = 2_048
	base := time.Unix(1_700_000_000, 0).UTC()
	aggregator, err := New(capacity, time.Hour, 2*time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	for index := 0; index < capacity; index++ {
		event := flowEvent(base, fmt.Sprintf("10.0.%d.%d", index>>8, index&0xff), "203.0.113.10", uint16(10_000+index), 443)
		if _, addErr := aggregator.Add(event); addErr != nil {
			b.Fatal(addErr)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		event := flowEvent(base, fmt.Sprintf("10.%d.%d.%d", 1+(index>>16)&0xff, index>>8&0xff, index&0xff), "203.0.113.20", uint16(1_024+index%60_000), 443)
		flushed, addErr := aggregator.Add(event)
		if addErr != nil {
			b.Fatal(addErr)
		}
		if len(flushed) != 1 {
			b.Fatalf("capacity add flushed=%d want=1", len(flushed))
		}
	}
}
