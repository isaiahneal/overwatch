package adapters

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkSuricataEVEParsing measures the bounded metadata normalization
// path for every supported EVE type using the checked-in synthetic fixtures.
func BenchmarkSuricataEVEParsing(b *testing.B) {
	for _, eventType := range []string{"alert", "flow", "dns", "tls", "quic", "anomaly", "stats", "dhcp", "fileinfo"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "suricata", eventType+".json"))
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("%s_%d_bytes", eventType, len(raw)), func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for index := 0; index < b.N; index++ {
				if _, parseErr := ParseSuricataEVE(raw, Options{SensorID: "sensor-benchmark", Version: "8.0"}); parseErr != nil {
					b.Fatal(parseErr)
				}
			}
		})
	}
}
