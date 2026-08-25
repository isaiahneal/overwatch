//go:build !libpcap

package capture

import (
	"context"
	"errors"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func backendCapability() Capability {
	return Capability{Backend: "fixture-only", Available: false, Diagnostic: "live capture is not compiled in; rebuild the macOS or Linux sensor with -tags libpcap after installing libpcap headers, or use PCAP replay for validation"}
}

func probeInterfaceOpen(string) error {
	return errors.New("live packet capture unavailable in this build")
}

type systemBackend struct{}

func (systemBackend) Capture(context.Context, LiveOptions, func(contracts.Event) error) error {
	return errors.New("live packet capture unavailable in this build; no synthetic capture state was reported")
}

func NewLiveBackend() LiveBackend { return systemBackend{} }
