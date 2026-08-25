package capture

import (
	"context"
	"net"
	"runtime"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Capability struct {
	OS               string   `json:"os"`
	Backend          string   `json:"backend"`
	Interfaces       []string `json:"interfaces"`
	PrivilegesLikely bool     `json:"privileges_likely"`
	Available        bool     `json:"available"`
	Diagnostic       string   `json:"diagnostic"`
}

type LiveOptions struct {
	DecodeOptions
	SnapshotLength int32
	Promiscuous    bool
	ReadTimeout    time.Duration
}

type LiveBackend interface {
	Capture(context.Context, LiveOptions, func(contracts.Event) error) error
}

func Capabilities() Capability {
	capability := backendCapability()
	capability.OS = runtime.GOOS
	interfaces, err := net.Interfaces()
	if err != nil {
		capability.Diagnostic += "; interface enumeration failed: " + err.Error()
		return capability
	}
	for _, networkInterface := range interfaces {
		capability.Interfaces = append(capability.Interfaces, networkInterface.Name)
	}
	return capability
}
