//go:build libpcap

package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/gopacket/gopacket/pcap"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func backendCapability() Capability {
	return Capability{Backend: "libpcap/BPF", Available: true, PrivilegesLikely: os.Geteuid() == 0, Diagnostic: "live capture requires root or OS-specific capture capability; validate on the target interface"}
}

type systemBackend struct{}

func (systemBackend) Capture(ctx context.Context, options LiveOptions, emit func(contracts.Event) error) error {
	if options.Interface == "" {
		return errors.New("capture interface is required")
	}
	if networkInterface, lookupErr := net.InterfaceByName(options.Interface); lookupErr == nil {
		if addresses, addressErr := networkInterface.Addrs(); addressErr == nil {
			for _, address := range addresses {
				host, _, splitErr := net.ParseCIDR(address.String())
				if splitErr == nil {
					options.DecodeOptions.LocalAddresses = append(options.DecodeOptions.LocalAddresses, host.String())
				}
			}
		}
	}
	snapshotLength := options.SnapshotLength
	if snapshotLength <= 0 || snapshotLength > 262144 {
		snapshotLength = 65535
	}
	handle, err := pcap.OpenLive(options.Interface, snapshotLength, options.Promiscuous, options.ReadTimeout)
	if err != nil {
		return fmt.Errorf("open capture interface %s: %w", options.Interface, err)
	}
	defer handle.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, info, err := handle.ReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("capture packet: %w", err)
		}
		event, ok := Decode(data, info.Timestamp, options.DecodeOptions)
		if ok {
			if err := emit(event); err != nil {
				return err
			}
		}
	}
}

func NewLiveBackend() LiveBackend { return systemBackend{} }
