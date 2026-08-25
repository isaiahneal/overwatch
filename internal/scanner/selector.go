package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// Selector prefers bounded link-layer discovery for eligible fast scans and
// otherwise delegates to Nmap. Neither branch exposes a raw argument surface.
type Selector struct {
	ARP  Backend
	Nmap Backend
}

var _ Backend = Selector{}

func (Selector) Name() string { return "auto" }

type preflightBackend interface {
	Preflight([]netip.Addr, Profile) error
}

// Select resolves the effective backend and version without running a scan.
// The returned Nmap backend is always the safe fallback when arp-scan is
// ineligible, unavailable, or fails its bounded version probe.
func (selector Selector) Select(ctx context.Context, targets []netip.Addr, profile Profile) (Backend, string) {
	fallback := func() (Backend, string) {
		if selector.Nmap == nil {
			return nil, ""
		}
		version, _ := selector.Nmap.Version(ctx)
		return selector.Nmap, version
	}
	if selector.ARP == nil || profile.Validate() != nil || profile.Name != "fast" || profile.ServiceDetection || profile.Thorough || !allIPv4(targets) {
		return fallback()
	}
	preflight, ok := selector.ARP.(preflightBackend)
	if !ok || preflight.Preflight(targets, profile) != nil {
		return fallback()
	}
	version, err := selector.ARP.Version(ctx)
	if err != nil {
		return fallback()
	}
	return selector.ARP, version
}

func (selector Selector) Version(ctx context.Context) (string, error) {
	if selector.Nmap == nil {
		return "", errors.New("Nmap fallback backend is required")
	}
	nmapVersion, err := selector.Nmap.Version(ctx)
	if err != nil {
		return "", fmt.Errorf("Nmap fallback version: %w", err)
	}
	if selector.ARP == nil {
		return nmapVersion, nil
	}
	arpVersion, err := selector.ARP.Version(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return nmapVersion + "; arp-scan unavailable", nil
	}
	return arpVersion + "; fallback " + nmapVersion, nil
}

func (selector Selector) Scan(ctx context.Context, targets []netip.Addr, profile Profile) ([]BatchResult, error) {
	if selector.Nmap == nil {
		return nil, errors.New("Nmap fallback backend is required")
	}
	if selector.ARP == nil || profile.Name != "fast" || profile.ServiceDetection || profile.Thorough || !allIPv4(targets) {
		return selector.Nmap.Scan(ctx, targets, profile)
	}
	results, err := selector.ARP.Scan(ctx, targets, profile)
	if err == nil {
		return results, nil
	}
	if errors.Is(err, ErrARPScanUnavailable) || errors.Is(err, ErrARPScanInappropriate) {
		return selector.Nmap.Scan(ctx, targets, profile)
	}
	return results, err
}

func allIPv4(targets []netip.Addr) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if !target.IsValid() || !target.Is4() {
			return false
		}
	}
	return true
}
