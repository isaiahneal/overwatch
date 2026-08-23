package discovery

import (
	"errors"
	"fmt"
	"net/netip"
)

var (
	ErrUnauthorized = errors.New("target is outside every authorized scope")
	ErrPublicDenied = errors.New("public destination scanning is denied by default")
)

type ScopeValidator struct {
	authorized []netip.Prefix
	maxTargets int
}

func NewScopeValidator(scopes []string, maxTargets int) (*ScopeValidator, error) {
	if maxTargets < 1 {
		return nil, errors.New("max targets must be positive")
	}
	validator := &ScopeValidator{maxTargets: maxTargets}
	for _, scope := range scopes {
		prefix, err := netip.ParsePrefix(scope)
		if err != nil {
			return nil, fmt.Errorf("invalid authorized scope %q: %w", scope, err)
		}
		validator.authorized = append(validator.authorized, prefix.Masked())
	}
	return validator, nil
}

func (v *ScopeValidator) ValidatePrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid target scope: %w", err)
	}
	prefix = prefix.Masked()
	if isPublic(prefix.Addr()) {
		return netip.Prefix{}, ErrPublicDenied
	}
	last, count, err := prefixLastAndCount(prefix, v.maxTargets)
	if err != nil {
		return netip.Prefix{}, err
	}
	for _, allowed := range v.authorized {
		if allowed.Contains(prefix.Addr()) && allowed.Contains(last) {
			_ = count
			return prefix, nil
		}
	}
	return netip.Prefix{}, ErrUnauthorized
}

func (v *ScopeValidator) ValidateAddress(address netip.Addr) error {
	if !address.IsValid() {
		return errors.New("invalid target address")
	}
	if isPublic(address) {
		return ErrPublicDenied
	}
	for _, allowed := range v.authorized {
		if allowed.Contains(address) {
			return nil
		}
	}
	return ErrUnauthorized
}

func (v *ScopeValidator) Targets(raw string) ([]netip.Addr, error) {
	prefix, err := v.ValidatePrefix(raw)
	if err != nil {
		return nil, err
	}
	var targets []netip.Addr
	for address := prefix.Addr(); prefix.Contains(address); address = address.Next() {
		if len(targets) >= v.maxTargets {
			return nil, fmt.Errorf("target scope exceeds maximum of %d addresses", v.maxTargets)
		}
		if prefix.Addr().Is4() && prefix.Bits() <= 30 {
			if address == prefix.Addr() {
				continue
			}
			last, _, _ := prefixLastAndCount(prefix, v.maxTargets)
			if address == last {
				continue
			}
		}
		targets = append(targets, address)
	}
	return targets, nil
}

func prefixLastAndCount(prefix netip.Prefix, max int) (netip.Addr, int, error) {
	last := prefix.Addr()
	count := 1
	for next := last.Next(); prefix.Contains(next); next = next.Next() {
		last = next
		count++
		if count > max {
			return netip.Addr{}, count, fmt.Errorf("target scope exceeds maximum of %d addresses", max)
		}
	}
	return last, count, nil
}

func isPublic(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.IsPrivate()
}
