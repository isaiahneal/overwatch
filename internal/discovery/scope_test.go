package discovery

import (
	"errors"
	"testing"
)

func TestScopeValidation(t *testing.T) {
	validator, err := NewScopeValidator([]string{"192.168.1.0/24", "fe80::/64"}, 512)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := validator.Targets("192.168.1.0/30")
	if err != nil || len(targets) != 2 || targets[0].String() != "192.168.1.1" {
		t.Fatalf("unexpected targets: %v err=%v", targets, err)
	}
	if _, err := validator.ValidatePrefix("192.168.2.0/24"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}
	if _, err := validator.ValidatePrefix("8.8.8.8/32"); !errors.Is(err, ErrPublicDenied) {
		t.Fatalf("expected public denial, got %v", err)
	}
}
