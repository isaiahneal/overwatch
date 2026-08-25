package auth

import (
	"strings"
	"testing"
)

func TestOpaqueTokenCanonicalParsing(t *testing.T) {
	token, err := NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseOpaqueToken(token); err != nil || parsed != token {
		t.Fatalf("parsed=%q err=%v", parsed, err)
	}
	for _, invalid := range []string{"", strings.Repeat("a", 42), strings.Repeat("a", 44), token + "=", " " + token} {
		if _, err := ParseOpaqueToken(invalid); err == nil {
			t.Fatalf("invalid token %q was accepted", invalid)
		}
	}
}

func FuzzOpaqueTokenParsing(f *testing.F) {
	f.Add("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")
	f.Add("not-a-cookie")
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 1024 {
			return
		}
		parsed, err := ParseOpaqueToken(value)
		if err == nil {
			if parsed != value || len(parsed) != 43 {
				t.Fatalf("non-canonical token accepted: %q", parsed)
			}
		}
	})
}
