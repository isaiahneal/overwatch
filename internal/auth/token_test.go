package auth

import "testing"

func TestAuthenticate(t *testing.T) {
	tokens := Tokens{"sensor-1": Hash("correct horse battery staple")}
	if err := tokens.Authenticate("sensor-1", "Bearer correct horse battery staple"); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := tokens.Authenticate("sensor-1", "Bearer wrong"); err == nil {
		t.Fatal("invalid token accepted")
	}
}
