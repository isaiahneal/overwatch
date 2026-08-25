package auth

import (
	"strings"
	"testing"
)

func TestPasswordHashAndVerification(t *testing.T) {
	hash, err := HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected encoding %q", hash)
	}
	if !VerifyPassword(hash, []byte("correct horse battery staple")) {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(hash, []byte("wrong-password")) || VerifyPassword("broken", []byte("correct horse battery staple")) {
		t.Fatal("invalid credential accepted")
	}
	second, err := HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if second == hash {
		t.Fatal("password salt was reused")
	}
}

func TestPasswordBounds(t *testing.T) {
	if _, err := HashPassword([]byte("short")); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := HashPassword(make([]byte, maximumPassword+1)); err == nil {
		t.Fatal("oversized password accepted")
	}
}

func FuzzArgon2Encoding(f *testing.F) {
	f.Add("$argon2id$v=19$m=65536,t=3,p=2$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")
	f.Add("broken")
	f.Fuzz(func(t *testing.T, encoded string) {
		if len(encoded) > 4096 {
			return
		}
		_ = VerifyPassword(encoded, []byte("bounded fuzz password"))
	})
}
