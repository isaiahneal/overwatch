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

func TestAuthenticateAnyReturnsSingleBoundSensor(t *testing.T) {
	tokens := Tokens{"sensor-1": Hash("first token"), "sensor-2": Hash("second token")}
	sensorID, err := tokens.AuthenticateAny("Bearer second token")
	if err != nil || sensorID != "sensor-2" {
		t.Fatalf("sensor_id=%q err=%v", sensorID, err)
	}
	if _, err := tokens.AuthenticateAny("Bearer wrong"); err == nil {
		t.Fatal("invalid token accepted")
	}
	duplicate := Tokens{"sensor-1": Hash("shared token"), "sensor-2": Hash("shared token")}
	if _, err := duplicate.AuthenticateAny("Bearer shared token"); err == nil {
		t.Fatal("ambiguous duplicate token accepted")
	}
}
