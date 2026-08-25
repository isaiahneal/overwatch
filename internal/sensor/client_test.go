package sensor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestSendWithRetryIsBounded(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer secret" {
			t.Fatal("token missing")
		}
		if attempts.Add(1) < 2 {
			http.Error(writer, "offline", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	client := Client{BaseURL: server.URL, Token: "secret", HTTP: server.Client()}
	if err := client.SendWithRetry(context.Background(), contracts.Event{EventID: "event"}, 2); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("unexpected attempts: %d", attempts.Load())
	}
}
