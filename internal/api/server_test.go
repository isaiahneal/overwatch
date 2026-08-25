package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type testStore struct{ storage.Store }

func (testStore) Summary(context.Context) (contracts.Summary, error) { return contracts.Summary{}, nil }
func (testStore) Close()                                             {}

func TestSecurityHeadersAndVersion(t *testing.T) {
	server := New(config.Default(), testStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Security-Policy") == "" || response.Header().Get("X-Request-ID") == "" {
		t.Fatalf("unexpected response: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestMutationGuards(t *testing.T) {
	server := New(config.Default(), testStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tests := []struct {
		name        string
		origin      string
		fetchSite   string
		contentType string
		want        int
	}{
		{name: "cross origin", origin: "https://attacker.example", contentType: "application/json", want: http.StatusForbidden},
		{name: "cross site fetch metadata", fetchSite: "cross-site", contentType: "application/json", want: http.StatusForbidden},
		{name: "wrong content type", contentType: "text/plain", want: http.StatusUnsupportedMediaType},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7842/api/v1/events", strings.NewReader(`{}`))
			request.Header.Set("Origin", test.origin)
			request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}
