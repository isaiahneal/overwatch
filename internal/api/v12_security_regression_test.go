package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func newAuthRegressionServer(t *testing.T) (*Server, *authTestStore) {
	t.Helper()
	hash, err := auth.HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	store := &authTestStore{hash: hash, sessions: map[string]storage.OperatorSession{}}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return server, store
}

func TestOperatorProtectsSensitiveGETRoutesAndBindsSessionToUserAgent(t *testing.T) {
	server, _ := newAuthRegressionServer(t)
	for _, path := range []string{"/api/v1/summary", "/api/v1/events/stream", "/api/v1/config", "/api/v1/openapi.yaml", "/metrics"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+path, nil))
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("sensitive route %s status=%d body=%s", path, response.Code, response.Body.String())
			}
		})
	}
	for _, path := range []string{"/healthz", "/readyz", "/api/v1/auth/session"} {
		t.Run("public "+path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+path, nil))
			if response.Code == http.StatusUnauthorized {
				t.Fatalf("minimal public route %s unexpectedly requires a session", path)
			}
		})
	}

	loginRequest := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	loginRequest.Header.Set("Origin", "https://127.0.0.1:7842")
	loginRequest.Header.Set("User-Agent", "overwatch-console-a")
	login := httptest.NewRecorder()
	server.Handler().ServeHTTP(login, loginRequest)
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		switch cookie.Name {
		case auth.SessionCookieName:
			sessionCookie = cookie
		case "overwatch_csrf":
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil || csrfCookie.HttpOnly || !csrfCookie.Secure || csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login cookies session=%+v csrf=%+v", sessionCookie, csrfCookie)
	}

	sessionRequest := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/auth/session", nil)
	sessionRequest.Header.Set("User-Agent", "overwatch-console-a")
	sessionRequest.AddCookie(sessionCookie)
	sessionRequest.AddCookie(csrfCookie)
	sessionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(sessionResponse, sessionRequest)
	var session contracts.AuthSession
	if err := json.Unmarshal(sessionResponse.Body.Bytes(), &session); err != nil || !session.Authenticated || session.CSRFToken != csrfCookie.Value {
		t.Fatalf("session response=%+v status=%d err=%v", session, sessionResponse.Code, err)
	}

	missingCSRFRequest := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/auth/session", nil)
	missingCSRFRequest.Header.Set("User-Agent", "overwatch-console-a")
	missingCSRFRequest.AddCookie(sessionCookie)
	missingCSRFResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(missingCSRFResponse, missingCSRFRequest)
	var missingCSRFSession contracts.AuthSession
	if err := json.Unmarshal(missingCSRFResponse.Body.Bytes(), &missingCSRFSession); err != nil || missingCSRFSession.Authenticated {
		t.Fatalf("missing-CSRF session response=%+v status=%d err=%v", missingCSRFSession, missingCSRFResponse.Code, err)
	}
	clearedSession := false
	for _, cookie := range missingCSRFResponse.Result().Cookies() {
		if cookie.Name == auth.SessionCookieName && cookie.MaxAge < 0 {
			clearedSession = true
		}
	}
	if !clearedSession {
		t.Fatal("missing-CSRF session did not clear the unusable browser session")
	}

	mismatchedAgent := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/summary", nil)
	mismatchedAgent.Header.Set("User-Agent", "overwatch-console-b")
	mismatchedAgent.AddCookie(sessionCookie)
	mismatchResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(mismatchResponse, mismatchedAgent)
	if mismatchResponse.Code != http.StatusUnauthorized {
		t.Fatalf("user-agent-bound session accepted by another agent: status=%d", mismatchResponse.Code)
	}
}

func TestOperatorLoginRateLimitIsBoundedAndClientScoped(t *testing.T) {
	server, _ := newAuthRegressionServer(t)
	requestLogin := func(remoteAddress string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(`{"password":"definitely the wrong password"}`))
		request.RemoteAddr = remoteAddress
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://127.0.0.1:7842")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		return response
	}
	for attempt := 1; attempt <= 5; attempt++ {
		response := requestLogin("192.0.2.10:41000")
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "authentication failed") {
			t.Fatalf("attempt %d status=%d body=%s", attempt, response.Code, response.Body.String())
		}
	}
	blocked := requestLogin("192.0.2.10:41001")
	if blocked.Code != http.StatusTooManyRequests || blocked.Header().Get("Retry-After") == "" || !strings.Contains(blocked.Body.String(), "authentication failed") {
		t.Fatalf("blocked login status=%d headers=%v body=%s", blocked.Code, blocked.Header(), blocked.Body.String())
	}
	otherClient := requestLogin("192.0.2.11:41000")
	if otherClient.Code != http.StatusUnauthorized {
		t.Fatalf("one client blocked another: status=%d", otherClient.Code)
	}
}

type ingestionRegressionStore struct {
	testStore
	mu              sync.Mutex
	quarantined     int
	ingested        int
	quarantineBytes int
	quarantineRaw   []byte
}

func (store *ingestionRegressionStore) Quarantine(_ context.Context, _, _, _ string, raw []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.quarantined++
	store.quarantineBytes += len(raw)
	store.quarantineRaw = append([]byte(nil), raw...)
	return nil
}

func (store *ingestionRegressionStore) Ingest(_ context.Context, event contracts.Event) (storage.IngestResult, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.ingested++
	return storage.IngestResult{AssetID: "fixture-asset", FlowID: event.EventID}, nil
}

func TestMalformedEventIsQuarantinedAndNextEventContinues(t *testing.T) {
	store := &ingestionRegressionStore{}
	cfg := config.Default()
	cfg.Authentication.SensorTokens = map[string]string{"sensor-fixture": auth.Hash("fixture-token")}
	metrics := &telemetry.Metrics{}
	server := New(cfg, store, nil, events.NewBus(2), metrics, slog.New(slog.NewTextHandler(io.Discard, nil)))

	malformed := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/events", strings.NewReader(`{"event_id":`))
	malformed.Header.Set("Content-Type", "application/json")
	malformed.Header.Set("Authorization", "Bearer fixture-token")
	malformedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest {
		t.Fatalf("malformed event status=%d body=%s", malformedResponse.Code, malformedResponse.Body.String())
	}

	event := contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-after-malformed", IdempotencyKey: "fixture:after-malformed", SensorID: "sensor-fixture", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{IP: "192.168.1.10", Port: 53000}, Destination: contracts.Endpoint{IP: "192.168.1.1", Port: 53}, Direction: "outbound", Observation: "fixture", Evidence: []contracts.Evidence{{ID: "fixture-evidence", Source: "fixture", Summary: "valid event after malformed record", Confidence: 1}}}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	valid := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/events", strings.NewReader(string(body)))
	valid.Header.Set("Content-Type", "application/json")
	valid.Header.Set("Authorization", "Bearer fixture-token")
	validResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusAccepted {
		t.Fatalf("valid event after malformed status=%d body=%s", validResponse.Code, validResponse.Body.String())
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if store.quarantined != 1 || store.ingested != 1 || store.quarantineBytes == 0 || metrics.QuarantinedEvents.Load() != 1 || metrics.IngestedEvents.Load() != 1 {
		t.Fatalf("continuation counters quarantined=%d bytes=%d ingested=%d metric_quarantine=%d metric_ingested=%d", store.quarantined, store.quarantineBytes, store.ingested, metrics.QuarantinedEvents.Load(), metrics.IngestedEvents.Load())
	}
}

func TestIngestionRejectsTrailingJSONInsteadOfSilentlyDroppingIt(t *testing.T) {
	store := &ingestionRegressionStore{}
	cfg := config.Default()
	cfg.Authentication.SensorTokens = map[string]string{"sensor-fixture": auth.Hash("fixture-token")}
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	event := contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-trailing", IdempotencyKey: "fixture:trailing", SensorID: "sensor-fixture", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{IP: "192.168.1.10", Port: 53000}, Destination: contracts.Endpoint{IP: "192.168.1.1", Port: 53}, Direction: "outbound", Observation: "fixture", Evidence: []contracts.Evidence{{ID: "fixture-evidence", Source: "fixture", Summary: "trailing JSON regression", Confidence: 1}}}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/events", strings.NewReader(string(body)+"\n"+string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer fixture-token")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.ingested != 0 || store.quarantined != 1 {
		t.Fatalf("trailing JSON ingested=%d quarantined=%d", store.ingested, store.quarantined)
	}
}

func TestUnauthenticatedMalformedEventCannotWriteQuarantine(t *testing.T) {
	store := &ingestionRegressionStore{}
	cfg := config.Default()
	cfg.Authentication.SensorTokens = map[string]string{"sensor-fixture": auth.Hash("fixture-token")}
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/events", strings.NewReader(`{"event_id":`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if store.quarantined != 0 || store.quarantineBytes != 0 {
		t.Fatalf("unauthenticated request wrote quarantine: count=%d bytes=%d", store.quarantined, store.quarantineBytes)
	}
}

func TestRejectedSensitiveMetadataIsQuarantinedWithoutPayload(t *testing.T) {
	store := &ingestionRegressionStore{}
	cfg := config.Default()
	cfg.Authentication.SensorTokens = map[string]string{"sensor-fixture": auth.Hash("fixture-token")}
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	event := contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-sensitive", IdempotencyKey: "fixture:sensitive", SensorID: "sensor-fixture", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), Source: contracts.Endpoint{IP: "192.168.1.10"}, Destination: contracts.Endpoint{IP: "192.168.1.1"}, Evidence: []contracts.Evidence{{ID: "fixture-evidence", Source: "fixture", Summary: "privacy regression", Confidence: 1}}, Metadata: map[string]any{"password": "do-not-store-this-secret"}}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/events", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer fixture-token")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if store.quarantined != 1 || bytesContainAny(store.quarantineRaw, []string{"password", "do-not-store-this-secret", "metadata"}) {
		t.Fatalf("unsafe quarantine count=%d raw=%s", store.quarantined, store.quarantineRaw)
	}
}

func bytesContainAny(value []byte, needles []string) bool {
	text := string(value)
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func TestLoginRequestBodyLimitRemainsGeneric(t *testing.T) {
	server, _ := newAuthRegressionServer(t)
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"password":"%s"}`, strings.Repeat("x", 5000))))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://127.0.0.1:7842")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "authentication failed") || strings.Contains(response.Body.String(), "password") {
		t.Fatalf("oversized login status=%d body=%s", response.Code, response.Body.String())
	}
}
