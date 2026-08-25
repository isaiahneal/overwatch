package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/scheduler"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type testStore struct{ storage.Store }

func (testStore) Summary(context.Context) (contracts.Summary, error) { return contracts.Summary{}, nil }
func (testStore) Close()                                             {}

type sensorIdentityStore struct {
	testStore
	sensors map[string]bool
	err     error
}

func (store sensorIdentityStore) SensorExists(_ context.Context, sensorID string) (bool, error) {
	return store.sensors[sensorID], store.err
}

func TestScheduleScanRejectsUnknownSensorIdentity(t *testing.T) {
	server := New(config.Default(), sensorIdentityStore{sensors: map[string]bool{}}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", strings.NewReader(`{"cidr":"192.168.1.10/32","profile":"routine","sensor_id":"unknown-sensor"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "scan_rejected") || !strings.Contains(response.Body.String(), "configured or an enrolled sensor") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestScheduleScanCapacityErrorsAreRetryable(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		code string
	}{
		{name: "queue full", err: scheduler.ErrQueueFull, code: "scan_queue_full"},
		{name: "scheduler closed", err: scheduler.ErrSchedulerClosed, code: "scan_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", nil)
			response := httptest.NewRecorder()
			server := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			server.writeScheduleScanError(response, request, test.err)
			if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("status=%d retry_after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
			}
		})
	}
}

func TestScheduleScanOperationalErrorsAreSanitizedAndRetryable(t *testing.T) {
	var logs bytes.Buffer
	server := &Server{logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", nil).WithContext(context.WithValue(t.Context(), requestIDKey{}, "request-release-audit"))
	response := httptest.NewRecorder()
	server.writeScheduleScanError(response, request, errors.New("database insert detail"))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" || !strings.Contains(response.Body.String(), "scan_unavailable") || strings.Contains(response.Body.String(), "database insert detail") {
		t.Fatalf("status=%d retry_after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	if !strings.Contains(logs.String(), "request-release-audit") || !strings.Contains(logs.String(), "database insert detail") {
		t.Fatalf("operational failure was not retained in structured logs: %s", logs.String())
	}
}

func TestScheduleScanRequestErrorsRemainClientRejections(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", nil)
	response := httptest.NewRecorder()
	server := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	server.writeScheduleScanError(response, request, &scheduler.RequestError{Message: "unknown scan profile"})
	if response.Code != http.StatusBadRequest || response.Header().Get("Retry-After") != "" || !strings.Contains(response.Body.String(), "scan_rejected") || !strings.Contains(response.Body.String(), "unknown scan profile") {
		t.Fatalf("status=%d retry_after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
}

func TestScheduleScanSensorLookupFailureIsSanitized(t *testing.T) {
	server := New(config.Default(), sensorIdentityStore{sensors: map[string]bool{}, err: errors.New("database lookup detail")}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", strings.NewReader(`{"cidr":"192.168.1.10/32","profile":"routine","sensor_id":"enrolled-sensor"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "internal_error") || strings.Contains(response.Body.String(), "database lookup detail") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSecurityHeadersAndVersion(t *testing.T) {
	server := New(config.Default(), testStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Security-Policy") == "" || response.Header().Get("X-Request-ID") == "" {
		t.Fatalf("unexpected response: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	csp := response.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"script-src 'self'", "script-src-attr 'none'", "style-src-elem 'self'", "style-src-attr 'unsafe-inline'", "object-src 'none'"} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("production CSP omits %q: %s", directive, csp)
		}
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "style-src 'self' 'unsafe-inline'") {
		t.Fatalf("production CSP broadens scripts or style elements instead of only style attributes: %s", csp)
	}
}

type queryContractStore struct{ testStore }

func (queryContractStore) ListAssets(_ context.Context, options storage.ListOptions) (contracts.Page[contracts.Asset], error) {
	if options.Cursor == "" {
		return contracts.Page[contracts.Asset]{Items: []contracts.Asset{}}, nil
	}
	return contracts.Page[contracts.Asset]{}, errors.New("invalid cursor")
}

func (queryContractStore) ListFlows(_ context.Context, options storage.ListOptions) (contracts.Page[contracts.Flow], error) {
	if options.Cursor == "" {
		return contracts.Page[contracts.Flow]{Items: []contracts.Flow{}}, nil
	}
	return contracts.Page[contracts.Flow]{}, errors.New("invalid cursor")
}

func (queryContractStore) ListInvestigations(_ context.Context, options storage.ListOptions) (contracts.Page[contracts.Investigation], error) {
	if options.Cursor == "" {
		return contracts.Page[contracts.Investigation]{Items: []contracts.Investigation{}}, nil
	}
	return contracts.Page[contracts.Investigation]{}, errors.New("invalid investigation cursor")
}

func (queryContractStore) ListSuppressions(_ context.Context, options storage.ListOptions) (contracts.Page[contracts.Suppression], error) {
	if options.Cursor == "" {
		return contracts.Page[contracts.Suppression]{Items: []contracts.Suppression{}}, nil
	}
	return contracts.Page[contracts.Suppression]{}, errors.New("invalid suppression cursor")
}

func (queryContractStore) Search(context.Context, string, int) ([]contracts.SearchResult, error) {
	return []contracts.SearchResult{}, nil
}

func (queryContractStore) AssetTimeline(_ context.Context, _ string, options storage.TimelineOptions) (contracts.Page[contracts.TimelineEntry], error) {
	if options.Cursor == "" {
		return contracts.Page[contracts.TimelineEntry]{Items: []contracts.TimelineEntry{}}, nil
	}
	return contracts.Page[contracts.TimelineEntry]{}, errors.New("invalid cursor")
}

func TestQueryContractRejectsInvalidLimitsAndBlankSearch(t *testing.T) {
	server := New(config.Default(), queryContractStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tests := []struct {
		path string
		code string
	}{
		{path: "/api/v1/assets?limit=abc", code: "invalid_limit"},
		{path: "/api/v1/flows?limit=0", code: "invalid_limit"},
		{path: "/api/v1/investigations?limit=201", code: "invalid_limit"},
		{path: "/api/v1/suppressions?limit=1&limit=2", code: "invalid_limit"},
		{path: "/api/v1/search?q=asset&limit=invalid", code: "invalid_limit"},
		{path: "/api/v1/assets/asset-1/timeline?limit=abc", code: "invalid_limit"},
		{path: "/api/v1/assets/asset-1/timeline?limit=0", code: "invalid_limit"},
		{path: "/api/v1/assets/asset-1/timeline?limit=201", code: "invalid_limit"},
		{path: "/api/v1/assets/asset-1/timeline?limit=1&limit=2", code: "invalid_limit"},
		{path: "/api/v1/search", code: "invalid_search"},
		{path: "/api/v1/search?q=", code: "invalid_search"},
		{path: "/api/v1/search?q=%20%20", code: "invalid_search"},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+test.path, nil))
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("status=%d want=%d body=%s", response.Code, http.StatusBadRequest, response.Body.String())
			}
		})
	}
}

func TestListEndpointsExposeMalformedCursorsAsBadRequests(t *testing.T) {
	server := New(config.Default(), queryContractStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, path := range []string{
		"/api/v1/assets?cursor=malformed",
		"/api/v1/flows?cursor=malformed",
		"/api/v1/investigations?cursor=malformed",
		"/api/v1/suppressions?cursor=malformed",
		"/api/v1/assets/asset-1/timeline?cursor=malformed",
	} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+path, nil))
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_cursor") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestEmbeddedConsoleAndOpenAPIServeOutsideRepository(t *testing.T) {
	t.Setenv("OVERWATCH_WEB_ROOT", "")
	t.Chdir(t.TempDir())
	server := New(config.Default(), testStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	request := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+path, nil))
		return response
	}

	index := request("/")
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), "<title>Overwatch") {
		t.Fatalf("embedded index status=%d body=%s", index.Code, index.Body.String())
	}
	assetMatch := regexp.MustCompile(`src="([^"]+\.js)"`).FindStringSubmatch(index.Body.String())
	if len(assetMatch) != 2 {
		t.Fatalf("embedded index has no production script: %s", index.Body.String())
	}
	asset := request(assetMatch[1])
	if asset.Code != http.StatusOK || asset.Body.Len() < 1024 || !strings.Contains(asset.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("embedded script status=%d type=%q bytes=%d", asset.Code, asset.Header().Get("Content-Type"), asset.Body.Len())
	}
	spa := request("/investigations")
	if spa.Code != http.StatusOK || !strings.Contains(spa.Body.String(), "<title>Overwatch") {
		t.Fatalf("embedded SPA fallback status=%d body=%s", spa.Code, spa.Body.String())
	}
	contract := request("/api/v1/openapi.yaml")
	if contract.Code != http.StatusOK || contract.Header().Get("Content-Type") != "application/yaml" || !strings.Contains(contract.Body.String(), "openapi: 3.1.0") || !strings.Contains(contract.Body.String(), "version: 1.2.0") {
		t.Fatalf("embedded OpenAPI status=%d type=%q body=%s", contract.Code, contract.Header().Get("Content-Type"), contract.Body.String())
	}
}

func TestWebRootDevelopmentOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<!doctype html><title>development override</title>"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERWATCH_WEB_ROOT", root)
	server := New(config.Default(), testStore{}, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/dev-route", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "development override") {
		t.Fatalf("development override status=%d body=%s", response.Code, response.Body.String())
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
