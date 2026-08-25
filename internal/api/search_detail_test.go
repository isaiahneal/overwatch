package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

type searchDetailStore struct {
	testStore
	searchResults []contracts.SearchResult
	searchErr     error
}

func (searchDetailStore) GetFlow(_ context.Context, id string) (contracts.Flow, error) {
	if id != "flow-retained" {
		return contracts.Flow{}, storage.ErrNotFound
	}
	return contracts.Flow{ID: id, Protocol: "tcp"}, nil
}

func (searchDetailStore) GetAlert(_ context.Context, id string) (contracts.Alert, error) {
	if id != "alert-retained" {
		return contracts.Alert{}, storage.ErrNotFound
	}
	return contracts.Alert{ID: id, Title: "Retained signal"}, nil
}

func (searchDetailStore) GetScan(_ context.Context, id string) (contracts.ScanRun, error) {
	if id != "scan-retained" {
		return contracts.ScanRun{}, storage.ErrNotFound
	}
	return contracts.ScanRun{ID: id, Profile: "routine"}, nil
}

func (store searchDetailStore) Search(context.Context, string, int) ([]contracts.SearchResult, error) {
	return store.searchResults, store.searchErr
}

func newSearchDetailServer(store storage.Store) *Server {
	return New(
		config.Default(),
		store,
		nil,
		events.NewBus(2),
		&telemetry.Metrics{},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}

func TestExactRetainedDetailRoutes(t *testing.T) {
	server := newSearchDetailServer(searchDetailStore{})
	for _, test := range []struct {
		path string
		id   string
	}{
		{path: "/api/v1/flows/flow-retained", id: "flow-retained"},
		{path: "/api/v1/alerts/alert-retained", id: "alert-retained"},
		{path: "/api/v1/scans/scan-retained", id: "scan-retained"},
	} {
		t.Run(test.id, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var body struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.ID != test.id {
				t.Fatalf("body=%s decoded=%+v err=%v", response.Body.String(), body, err)
			}
		})
	}
}

func TestExactRetainedDetailRoutesReturnTypedNotFound(t *testing.T) {
	server := newSearchDetailServer(searchDetailStore{})
	for _, path := range []string{
		"/api/v1/flows/missing",
		"/api/v1/alerts/missing",
		"/api/v1/scans/missing",
	} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusNotFound {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var body struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error.Code != "not_found" {
				t.Fatalf("body=%s decoded=%+v err=%v", response.Body.String(), body, err)
			}
		})
	}
}

func TestSearchRepairsStoredRoutesForEverySupportedResource(t *testing.T) {
	results := []contracts.SearchResult{
		{Type: "asset", ID: "asset-retained", Title: "Asset", Route: "#assets?inspect=stale"},
		{Type: "flow", ID: "flow-retained", Title: "Flow", Route: "#flows?flow=stale"},
		{Type: "alert", ID: "alert-retained", Title: "Alert", Route: "#alerts?inspect=stale"},
		{Type: "investigation", ID: "investigation-retained", Title: "Investigation", Route: "#investigations?inspect=stale"},
		{Type: "scan", ID: "scan-retained", Title: "Scan", Route: "#scans?inspect=stale"},
	}
	server := newSearchDetailServer(searchDetailStore{searchResults: results})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/search?q=retained", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Items []contracts.SearchResult `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"#assets?id=asset-retained",
		"#flows?id=flow-retained",
		"#alerts?id=alert-retained",
		"#investigations?id=investigation-retained",
		"#scans?id=scan-retained",
	}
	if len(body.Items) != len(want) {
		t.Fatalf("items=%+v", body.Items)
	}
	for index := range want {
		if body.Items[index].Route != want[index] {
			t.Fatalf("item %d route=%q want=%q", index, body.Items[index].Route, want[index])
		}
	}
}

func TestSearchStoreFailureIsSanitizedAndLoggedWithRequestID(t *testing.T) {
	const (
		requestIdentifier = "search-failure-request"
		secretError       = "fixture database failure containing secret-value"
	)
	var logs bytes.Buffer
	server := New(
		config.Default(),
		searchDetailStore{searchErr: errors.New(secretError)},
		nil,
		events.NewBus(2),
		&telemetry.Metrics{},
		slog.New(slog.NewTextHandler(&logs, nil)),
	)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=retained", nil)
	request.Header.Set("X-Request-ID", requestIdentifier)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "internal_error" || body.Error.RequestID != requestIdentifier {
		t.Fatalf("body=%s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), secretError) {
		t.Fatalf("internal error leaked to client: %s", response.Body.String())
	}
	if !strings.Contains(logs.String(), requestIdentifier) || !strings.Contains(logs.String(), secretError) {
		t.Fatalf("failure log lacks request correlation or cause: %s", logs.String())
	}
}
