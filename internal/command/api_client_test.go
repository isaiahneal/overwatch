package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestTailEventsUsesConfiguredOperatorSession(t *testing.T) {
	t.Setenv("OVERWATCH_SESSION_TOKEN", "fixture-session")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "fixture-browser-agent")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie("overwatch_session")
		if err != nil || cookie.Value != "fixture-session" {
			http.Error(writer, "missing operator session", http.StatusUnauthorized)
			return
		}
		if request.UserAgent() != "fixture-browser-agent" {
			http.Error(writer, "session client identity mismatch", http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "text/event-stream")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("data: {\"status\":\"ok\"}\n\n"))
	}))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	status := tailEvents(t.Context(), Environment{Stdout: &stdout, Stderr: &stderr}, server.URL)
	if status != ExitOK || stdout.String() != "{\"status\":\"ok\"}\n" || stderr.Len() != 0 {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
	}
}

func TestSessionBridgeRequiresBoundUserAgent(t *testing.T) {
	t.Setenv("OVERWATCH_SESSION_TOKEN", "fixture-session")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "")
	request, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/summary", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := applySessionCredential(request); err == nil {
		t.Fatal("session bridge accepted a token without its bound user agent")
	}
}

func TestProtectedMutationBodiesUseServerDerivedActor(t *testing.T) {
	tests := []struct {
		name string
		body any
		want string
	}{
		{name: "merge", body: mergeAssetRequest{TargetID: "asset-target", Reason: "same physical device"}, want: `{"target_id":"asset-target","reason":"same physical device"}`},
		{name: "split", body: auditedReasonRequest{Reason: "separate physical device"}, want: `{"reason":"separate physical device"}`},
		{name: "alert action", body: auditedReasonRequest{Reason: "Changed from Overwatch CLI"}, want: `{"reason":"Changed from Overwatch CLI"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := json.Marshal(test.body)
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != test.want {
				t.Fatalf("body = %s, want %s", encoded, test.want)
			}
			if bytes.Contains(encoded, []byte(`"actor"`)) {
				t.Fatalf("body must not let the CLI choose an audit actor: %s", encoded)
			}
		})
	}
}

func TestAPIJSONAcceptsValidScanDiffBeyondDefaultResponseLimit(t *testing.T) {
	items := make([]contracts.ScanDifference, 10_000)
	for index := range items {
		items[index] = contracts.ScanDifference{
			ID:         "difference-" + strings.Repeat("x", 32),
			Type:       "service-changed",
			Summary:    strings.Repeat("bounded service fingerprint context ", 30),
			Before:     map[string]any{},
			After:      map[string]any{},
			ObservedAt: time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC),
		}
	}
	payload, err := json.Marshal(contracts.ScanDiff{ScanID: "large-valid-diff", Items: items})
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(payload)) <= defaultAPIResponseBytes {
		t.Fatalf("fixture is only %d bytes; it must exceed the default response limit", len(payload))
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if _, err := writer.Write(payload); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer server.Close()
	var diff contracts.ScanDiff
	if err := apiJSON(t.Context(), http.MethodGet, server.URL, nil, &diff); err != nil {
		t.Fatal(err)
	}
	if len(diff.Items) != len(items) {
		t.Fatalf("decoded items=%d want %d", len(diff.Items), len(items))
	}
}

func TestAPIJSONKeepsScanDiffErrorBodiesSmall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusBadGateway)
		_, _ = writer.Write([]byte(strings.Repeat("x", int(maxAPIErrorResponseBytes)+1)))
	}))
	defer server.Close()
	var diff contracts.ScanDiff
	err := apiJSON(t.Context(), http.MethodGet, server.URL, nil, &diff)
	var responseErr apiError
	if !errors.As(err, &responseErr) {
		t.Fatalf("expected apiError, got %v", err)
	}
	if responseErr.Status != http.StatusBadGateway || responseErr.Body != "response error body exceeds bounded limit" {
		t.Fatalf("unexpected bounded error: %+v", responseErr)
	}
}
