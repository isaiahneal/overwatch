package command

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
)

func testCLISessionCredential(t *testing.T, instance string, expiresAt time.Time) cliSessionCredential {
	t.Helper()
	sessionToken, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	return cliSessionCredential{Instance: instance, SessionToken: sessionToken, CSRFToken: csrfToken, UserAgent: cliSessionUserAgent, ExpiresAt: expiresAt.UTC()}
}

func testCLISessionFile(root, name string) string {
	return filepath.Join(root, "Overwatch", "cli-sessions", name)
}

func TestCLISessionFileIsOwnerOnlyAtomicAndRotatable(t *testing.T) {
	instance := "https://127.0.0.1:7842"
	root := t.TempDir()
	managedParent := filepath.Join(root, "Overwatch")
	directory := filepath.Join(managedParent, "cli-sessions")
	if err := os.MkdirAll(managedParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(managedParent, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "session.json")
	first := testCLISessionCredential(t, instance, time.Now().Add(time.Hour))
	if err := saveCLISessionCredential(path, first); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]os.FileMode{managedParent: 0o700, directory: 0o700, path: 0o600} {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode=%o want=%o", target, got, want)
		}
	}
	second := testCLISessionCredential(t, instance, time.Now().Add(2*time.Hour))
	if err := saveCLISessionCredential(path, second); err != nil {
		t.Fatal(err)
	}
	loaded, ok, err := loadCLISessionCredential(path, instance)
	if err != nil || !ok {
		t.Fatalf("load rotated session: ok=%v err=%v", ok, err)
	}
	if loaded.SessionToken != second.SessionToken || loaded.SessionToken == first.SessionToken {
		t.Fatal("atomic rotation did not install only the new session")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "session.json" {
		t.Fatalf("temporary credential artifacts remained: %v", entries)
	}
}

func TestCLISessionFileRejectsSymlinkBroadPermissionsAndWrongInstance(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "Overwatch", "cli-sessions")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	instance := "https://127.0.0.1:7842"
	credential := testCLISessionCredential(t, instance, time.Now().Add(time.Hour))
	target := filepath.Join(directory, "target.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "session.json")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	if err := saveCLISessionCredential(symlink, credential); err == nil {
		t.Fatal("session save replaced a symlink")
	}
	if _, _, err := loadCLISessionCredential(symlink, instance); err == nil {
		t.Fatal("session load followed a symlink")
	}

	path := filepath.Join(directory, "private.json")
	if err := saveCLISessionCredential(path, credential); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCLISessionCredential(path, instance); err == nil {
		t.Fatal("session load accepted group/world-readable credentials")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCLISessionCredential(path, "https://192.168.1.20:7842"); err == nil {
		t.Fatal("session load accepted credentials for another instance")
	}
}

func TestCLISessionFileRejectsManagedParentSymlink(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real-overwatch")
	if err := os.MkdirAll(filepath.Join(realParent, "cli-sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	managedParent := filepath.Join(root, "Overwatch")
	if err := os.Symlink(realParent, managedParent); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(managedParent, "cli-sessions", "session.json")
	credential := testCLISessionCredential(t, "https://127.0.0.1:7842", time.Now().Add(time.Hour))
	if err := saveCLISessionCredential(path, credential); err == nil {
		t.Fatal("session save followed a managed parent symlink")
	}
	if _, err := os.Stat(filepath.Join(realParent, "cli-sessions", "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential was written through the managed parent symlink: %v", err)
	}
}

func TestNormalizedCLIInstanceCanonicalizesRootOriginAndRejectsNonOriginComponents(t *testing.T) {
	normalized, err := normalizedCLIInstance("https://EXAMPLE.test/")
	if err != nil {
		t.Fatal(err)
	}
	if normalized != "https://example.test" {
		t.Fatalf("normalized instance=%q", normalized)
	}
	for _, raw := range []string{
		"https://example.test/base",
		"https://example.test/%2e%2e/admin",
		"https://example.test/base%2Fadmin",
		"https://example.test/base?",
		"https://operator:secret@example.test",
		"https://example.test#session",
	} {
		if _, err := normalizedCLIInstance(raw); err == nil {
			t.Fatalf("ambiguous CLI instance %q was accepted", raw)
		}
	}
}

func TestApplySessionCredentialUsesContextAndRequiresCSRFForMutation(t *testing.T) {
	credential := testCLISessionCredential(t, "https://127.0.0.1:7842", time.Now().Add(time.Hour))
	ctx := context.WithValue(context.Background(), cliSessionContextKey{}, credential)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if err := applySessionCredential(request); err != nil {
		t.Fatal(err)
	}
	cookie, err := request.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value != credential.SessionToken {
		t.Fatalf("session cookie=%v err=%v", cookie, err)
	}
	if request.UserAgent() != cliSessionUserAgent || request.Header.Get("X-CSRF-Token") != credential.CSRFToken {
		t.Fatal("CLI client identity or CSRF credential was not applied")
	}

	credential.CSRFToken = ""
	request, _ = http.NewRequestWithContext(context.WithValue(context.Background(), cliSessionContextKey{}, credential), http.MethodPost, "https://127.0.0.1:7842/api/v1/scans", strings.NewReader("{}"))
	if err := applySessionCredential(request); err == nil {
		t.Fatal("mutation accepted a session without CSRF")
	}
}

func TestApplySessionCredentialRefusesAnotherOriginBeforeAddingSecrets(t *testing.T) {
	credential := testCLISessionCredential(t, "https://127.0.0.1:7842", time.Now().Add(time.Hour))
	ctx := context.WithValue(context.Background(), cliSessionContextKey{}, credential)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://192.168.1.20:7842/api/v1/assets", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := applySessionCredential(request); err == nil {
		t.Fatal("stored session was accepted for another origin")
	}
	if request.Header.Get("Cookie") != "" || request.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("session secrets were attached before the origin mismatch was rejected")
	}
}

func TestStoredSessionAuthenticatesJSONAndTailWithoutPrintingSecrets(t *testing.T) {
	var credential cliSessionCredential
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value != credential.SessionToken || request.UserAgent() != cliSessionUserAgent {
			http.Error(writer, "missing stored session", http.StatusUnauthorized)
			return
		}
		switch request.URL.Path {
		case "/api/v1/test-mutation":
			if request.Method != http.MethodPost || request.Header.Get("X-CSRF-Token") != credential.CSRFToken {
				http.Error(writer, "missing mutation verification", http.StatusForbidden)
				return
			}
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"accepted":true}`))
		case "/api/v1/events/stream":
			if request.Method != http.MethodGet || request.Header.Get("X-CSRF-Token") != "" {
				http.Error(writer, "unexpected stream verification", http.StatusBadRequest)
				return
			}
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = writer.Write([]byte("data: {\"status\":\"ok\"}\n\n"))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	credential = testCLISessionCredential(t, server.URL, time.Now().Add(time.Hour))
	ctx := context.WithValue(t.Context(), cliSessionContextKey{}, credential)
	ctx = context.WithValue(ctx, controlPlaneHTTPClientKey{}, server.Client())
	var response map[string]bool
	if err := apiJSON(ctx, http.MethodPost, server.URL+"/api/v1/test-mutation", map[string]bool{"requested": true}, &response); err != nil {
		t.Fatal(err)
	}
	if !response["accepted"] {
		t.Fatal("authenticated JSON response was not decoded")
	}
	var stdout, stderr bytes.Buffer
	if status := tailEvents(ctx, Environment{Stdout: &stdout, Stderr: &stderr}, server.URL); status != ExitOK {
		t.Fatalf("tail status=%d stderr=%q", status, stderr.String())
	}
	visible := stdout.String() + stderr.String()
	if strings.Contains(visible, credential.SessionToken) || strings.Contains(visible, credential.CSRFToken) {
		t.Fatal("CLI output exposed stored session material")
	}
}

func TestEnvironmentSessionCredentialIsExplicitAndComplete(t *testing.T) {
	t.Setenv("OVERWATCH_SESSION_TOKEN", "")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "orphan-agent")
	t.Setenv("OVERWATCH_CSRF_TOKEN", "")
	if _, _, err := environmentCLISessionCredential(); err == nil {
		t.Fatal("partial environment override was silently ignored")
	}
	t.Setenv("OVERWATCH_SESSION_TOKEN", "fixture-token")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "fixture-agent")
	t.Setenv("OVERWATCH_CSRF_TOKEN", "fixture-csrf")
	credential, ok, err := environmentCLISessionCredential()
	if err != nil || !ok || credential.SessionToken != "fixture-token" || credential.CSRFToken != "fixture-csrf" {
		t.Fatalf("environment credential=%+v ok=%v err=%v", credential, ok, err)
	}
}

func TestWithCLISessionLoadsOnlyTheConfiguredInstance(t *testing.T) {
	configurationRoot := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configurationRoot)
	t.Setenv("HOME", configurationRoot)
	t.Setenv("OVERWATCH_SESSION_TOKEN", "")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "")
	t.Setenv("OVERWATCH_CSRF_TOKEN", "")
	instance := "https://127.0.0.1:7842"
	path, err := cliSessionPath(instance)
	if err != nil {
		t.Fatal(err)
	}
	credential := testCLISessionCredential(t, instance, time.Now().Add(time.Hour))
	if err := saveCLISessionCredential(path, credential); err != nil {
		t.Fatal(err)
	}
	ctx, err := withCLISession(context.Background(), instance)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, instance+"/api/v1/assets", nil)
	if err := applySessionCredential(request); err != nil {
		t.Fatal(err)
	}
	cookie, err := request.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value != credential.SessionToken {
		t.Fatalf("stored session cookie=%v err=%v", cookie, err)
	}
	if _, err := withCLISession(context.Background(), "https://192.168.1.20:7842"); err != nil {
		t.Fatalf("an instance with no stored session should remain usable: %v", err)
	}
}

func TestUnauthorizedAPIErrorGivesLoginRecoveryWithoutSecrets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	status := printAPIError(Environment{Stdout: &stdout, Stderr: &stderr}, apiError{Status: http.StatusUnauthorized, Body: `{"error":"authentication_required"}`})
	if status != ExitUnauthorized || !strings.Contains(stderr.String(), "overwatch auth login") || strings.Contains(stderr.String(), "OVERWATCH_SESSION_TOKEN") {
		t.Fatalf("status=%d stderr=%q", status, stderr.String())
	}
}

func TestRemoveCLISessionRejectsUnsafeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(path, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := removeCLISessionCredential(path); err == nil {
		t.Fatal("unsafe credential file was removed")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unsafe credential file was not retained: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeCLISessionCredential(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential file remains after safe removal: %v", err)
	}
}
