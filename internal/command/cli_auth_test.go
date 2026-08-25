package command

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestEstablishCLISessionUsesStableIdentityAndProtectedCookies(t *testing.T) {
	sessionToken, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().Add(time.Hour).UTC()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/api/v1/auth/login" {
			http.Error(writer, "wrong login endpoint", http.StatusNotFound)
			return
		}
		if request.UserAgent() != cliSessionUserAgent || request.Header.Get("Content-Type") != "application/json" {
			http.Error(writer, "bad CLI request", http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || body["password"] != "correct horse" {
			http.Error(writer, "bad password body", http.StatusBadRequest)
			return
		}
		http.SetCookie(writer, &http.Cookie{Name: auth.SessionCookieName, Value: sessionToken, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expiresAt})
		_ = json.NewEncoder(writer).Encode(contracts.AuthSession{Enabled: true, Authenticated: true, Actor: "operator", ExpiresAt: &expiresAt, CSRFToken: csrfToken})
	}))
	defer server.Close()
	instance := strings.Replace(server.URL, "http://", "https://", 1)
	client := server.Client()
	client.Transport = rewriteHTTPSForTest{base: server.Client().Transport}
	session, credential, err := establishCLISession(context.Background(), client, instance, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if !session.Authenticated || credential.SessionToken != sessionToken || credential.CSRFToken != csrfToken || credential.UserAgent != cliSessionUserAgent {
		t.Fatalf("session=%+v credential=%+v", session, credential)
	}
}

type rewriteHTTPSForTest struct{ base http.RoundTripper }

func (transport rewriteHTTPSForTest) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.URL.Scheme = "http"
	return transport.base.RoundTrip(clone)
}

func TestRevokeFailureRetainsStoredCLISession(t *testing.T) {
	instance := "https://127.0.0.1:7842"
	credential := testCLISessionCredential(t, instance, time.Now().Add(time.Hour))
	path := testCLISessionFile(t.TempDir(), "session.json")
	if err := saveCLISessionCredential(path, credential); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-CSRF-Token") != credential.CSRFToken {
			http.Error(writer, "missing csrf", http.StatusBadRequest)
			return
		}
		http.Error(writer, "temporary failure", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	testInstance := strings.Replace(server.URL, "http://", "https://", 1)
	credential.Instance = testInstance
	client := server.Client()
	client.Transport = rewriteHTTPSForTest{base: server.Client().Transport}
	err := revokeAndRemoveCLISession(context.Background(), client, testInstance, cliSessionSource{Credential: credential, Path: path, Stored: true})
	if err == nil {
		t.Fatal("logout unexpectedly succeeded")
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("logout failure removed the retryable credential: %v", statErr)
	}
}

func TestRevokeSuccessRemovesStoredCLISession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"logged_out":true}`))
	}))
	defer server.Close()
	instance := strings.Replace(server.URL, "http://", "https://", 1)
	credential := testCLISessionCredential(t, instance, time.Now().Add(time.Hour))
	path := testCLISessionFile(t.TempDir(), "session.json")
	if err := saveCLISessionCredential(path, credential); err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Transport = rewriteHTTPSForTest{base: server.Client().Transport}
	if err := revokeAndRemoveCLISession(context.Background(), client, instance, cliSessionSource{Credential: credential, Path: path, Stored: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("successful logout retained the credential: %v", err)
	}
}

func TestReadSinglePasswordAcceptsOneBoundedStdinLine(t *testing.T) {
	var stderr bytes.Buffer
	password, err := readSinglePassword(Environment{Stdin: strings.NewReader("secret value\nignored\n"), Stderr: &stderr})
	if err != nil || string(password) != "secret value" || stderr.Len() != 0 {
		t.Fatalf("password=%q err=%v stderr=%q", password, err, stderr.String())
	}
	zeroBytes(password)
	if _, err := readSinglePassword(Environment{Stdin: strings.NewReader(strings.Repeat("x", 1025)), Stderr: &stderr}); err == nil {
		t.Fatal("oversized stdin password accepted")
	}
}
