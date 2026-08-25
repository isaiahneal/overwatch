package api

import (
	"context"
	"encoding/json"
	"errors"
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

type authTestStore struct {
	testStore
	mu               sync.Mutex
	hash             string
	sessions         map[string]storage.OperatorSession
	revoked          bool
	revokeErr        error
	sessionErr       error
	sessionErrAtCall int
	sessionCalls     int
}

func (store *authTestStore) OperatorCredential(context.Context) (string, string, bool, error) {
	return store.hash, "operator", store.hash != "", nil
}
func (store *authTestStore) CreateOperatorSession(_ context.Context, session storage.OperatorSession, _ int) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.sessions[session.TokenHash] = session
	return nil
}
func (store *authTestStore) OperatorSession(_ context.Context, hash string) (storage.OperatorSession, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.sessionCalls++
	if store.sessionErr != nil && (store.sessionErrAtCall == 0 || store.sessionCalls == store.sessionErrAtCall) {
		return storage.OperatorSession{}, store.sessionErr
	}
	session, ok := store.sessions[hash]
	if !ok || store.revoked {
		return session, storage.ErrNotFound
	}
	return session, nil
}
func (store *authTestStore) TouchOperatorSession(context.Context, string, time.Time) error {
	return nil
}
func (store *authTestStore) RevokeOperatorSession(_ context.Context, _ string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.revokeErr != nil {
		return store.revokeErr
	}
	store.revoked = true
	return nil
}
func (store *authTestStore) RecordAudit(context.Context, string, string, string, string, map[string]any) error {
	return nil
}
func (store *authTestStore) Summary(context.Context) (contracts.Summary, error) {
	return contracts.Summary{}, nil
}

func TestOperatorSessionStoreFailureIsSanitizedServerError(t *testing.T) {
	token, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	store := &authTestStore{
		hash:       "initialized-fixture",
		sessions:   map[string]storage.OperatorSession{},
		sessionErr: errors.New("fixture database host and query detail"),
	}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	for _, path := range []string{"/api/v1/summary", "/api/v1/auth/session"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842"+path, nil)
			request.Header.Set("User-Agent", "browser-test")
			request.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), `"code":"internal_error"`) ||
				!strings.Contains(response.Body.String(), `"request_id"`) ||
				strings.Contains(response.Body.String(), "fixture database") {
				t.Fatalf("session store failure was not sanitized: %s", response.Body.String())
			}
		})
	}
}

func TestOperatorLoginCookieProtectionAndCSRF(t *testing.T) {
	hash, err := auth.HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	store := &authTestStore{hash: hash, sessions: map[string]storage.OperatorSession{}}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	unauthorized := httptest.NewRecorder()
	server.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/summary", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unprotected summary status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	loginRequest := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	loginRequest.Header.Set("Origin", "https://127.0.0.1:7842")
	loginRequest.Header.Set("User-Agent", "browser-test")
	login := httptest.NewRecorder()
	server.Handler().ServeHTTP(login, loginRequest)
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	var response contracts.AuthSession
	if err := json.Unmarshal(login.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Authenticated || response.CSRFToken == "" {
		t.Fatalf("session=%+v", response)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		if cookie.Name == auth.SessionCookieName {
			sessionCookie = cookie
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
				t.Fatalf("insecure cookie %+v", cookie)
			}
		}
	}
	if sessionCookie == nil {
		t.Fatal("session cookie missing")
	}

	authorizedRequest := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:7842/api/v1/summary", nil)
	authorizedRequest.AddCookie(sessionCookie)
	authorizedRequest.Header.Set("User-Agent", "browser-test")
	authorized := httptest.NewRecorder()
	server.Handler().ServeHTTP(authorized, authorizedRequest)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authorized status=%d body=%s", authorized.Code, authorized.Body.String())
	}

	crossOrigin := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/logout", strings.NewReader(`{}`))
	crossOrigin.AddCookie(sessionCookie)
	crossOrigin.Header.Set("Content-Type", "application/json")
	crossOrigin.Header.Set("Origin", "https://attacker.example")
	crossOrigin.Header.Set("User-Agent", "browser-test")
	crossOrigin.Header.Set("X-CSRF-Token", response.CSRFToken)
	crossOriginResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(crossOriginResponse, crossOrigin)
	if crossOriginResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-origin mutation status=%d body=%s", crossOriginResponse.Code, crossOriginResponse.Body.String())
	}

	mutation := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/logout", strings.NewReader(`{}`))
	mutation.AddCookie(sessionCookie)
	mutation.Header.Set("Content-Type", "application/json")
	mutation.Header.Set("Origin", "https://127.0.0.1:7842")
	mutation.Header.Set("User-Agent", "browser-test")
	blocked := httptest.NewRecorder()
	server.Handler().ServeHTTP(blocked, mutation)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("CSRF-free mutation status=%d body=%s", blocked.Code, blocked.Body.String())
	}

	mutation = httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/logout", strings.NewReader(`{}`))
	mutation.AddCookie(sessionCookie)
	mutation.Header.Set("Content-Type", "application/json")
	mutation.Header.Set("Origin", "https://127.0.0.1:7842")
	mutation.Header.Set("User-Agent", "browser-test")
	mutation.Header.Set("X-CSRF-Token", response.CSRFToken)
	logout := httptest.NewRecorder()
	server.Handler().ServeHTTP(logout, mutation)
	if logout.Code != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", logout.Code, logout.Body.String())
	}
}

func TestOperatorLoginFailureIsGeneric(t *testing.T) {
	hash, _ := auth.HashPassword([]byte("correct horse battery staple"))
	store := &authTestStore{hash: hash, sessions: map[string]storage.OperatorSession{}}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(`{"password":"wrong password value"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://127.0.0.1:7842")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "authentication failed") || strings.Contains(response.Body.String(), "password") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestLogoutDoesNotClaimSuccessWhenDurableRevocationFails(t *testing.T) {
	token, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	session := storage.OperatorSession{ID: "session-revoke-failure", TokenHash: auth.HashOpaqueToken(token), CSRFHash: auth.HashOpaqueToken(csrf), Actor: "operator", ExpiresAt: time.Now().Add(time.Hour), UserAgentHash: auth.HashUserAgent("browser-test")}
	store := &authTestStore{sessions: map[string]storage.OperatorSession{session.TokenHash: session}, revokeErr: errors.New("fixture database unavailable")}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/logout", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://127.0.0.1:7842")
	request.Header.Set("User-Agent", "browser-test")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || store.revoked {
		t.Fatalf("status=%d revoked=%v body=%s", response.Code, store.revoked, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == auth.SessionCookieName && cookie.MaxAge < 0 {
			t.Fatal("failed logout cleared the client cookie while the server token remained active")
		}
	}
}

func TestLogoutDoesNotClearCookieWhenSecondSessionLookupFails(t *testing.T) {
	token, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := auth.NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	session := storage.OperatorSession{
		ID:            "session-second-lookup-failure",
		TokenHash:     auth.HashOpaqueToken(token),
		CSRFHash:      auth.HashOpaqueToken(csrf),
		Actor:         "operator",
		ExpiresAt:     time.Now().Add(time.Hour),
		UserAgentHash: auth.HashUserAgent("browser-test"),
	}
	store := &authTestStore{
		sessions:         map[string]storage.OperatorSession{session.TokenHash: session},
		sessionErr:       errors.New("fixture database unavailable on repeated lookup"),
		sessionErrAtCall: 2,
	}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/logout", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://127.0.0.1:7842")
	request.Header.Set("User-Agent", "browser-test")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusInternalServerError || store.revoked {
		t.Fatalf("status=%d revoked=%v body=%s", response.Code, store.revoked, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "fixture database") {
		t.Fatalf("logout leaked storage failure: %s", response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == auth.SessionCookieName && cookie.MaxAge < 0 {
			t.Fatal("failed repeated lookup cleared the client cookie while server revocation was unknown")
		}
	}
}

func TestLoginLimiterMaintainsHardClientCap(t *testing.T) {
	limiter := newLoginRateLimiter()
	now := time.Now()
	for index := 0; index < 2048; index++ {
		limiter.Failure(fmt.Sprintf("192.0.2.%d", index), now.Add(time.Duration(index)*time.Millisecond))
	}
	if len(limiter.entries) != 1024 {
		t.Fatalf("login limiter entries=%d want=1024", len(limiter.entries))
	}
}

func TestOperatorLoginBoundsConcurrentPasswordVerification(t *testing.T) {
	hash, err := auth.HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	store := &authTestStore{hash: hash, sessions: map[string]storage.OperatorSession{}}
	cfg := config.Default()
	cfg.Authentication.OperatorEnabled = true
	server := New(cfg, store, nil, events.NewBus(2), &telemetry.Metrics{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for index := 0; index < cap(server.loginSlots); index++ {
		server.loginSlots <- struct{}{}
	}
	defer func() {
		for index := 0; index < cap(server.loginSlots); index++ {
			<-server.loginSlots
		}
	}()

	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7842/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://127.0.0.1:7842")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "1" || !strings.Contains(response.Body.String(), `"code":"login_busy"`) {
		t.Fatalf("status=%d retry=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
}
