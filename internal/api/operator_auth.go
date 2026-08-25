package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type operatorContextKey struct{}

type authenticatedOperator struct {
	SessionID string
	Actor     string
	CSRFHash  string
	ExpiresAt time.Time
}

func (server *Server) operatorAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !server.config.Authentication.OperatorEnabled {
			next.ServeHTTP(writer, request)
			return
		}
		if server.operatorRouteIsPublic(request) {
			next.ServeHTTP(writer, request)
			return
		}
		operator, err := server.authenticateOperator(request)
		if err != nil {
			if !errors.Is(err, storage.ErrNotFound) {
				server.internalError(writer, request, err)
				return
			}
			writeError(writer, request, http.StatusUnauthorized, "authentication_required", "operator authentication is required")
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodHead && request.Method != http.MethodOptions {
			if !sameOriginMutation(request) {
				writeError(writer, request, http.StatusForbidden, "origin_rejected", "request origin was rejected")
				return
			}
			provided := request.Header.Get("X-CSRF-Token")
			actual := auth.HashOpaqueToken(provided)
			if provided == "" || subtle.ConstantTimeCompare([]byte(actual), []byte(operator.CSRFHash)) != 1 {
				writeError(writer, request, http.StatusForbidden, "csrf_rejected", "request verification failed")
				return
			}
		}
		operatorContext := context.WithValue(request.Context(), operatorContextKey{}, operator)
		request = request.WithContext(operatorContext)
		_ = server.store.TouchOperatorSession(operatorContext, operator.SessionID, time.Now().UTC())
		next.ServeHTTP(writer, request)
	})
}

func (server *Server) operatorRouteIsPublic(request *http.Request) bool {
	if request.URL.Path == "/healthz" || request.URL.Path == "/readyz" || request.URL.Path == "/api/v1/auth/session" || request.URL.Path == "/api/v1/auth/login" || request.URL.Path == "/api/v1/events" {
		return true
	}
	// Static console assets must load so the login surface can render. Every
	// operator data route, SSE, metrics, config, and OpenAPI remains protected.
	return !strings.HasPrefix(request.URL.Path, "/api/") && request.URL.Path != server.config.Telemetry.Path
}

func (server *Server) authenticateOperator(request *http.Request) (authenticatedOperator, error) {
	cookie, err := request.Cookie(auth.SessionCookieName)
	if err != nil {
		return authenticatedOperator{}, storage.ErrNotFound
	}
	token, err := auth.ParseOpaqueToken(cookie.Value)
	if err != nil {
		return authenticatedOperator{}, storage.ErrNotFound
	}
	session, err := server.store.OperatorSession(request.Context(), auth.HashOpaqueToken(token))
	if err != nil {
		return authenticatedOperator{}, err
	}
	if session.UserAgentHash != "" && subtle.ConstantTimeCompare([]byte(session.UserAgentHash), []byte(auth.HashUserAgent(request.UserAgent()))) != 1 {
		return authenticatedOperator{}, storage.ErrNotFound
	}
	return authenticatedOperator{SessionID: session.ID, Actor: session.Actor, CSRFHash: session.CSRFHash, ExpiresAt: session.ExpiresAt}, nil
}

func (server *Server) authSession(writer http.ResponseWriter, request *http.Request) {
	if !server.config.Authentication.OperatorEnabled {
		writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: false, Authenticated: true, Actor: "local-operator"})
		return
	}
	_, _, initialized, err := server.store.OperatorCredential(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	if !initialized {
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{"code": "auth_not_initialized", "message": "operator password is not initialized", "request_id": requestID(request)}})
		return
	}
	operator, err := server.authenticateOperator(request)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			server.internalError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: true, Authenticated: false})
		return
	}
	csrfToken := ""
	// Rotate the CSRF secret by rotating the entire opaque session at login or
	// session refresh would invalidate the current browser abruptly. Instead the
	// current secret is delivered from a short-lived readable cookie set only by
	// the server and checked against the session hash below. If absent, force a
	// new login rather than exposing a stored secret.
	if csrfCookie, cookieErr := request.Cookie("overwatch_csrf"); cookieErr == nil && subtle.ConstantTimeCompare([]byte(auth.HashOpaqueToken(csrfCookie.Value)), []byte(operator.CSRFHash)) == 1 {
		csrfToken = csrfCookie.Value
	}
	if csrfToken == "" {
		clearOperatorCookies(writer)
		writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: true, Authenticated: false})
		return
	}
	expires := operator.ExpiresAt
	writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: true, Authenticated: true, Actor: operator.Actor, ExpiresAt: &expires, CSRFToken: csrfToken})
}

func (server *Server) authLogin(writer http.ResponseWriter, request *http.Request) {
	if !server.config.Authentication.OperatorEnabled {
		writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: false, Authenticated: true, Actor: "local-operator"})
		return
	}
	if !sameOriginMutation(request) {
		writeError(writer, request, http.StatusForbidden, "origin_rejected", "authentication failed")
		return
	}
	clientKey := loginClientKey(request)
	if !server.loginLimiter.Allow(clientKey, time.Now()) {
		writer.Header().Set("Retry-After", "60")
		writeError(writer, request, http.StatusTooManyRequests, "login_rate_limited", "authentication failed")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(writer, request, min(server.config.Server.RequestBodyLimitBytes, 4096), &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", "authentication failed")
		return
	}
	select {
	case server.loginSlots <- struct{}{}:
		defer func() { <-server.loginSlots }()
	default:
		writer.Header().Set("Retry-After", "1")
		writeError(writer, request, http.StatusTooManyRequests, "login_busy", "authentication is temporarily busy; retry later")
		return
	}
	hash, actor, initialized, err := server.store.OperatorCredential(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	if !initialized || !auth.VerifyPassword(hash, []byte(body.Password)) {
		server.loginLimiter.Failure(clientKey, time.Now())
		if err := server.store.RecordAudit(request.Context(), "unknown", "auth.login.failed", "operator", "operator", map[string]any{"remote": clientKey}); err != nil {
			server.internalError(writer, request, err)
			return
		}
		writeError(writer, request, http.StatusUnauthorized, "authentication_failed", "authentication failed")
		return
	}
	server.loginLimiter.Success(clientKey)
	token, err := auth.NewOpaqueToken()
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	csrfToken, err := auth.NewOpaqueToken()
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	now := time.Now().UTC()
	expires := now.Add(server.config.Authentication.SessionTTL.Value())
	session := storage.OperatorSession{ID: ids.New(), TokenHash: auth.HashOpaqueToken(token), CSRFHash: auth.HashOpaqueToken(csrfToken), Actor: actor, CreatedAt: now, ExpiresAt: expires, LastUsedAt: now, UserAgentHash: auth.HashUserAgent(request.UserAgent())}
	if err := server.store.CreateOperatorSession(request.Context(), session, server.config.Authentication.MaxSessions); err != nil {
		server.internalError(writer, request, err)
		return
	}
	secureSessionCookie(writer, token, expires)
	secureCSRFCookie(writer, csrfToken, expires)
	writeJSON(writer, http.StatusOK, contracts.AuthSession{Enabled: true, Authenticated: true, Actor: actor, ExpiresAt: &expires, CSRFToken: csrfToken})
}

func (server *Server) authLogout(writer http.ResponseWriter, request *http.Request) {
	if server.config.Authentication.OperatorEnabled {
		operator, err := server.authenticateOperator(request)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			server.internalError(writer, request, err)
			return
		}
		if err == nil {
			provided := request.Header.Get("X-CSRF-Token")
			if provided == "" || subtle.ConstantTimeCompare([]byte(auth.HashOpaqueToken(provided)), []byte(operator.CSRFHash)) != 1 {
				writeError(writer, request, http.StatusForbidden, "csrf_rejected", "request verification failed")
				return
			}
			if err := server.store.RevokeOperatorSession(request.Context(), operator.SessionID); err != nil {
				server.internalError(writer, request, err)
				return
			}
		}
	}
	clearOperatorCookies(writer)
	writeJSON(writer, http.StatusOK, map[string]bool{"logged_out": true})
}

func secureSessionCookie(writer http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(writer, &http.Cookie{Name: auth.SessionCookieName, Value: value, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
func secureCSRFCookie(writer http.ResponseWriter, value string, expires time.Time) {
	// #nosec G124 -- the double-submit CSRF value must be readable by the same-origin console; the session cookie remains HttpOnly.
	http.SetCookie(writer, &http.Cookie{Name: "overwatch_csrf", Value: value, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), Secure: true, HttpOnly: false, SameSite: http.SameSiteStrictMode})
}
func clearOperatorCookies(writer http.ResponseWriter) {
	for _, name := range []string{auth.SessionCookieName, "overwatch_csrf"} {
		// #nosec G124 -- the CSRF cookie is intentionally script-readable; both cookies are expired with Secure and Strict attributes.
		http.SetCookie(writer, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: true, HttpOnly: name == auth.SessionCookieName, SameSite: http.SameSiteStrictMode})
	}
}

func requestActor(request *http.Request) string {
	if operator, ok := request.Context().Value(operatorContextKey{}).(authenticatedOperator); ok && operator.Actor != "" {
		return operator.Actor
	}
	return "local-operator"
}

func loginClientKey(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return boundedLoginKey(request.RemoteAddr)
}
func boundedLoginKey(value string) string {
	if len(value) > 128 {
		return value[:128]
	}
	return value
}

type loginAttempt struct {
	failures     int
	window       time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}
type loginRateLimiter struct {
	mu      sync.Mutex
	entries map[string]loginAttempt
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{entries: map[string]loginAttempt{}}
}
func (limiter *loginRateLimiter) Allow(key string, now time.Time) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	item := limiter.entries[key]
	return !now.Before(item.blockedUntil)
}
func (limiter *loginRateLimiter) Failure(key string, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	item := limiter.entries[key]
	if item.window.IsZero() || now.Sub(item.window) > 15*time.Minute {
		item.failures = 0
		item.window = now
	}
	item.failures++
	item.lastSeen = now
	if item.failures >= 5 {
		item.blockedUntil = now.Add(15 * time.Minute)
	}
	limiter.entries[key] = item
	for len(limiter.entries) > 1024 {
		oldestKey := ""
		var oldest time.Time
		for candidate, value := range limiter.entries {
			if oldestKey == "" || value.lastSeen.Before(oldest) {
				oldestKey, oldest = candidate, value.lastSeen
			}
		}
		delete(limiter.entries, oldestKey)
	}
}
func (limiter *loginRateLimiter) Success(key string) {
	limiter.mu.Lock()
	delete(limiter.entries, key)
	limiter.mu.Unlock()
}
