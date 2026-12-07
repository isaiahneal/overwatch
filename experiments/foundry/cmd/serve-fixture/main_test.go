package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/export/foundrylab"
)

func TestListenAddressMustBeNumericLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "127.8.9.10:8080", "[::1]:0"} {
		if err := validateListenAddress(address); err != nil {
			t.Errorf("validateListenAddress(%q): %v", address, err)
		}
	}
	for _, address := range []string{"", ":0", "0.0.0.0:0", "[::]:0", "localhost:0", "192.168.1.10:0", "127.0.0.1:http"} {
		if err := validateListenAddress(address); err == nil {
			t.Errorf("validateListenAddress(%q) unexpectedly succeeded", address)
		}
	}
}

func TestDeclaredResponseAndHead(t *testing.T) {
	fixture := loadFixture(t)
	handler := newFixtureHandler(fixture)
	wantType, wantBody, ok := fixture.Response("/api/v1/version")
	if !ok {
		t.Fatal("fixture version response is missing")
	}

	get := httptest.NewRecorder()
	handler.ServeHTTP(get, newFixtureRequest(http.MethodGet, "/api/v1/version", nil))
	if get.Code != http.StatusOK || get.Header().Get("Content-Type") != wantType || !bytes.Equal(get.Body.Bytes(), wantBody) {
		t.Fatalf("GET status=%d type=%q body=%q", get.Code, get.Header().Get("Content-Type"), get.Body.String())
	}

	head := httptest.NewRecorder()
	handler.ServeHTTP(head, newFixtureRequest(http.MethodHead, "/api/v1/version", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD status=%d length=%q body=%q", head.Code, head.Header().Get("Content-Length"), head.Body.String())
	}
}

func TestLimitNormalizationPreservesCursor(t *testing.T) {
	fixture := loadFixture(t)
	handler := newFixtureHandler(fixture)
	_, expected, ok := fixture.Response("/api/v1/assets?cursor=YXNzZXRzLXBhZ2UtMg&limit=200")
	if !ok {
		t.Fatal("fixture cursor response is missing")
	}
	for _, requestTarget := range []string{
		"/api/v1/assets?limit=100&cursor=YXNzZXRzLXBhZ2UtMg",
		"/api/v1/assets?limit=200&cursor=YXNzZXRzLXBhZ2UtMg",
	} {
		request := newFixtureRequest(http.MethodGet, requestTarget, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), expected) {
			t.Fatalf("normalized response for %s status=%d body=%q", requestTarget, response.Code, response.Body.String())
		}
	}
}

func TestMethodAndUnknownRouteAreRejected(t *testing.T) {
	handler := newFixtureHandler(loadFixture(t))

	post := httptest.NewRecorder()
	handler.ServeHTTP(post, newFixtureRequest(http.MethodPost, "/api/v1/version", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" || post.Body.String() != "method not allowed\n" {
		t.Fatalf("POST status=%d allow=%q body=%q", post.Code, post.Header().Get("Allow"), post.Body.String())
	}

	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, newFixtureRequest(http.MethodGet, "/api/v1/not-declared", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown route status=%d body=%q", missing.Code, missing.Body.String())
	}
}

func TestRequestBodiesAndUndeclaredQueryVariantsAreRejected(t *testing.T) {
	handler := newFixtureHandler(loadFixture(t))

	for _, request := range []*http.Request{
		newFixtureRequest(http.MethodGet, "/api/v1/version", strings.NewReader("unexpected")),
		newFixtureRequest(http.MethodGet, "/api/v1/assets?limit=100&limit=100", nil),
		newFixtureRequest(http.MethodGet, "/api/v1/assets?limit=100&extra=true", nil),
		newFixtureRequest(http.MethodGet, "/api/v1/assets?limit=100&cursor=unknown", nil),
		newFixtureRequest(http.MethodGet, "/api/v1/assets?limit=99", nil),
		newFixtureRequest(http.MethodGet, "/api/v1/assets/?limit=100", nil),
		newFixtureRequest(http.MethodGet, "http://example.test/api/v1/version", nil),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code == http.StatusOK {
			t.Fatalf("unexpected success for %s", request.URL)
		}
	}

	unknownLength := newFixtureRequest(http.MethodGet, "/api/v1/version", strings.NewReader("unexpected"))
	unknownLength.ContentLength = -1
	unknownLength.TransferEncoding = nil
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, unknownLength)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown-length request body status=%d", response.Code)
	}
}

func TestOverlongRequestTargetIsRejected(t *testing.T) {
	handler := newFixtureHandler(loadFixture(t))
	request := newFixtureRequest(http.MethodGet, "/api/v1/assets?cursor="+strings.Repeat("x", maximumRequestURI), nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestURITooLong {
		t.Fatalf("overlong request target status=%d", response.Code)
	}
}

func TestDefensiveHeadersApplyToSuccessAndErrors(t *testing.T) {
	handler := newFixtureHandler(loadFixture(t))
	for _, request := range []*http.Request{
		newFixtureRequest(http.MethodGet, "/api/v1/version", nil),
		newFixtureRequest(http.MethodGet, "/api/v1/not-declared", nil),
		newFixtureRequest(http.MethodDelete, "/api/v1/version", nil),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Header().Get(syntheticHeader) != "true" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("defensive headers missing for %s %s: %v", request.Method, request.URL, response.Header())
		}
	}
}

func TestHostMustBeNumericLoopback(t *testing.T) {
	handler := newFixtureHandler(loadFixture(t))
	for _, host := range []string{"127.0.0.1", "127.0.0.1:43123", "[::1]", "[::1]:43123"} {
		request := newFixtureRequest(http.MethodGet, "/api/v1/version", nil)
		request.Host = host
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("host %q status=%d body=%q", host, response.Code, response.Body.String())
		}
	}
	for _, host := range []string{"", "localhost:43123", "example.test", "192.168.1.10:43123", "127.0.0.1:0", "127.0.0.1:043123"} {
		request := newFixtureRequest(http.MethodGet, "/api/v1/version", nil)
		request.Host = host
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %q status=%d body=%q", host, response.Code, response.Body.String())
		}
	}
}

func TestServeStopsAfterContextCancellation(t *testing.T) {
	fixture := loadFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		err := serve(ctx, fixture, defaultListenAddr, writer)
		_ = writer.CloseWithError(err)
		done <- err
	}()

	scanner := bufio.NewScanner(reader)
	if !scanner.Scan() {
		t.Fatalf("read base URL: %v", scanner.Err())
	}
	baseURL := scanner.Text()
	if !scanner.Scan() || scanner.Text() != syntheticWarning {
		t.Fatalf("unexpected warning %q", scanner.Text())
	}

	client := &http.Client{Timeout: time.Second}
	response, err := client.Get(baseURL + "/api/v1/version")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fixture server did not shut down")
	}
}

func TestServeRejectsMissingDependenciesAndCancelledContext(t *testing.T) {
	fixture := loadFixture(t)
	if err := serve(t.Context(), nil, defaultListenAddr, io.Discard); err == nil {
		t.Fatal("nil fixture unexpectedly succeeded")
	}
	if err := serve(t.Context(), fixture, defaultListenAddr, nil); err == nil {
		t.Fatal("nil output writer unexpectedly succeeded")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := serve(ctx, fixture, defaultListenAddr, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error=%v", err)
	}
}

func loadFixture(t *testing.T) *foundrylab.SyntheticFixture {
	t.Helper()
	fixture, err := foundrylab.LoadSyntheticFixture(filepath.Join("..", "..", "fixtures", "synthetic-source-api.json"))
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func newFixtureRequest(method, target string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, target, body)
	request.Host = "127.0.0.1:43123"
	return request
}
