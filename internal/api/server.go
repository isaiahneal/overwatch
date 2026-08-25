package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/scheduler"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/internal/version"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Server struct {
	config    config.Config
	store     storage.Store
	scheduler *scheduler.Scheduler
	bus       *events.Bus
	metrics   *telemetry.Metrics
	logger    *slog.Logger
	mux       *http.ServeMux
	limiter   *rateLimiter
}

func New(cfg config.Config, store storage.Store, scanScheduler *scheduler.Scheduler, bus *events.Bus, metrics *telemetry.Metrics, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	server := &Server{config: cfg, store: store, scheduler: scanScheduler, bus: bus, metrics: metrics, logger: logger, mux: http.NewServeMux(), limiter: newRateLimiter(200, 100)}
	server.routes()
	return server
}

func (server *Server) Handler() http.Handler {
	return server.security(server.requestLog(server.mux))
}

func (server *Server) routes() {
	server.mux.HandleFunc("GET /healthz", server.health)
	server.mux.HandleFunc("GET /readyz", server.ready)
	server.mux.HandleFunc("GET /api/v1/version", server.version)
	server.mux.HandleFunc("GET /api/v1/summary", server.summary)
	server.mux.HandleFunc("GET /api/v1/assets", server.listAssets)
	server.mux.HandleFunc("GET /api/v1/assets/{id}", server.getAsset)
	server.mux.HandleFunc("POST /api/v1/assets/{id}/merge", server.mergeAsset)
	server.mux.HandleFunc("POST /api/v1/assets/{id}/split", server.splitAsset)
	server.mux.HandleFunc("GET /api/v1/flows", server.listFlows)
	server.mux.HandleFunc("GET /api/v1/alerts", server.listAlerts)
	server.mux.HandleFunc("POST /api/v1/alerts/{id}/{action}", server.updateAlert)
	server.mux.HandleFunc("GET /api/v1/scans", server.listScans)
	server.mux.HandleFunc("GET /api/v1/discovery/suggestions", server.discoverySuggestions)
	server.mux.HandleFunc("GET /api/v1/sensors", server.listSensors)
	server.mux.HandleFunc("POST /api/v1/scans", server.scheduleScan)
	server.mux.HandleFunc("POST /api/v1/scans/{id}/cancel", server.cancelScan)
	server.mux.HandleFunc("POST /api/v1/events", server.ingest)
	server.mux.HandleFunc("GET /api/v1/events/stream", server.stream)
	server.mux.HandleFunc("GET /api/v1/config", server.redactedConfig)
	server.mux.HandleFunc("GET "+server.config.Telemetry.Path, server.prometheus)
	server.mux.HandleFunc("GET /api/v1/openapi.yaml", server.openapi)
	server.mux.Handle("GET /", server.webHandler("web/dist"))
}

func (server *Server) health(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{"status": "healthy", "version": version.Version})
}

func (server *Server) ready(writer http.ResponseWriter, request *http.Request) {
	ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
	defer cancel()
	if _, err := server.store.Summary(ctx); err != nil {
		writeError(writer, request, http.StatusServiceUnavailable, "not_ready", "database is unavailable")
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ready"})
}

func (server *Server) version(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, version.Current())
}

func (server *Server) summary(writer http.ResponseWriter, request *http.Request) {
	summary, err := server.store.Summary(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, summary)
}

func (server *Server) listAssets(writer http.ResponseWriter, request *http.Request) {
	page, err := server.store.ListAssets(request.Context(), listOptions(request))
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) getAsset(writer http.ResponseWriter, request *http.Request) {
	asset, err := server.store.GetAsset(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, asset)
}

func (server *Server) mergeAsset(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		TargetID string `json:"target_id"`
		Actor    string `json:"actor"`
		Reason   string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if body.Actor == "" {
		body.Actor = "local-operator"
	}
	action, err := server.store.MergeAssets(request.Context(), request.PathValue("id"), body.TargetID, body.Actor, body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "source or target asset not found")
		return
	}
	if err != nil {
		writeError(writer, request, http.StatusConflict, "identity_conflict", err.Error())
		return
	}
	server.bus.Publish("asset.identity_merged", action)
	writeJSON(writer, http.StatusOK, action)
}

func (server *Server) splitAsset(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if body.Actor == "" {
		body.Actor = "local-operator"
	}
	action, err := server.store.SplitAsset(request.Context(), request.PathValue("id"), body.Actor, body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err != nil {
		writeError(writer, request, http.StatusConflict, "identity_conflict", err.Error())
		return
	}
	server.bus.Publish("asset.identity_split", action)
	writeJSON(writer, http.StatusOK, action)
}

func (server *Server) listFlows(writer http.ResponseWriter, request *http.Request) {
	page, err := server.store.ListFlows(request.Context(), listOptions(request))
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) discoverySuggestions(writer http.ResponseWriter, request *http.Request) {
	validator, err := discovery.NewScopeValidator(server.config.AuthorizedScopes, 4096)
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"items": discovery.NetworkSuggestions(validator)})
}

func (server *Server) listAlerts(writer http.ResponseWriter, request *http.Request) {
	options := listOptions(request)
	options.Status = request.URL.Query().Get("status")
	page, err := server.store.ListAlerts(request.Context(), options)
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) updateAlert(writer http.ResponseWriter, request *http.Request) {
	action := request.PathValue("action")
	statuses := map[string]string{"acknowledge": "acknowledged", "resolve": "resolved", "suppress": "suppressed", "reopen": "open"}
	status, ok := statuses[action]
	if !ok {
		writeError(writer, request, http.StatusBadRequest, "invalid_action", "unsupported alert action")
		return
	}
	var body struct {
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if strings.TrimSpace(body.Actor) == "" {
		body.Actor = "local-operator"
	}
	alert, err := server.store.UpdateAlert(request.Context(), request.PathValue("id"), status, body.Actor, body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("alert.updated", alert)
	writeJSON(writer, http.StatusOK, alert)
}

func (server *Server) listScans(writer http.ResponseWriter, request *http.Request) {
	page, err := server.store.ListScans(request.Context(), listOptions(request))
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) listSensors(writer http.ResponseWriter, request *http.Request) {
	sensors, err := server.store.ListSensors(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"items": sensors})
}

func (server *Server) scheduleScan(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		CIDR     string `json:"cidr"`
		Profile  string `json:"profile"`
		SensorID string `json:"sensor_id"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if body.SensorID == "" {
		body.SensorID = server.config.Sensor.ID
	}
	scan, err := server.scheduler.Schedule(request.Context(), scheduler.Request{CIDR: body.CIDR, Profile: body.Profile, SensorID: body.SensorID, Initiator: "local-operator"})
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "scan_rejected", err.Error())
		return
	}
	writeJSON(writer, http.StatusAccepted, scan)
}

func (server *Server) cancelScan(writer http.ResponseWriter, request *http.Request) {
	if err := server.scheduler.Cancel(request.PathValue("id")); errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "active scan not found")
		return
	} else if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusAccepted, map[string]string{"status": "cancelling"})
}

func (server *Server) ingest(writer http.ResponseWriter, request *http.Request) {
	if !server.limiter.Allow() {
		writer.Header().Set("Retry-After", "1")
		writeError(writer, request, http.StatusTooManyRequests, "rate_limited", "ingestion rate limit exceeded")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, server.config.Server.RequestBodyLimitBytes))
	if err != nil {
		writeError(writer, request, http.StatusRequestEntityTooLarge, "request_too_large", "event exceeds ingestion limit")
		return
	}
	var event contracts.Event
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		_ = server.store.Quarantine(request.Context(), "", "", "JSON decode: "+err.Error(), raw)
		server.metrics.QuarantinedEvents.Add(1)
		writeError(writer, request, http.StatusBadRequest, "invalid_event", "event JSON is invalid")
		return
	}
	if err := auth.Tokens(server.config.Authentication.SensorTokens).Authenticate(event.SensorID, request.Header.Get("Authorization")); err != nil {
		writeError(writer, request, http.StatusUnauthorized, "unauthorized", "sensor authentication failed")
		return
	}
	if err := events.Validate(event, time.Now().UTC()); err != nil {
		_ = server.store.Quarantine(request.Context(), event.SensorID, event.EventID, err.Error(), raw)
		server.metrics.QuarantinedEvents.Add(1)
		writeError(writer, request, http.StatusUnprocessableEntity, "invalid_event", err.Error())
		return
	}
	result, err := server.store.Ingest(request.Context(), event)
	if err != nil {
		server.metrics.IngestionErrors.Add(1)
		server.internalError(writer, request, err)
		return
	}
	if result.Duplicate {
		server.metrics.DuplicateEvents.Add(1)
	} else {
		server.metrics.IngestedEvents.Add(1)
		server.bus.Publish("observation.ingested", result)
	}
	writeJSON(writer, http.StatusAccepted, result)
}

func (server *Server) stream(writer http.ResponseWriter, request *http.Request) {
	flusher, ok := writer.(http.Flusher)
	if !ok {
		writeError(writer, request, http.StatusInternalServerError, "stream_unavailable", "streaming is unavailable")
		return
	}
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.Header().Set("Cache-Control", "no-cache, no-store")
	writer.Header().Set("X-Accel-Buffering", "no")
	subscription := server.bus.Subscribe()
	defer subscription.Close()
	server.metrics.SSEConnections.Add(1)
	defer server.metrics.SSEConnections.Add(-1)
	_, _ = fmt.Fprint(writer, ": connected\n\n")
	flusher.Flush()
	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()
	for {
		select {
		case <-request.Context().Done():
			return
		case payload, ok := <-subscription.C:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(writer, "event: update\ndata: %s\n\n", payload)
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = fmt.Fprint(writer, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func (server *Server) redactedConfig(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, server.config.Redacted())
}

func (server *Server) prometheus(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "text/plain; version=0.0.4")
	server.metrics.WritePrometheus(writer)
}

func (server *Server) openapi(writer http.ResponseWriter, request *http.Request) {
	data, err := os.ReadFile("docs/api/openapi.yaml")
	if err != nil {
		writeError(writer, request, http.StatusNotFound, "not_found", "OpenAPI document is unavailable")
		return
	}
	writer.Header().Set("Content-Type", "application/yaml")
	_, _ = writer.Write(data)
}

func (server *Server) webHandler(root string) http.Handler {
	files := http.FileServer(http.Dir(root))
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path := filepath.Clean(strings.TrimPrefix(request.URL.Path, "/"))
		if path == ".." || strings.HasPrefix(path, ".."+string(filepath.Separator)) {
			writeError(writer, request, http.StatusBadRequest, "invalid_path", "path is invalid")
			return
		}
		if path == "." {
			path = "index.html"
		}
		if _, err := os.Stat(filepath.Join(root, path)); err == nil {
			if contentType := mime.TypeByExtension(filepath.Ext(path)); contentType != "" {
				writer.Header().Set("Content-Type", contentType)
			}
			files.ServeHTTP(writer, request)
			return
		}
		if _, err := os.Stat(filepath.Join(root, "index.html")); err != nil {
			writeError(writer, request, http.StatusServiceUnavailable, "web_unavailable", "web console is not built; run the Vite development server or npm run build")
			return
		}
		request.URL.Path = "/"
		files.ServeHTTP(writer, request)
	})
}

func (server *Server) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := request.Header.Get("X-Request-ID")
		if len(requestID) < 8 || len(requestID) > 128 || strings.ContainsAny(requestID, "\r\n") {
			requestID = ids.New()
		}
		request = request.WithContext(context.WithValue(request.Context(), requestIDKey{}, requestID))
		writer.Header().Set("X-Request-ID", requestID)
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		writer.Header().Set("Strict-Transport-Security", "max-age=31536000")
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if request.Method != http.MethodGet && request.Method != http.MethodHead && request.Method != http.MethodOptions {
			if !sameOriginMutation(request) {
				writeError(writer, request, http.StatusForbidden, "cross_site_request", "cross-site mutations are not allowed")
				return
			}
			if requiresJSON(request) && !hasJSONContentType(request) {
				writeError(writer, request, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
		}
		next.ServeHTTP(writer, request)
	})
}

func sameOriginMutation(request *http.Request) bool {
	if strings.EqualFold(request.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := request.Header.Get("Origin")
	if origin == "" {
		// Non-browser clients do not normally send Origin. Authentication and the
		// trusted host/network remain the trust boundary for those clients.
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Host != "" && strings.EqualFold(parsed.Host, request.Host)
}

func requiresJSON(request *http.Request) bool {
	if request.Method != http.MethodPost || !strings.HasPrefix(request.URL.Path, "/api/v1/") {
		return false
	}
	return request.URL.Path == "/api/v1/events" || request.URL.Path == "/api/v1/scans" || strings.HasPrefix(request.URL.Path, "/api/v1/alerts/") || strings.HasPrefix(request.URL.Path, "/api/v1/assets/")
}

func hasJSONContentType(request *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/json"
}

func (server *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		next.ServeHTTP(writer, request)
		server.logger.Info("http request", "request_id", requestID(request), "method", request.Method, "path", request.URL.Path, "duration_ms", time.Since(started).Milliseconds())
	})
}

func (server *Server) internalError(writer http.ResponseWriter, request *http.Request, err error) {
	server.logger.Error("request failed", "request_id", requestID(request), "error", err)
	writeError(writer, request, http.StatusInternalServerError, "internal_error", "request failed; consult logs with the request ID")
}

func listOptions(request *http.Request) storage.ListOptions {
	limit, _ := strconv.Atoi(request.URL.Query().Get("limit"))
	return storage.ListOptions{Limit: limit, Cursor: request.URL.Query().Get("cursor"), Query: request.URL.Query().Get("q")}
}

func decodeJSON(writer http.ResponseWriter, request *http.Request, maximum int64, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maximum))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeError(writer http.ResponseWriter, request *http.Request, status int, code, message string) {
	writeJSON(writer, status, map[string]any{"error": map[string]string{"code": code, "message": message, "request_id": requestID(request)}})
}

type requestIDKey struct{}

func requestID(request *http.Request) string {
	value, _ := request.Context().Value(requestIDKey{}).(string)
	return value
}

type rateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	capacity float64
	rate     float64
	last     time.Time
}

func newRateLimiter(capacity, perSecond float64) *rateLimiter {
	return &rateLimiter{tokens: capacity, capacity: capacity, rate: perSecond, last: time.Now()}
}

func (limiter *rateLimiter) Allow() bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	now := time.Now()
	limiter.tokens = min(limiter.capacity, limiter.tokens+now.Sub(limiter.last).Seconds()*limiter.rate)
	limiter.last = now
	if limiter.tokens < 1 {
		return false
	}
	limiter.tokens--
	return true
}
