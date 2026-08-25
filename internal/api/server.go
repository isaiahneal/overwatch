package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	pathpkg "path"
	"strconv"
	"strings"
	"sync"
	"time"

	apidocs "github.com/isaiahneal/overwatch/docs/api"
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
	config       config.Config
	store        storage.Store
	scheduler    *scheduler.Scheduler
	bus          *events.Bus
	metrics      *telemetry.Metrics
	logger       *slog.Logger
	mux          *http.ServeMux
	limiter      *rateLimiter
	loginLimiter *loginRateLimiter
	loginSlots   chan struct{}
}

func New(cfg config.Config, store storage.Store, scanScheduler *scheduler.Scheduler, bus *events.Bus, metrics *telemetry.Metrics, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	server := &Server{config: cfg, store: store, scheduler: scanScheduler, bus: bus, metrics: metrics, logger: logger, mux: http.NewServeMux(), limiter: newRateLimiter(200, 100), loginLimiter: newLoginRateLimiter(), loginSlots: make(chan struct{}, 2)}
	server.routes()
	return server
}

func (server *Server) Handler() http.Handler {
	return server.security(server.operatorAccess(server.requestLog(server.mux)))
}

func (server *Server) routes() {
	server.mux.HandleFunc("GET /healthz", server.health)
	server.mux.HandleFunc("GET /readyz", server.ready)
	server.mux.HandleFunc("GET /api/v1/version", server.version)
	server.mux.HandleFunc("GET /api/v1/auth/session", server.authSession)
	server.mux.HandleFunc("POST /api/v1/auth/login", server.authLogin)
	server.mux.HandleFunc("POST /api/v1/auth/logout", server.authLogout)
	server.mux.HandleFunc("GET /api/v1/summary", server.summary)
	server.mux.HandleFunc("GET /api/v1/assets", server.listAssets)
	server.mux.HandleFunc("GET /api/v1/assets/{id}", server.getAsset)
	server.mux.HandleFunc("GET /api/v1/assets/{id}/timeline", server.assetTimeline)
	server.mux.HandleFunc("PATCH /api/v1/assets/{id}/role", server.updateAssetRole)
	server.mux.HandleFunc("POST /api/v1/assets/{id}/merge", server.mergeAsset)
	server.mux.HandleFunc("POST /api/v1/assets/{id}/split", server.splitAsset)
	server.mux.HandleFunc("GET /api/v1/flows", server.listFlows)
	server.mux.HandleFunc("GET /api/v1/flows/{id}", server.getFlow)
	server.mux.HandleFunc("GET /api/v1/alerts", server.listAlerts)
	server.mux.HandleFunc("GET /api/v1/alerts/{id}", server.getAlert)
	server.mux.HandleFunc("POST /api/v1/alerts/{id}/{action}", server.updateAlert)
	server.mux.HandleFunc("GET /api/v1/scans", server.listScans)
	server.mux.HandleFunc("GET /api/v1/scans/{id}", server.getScan)
	server.mux.HandleFunc("GET /api/v1/scans/{id}/diff", server.scanDiff)
	server.mux.HandleFunc("GET /api/v1/search", server.search)
	server.mux.HandleFunc("GET /api/v1/investigations", server.listInvestigations)
	server.mux.HandleFunc("GET /api/v1/investigations/{id}", server.getInvestigation)
	server.mux.HandleFunc("GET /api/v1/investigations/{id}/evidence", server.investigationEvidence)
	server.mux.HandleFunc("POST /api/v1/investigations/{id}/{action}", server.updateInvestigation)
	server.mux.HandleFunc("GET /api/v1/suppressions", server.listSuppressions)
	server.mux.HandleFunc("POST /api/v1/suppressions", server.createSuppression)
	server.mux.HandleFunc("DELETE /api/v1/suppressions/{id}", server.deleteSuppression)
	server.mux.HandleFunc("GET /api/v1/datasets", server.listDatasets)
	server.mux.HandleFunc("GET /api/v1/privacy", server.privacySummary)
	server.mux.HandleFunc("GET /api/v1/discovery/suggestions", server.discoverySuggestions)
	server.mux.HandleFunc("GET /api/v1/sensors", server.listSensors)
	server.mux.HandleFunc("POST /api/v1/scans", server.scheduleScan)
	server.mux.HandleFunc("POST /api/v1/scans/{id}/cancel", server.cancelScan)
	server.mux.HandleFunc("POST /api/v1/events", server.ingest)
	server.mux.HandleFunc("GET /api/v1/events/stream", server.stream)
	server.mux.HandleFunc("GET /api/v1/config", server.redactedConfig)
	server.mux.HandleFunc("GET "+server.config.Telemetry.Path, server.prometheus)
	server.mux.HandleFunc("GET /api/v1/openapi.yaml", server.openapi)
	server.mux.Handle("GET /", server.webHandler(consoleFileSystem()))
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
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	page, err := server.store.ListAssets(request.Context(), options)
	if err != nil {
		if invalidCursorError(err) {
			writeError(writer, request, http.StatusBadRequest, "invalid_cursor", err.Error())
			return
		}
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
		Reason   string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	action, err := server.store.MergeAssets(request.Context(), request.PathValue("id"), body.TargetID, requestActor(request), body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "source or target asset not found")
		return
	}
	if errors.Is(err, storage.ErrInvalidInput) {
		writeError(writer, request, http.StatusBadRequest, "invalid_identity", err.Error())
		return
	}
	if errors.Is(err, storage.ErrConflict) {
		writeError(writer, request, http.StatusConflict, "identity_conflict", err.Error())
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("asset.identity_merged", action)
	writeJSON(writer, http.StatusOK, action)
}

func (server *Server) splitAsset(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	action, err := server.store.SplitAsset(request.Context(), request.PathValue("id"), requestActor(request), body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if errors.Is(err, storage.ErrInvalidInput) {
		writeError(writer, request, http.StatusBadRequest, "invalid_identity", err.Error())
		return
	}
	if errors.Is(err, storage.ErrConflict) {
		writeError(writer, request, http.StatusConflict, "identity_conflict", err.Error())
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("asset.identity_split", action)
	writeJSON(writer, http.StatusOK, action)
}

func (server *Server) listFlows(writer http.ResponseWriter, request *http.Request) {
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	page, err := server.store.ListFlows(request.Context(), options)
	if err != nil {
		if invalidCursorError(err) {
			writeError(writer, request, http.StatusBadRequest, "invalid_cursor", err.Error())
			return
		}
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) getFlow(writer http.ResponseWriter, request *http.Request) {
	flow, err := server.store.GetFlow(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "flow not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, flow)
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
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	options.Status = request.URL.Query().Get("status")
	page, err := server.store.ListAlerts(request.Context(), options)
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) getAlert(writer http.ResponseWriter, request *http.Request) {
	alert, err := server.store.GetAlert(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, alert)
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
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	alert, err := server.store.UpdateAlert(request.Context(), request.PathValue("id"), status, requestActor(request), body.Reason)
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
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	page, err := server.store.ListScans(request.Context(), options)
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, page)
}

func (server *Server) getScan(writer http.ResponseWriter, request *http.Request) {
	scan, err := server.store.GetScan(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, scan)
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
	if !config.ValidSensorID(body.SensorID) {
		writeError(writer, request, http.StatusBadRequest, "scan_rejected", "sensor_id is invalid")
		return
	}
	if body.SensorID != server.config.Sensor.ID {
		exists, err := server.store.SensorExists(request.Context(), body.SensorID)
		if err != nil {
			server.internalError(writer, request, err)
			return
		}
		if !exists {
			writeError(writer, request, http.StatusBadRequest, "scan_rejected", "sensor_id must identify the configured or an enrolled sensor")
			return
		}
	}
	scan, err := server.scheduler.Schedule(request.Context(), scheduler.Request{CIDR: body.CIDR, Profile: body.Profile, SensorID: body.SensorID, Initiator: requestActor(request)})
	if err != nil {
		server.writeScheduleScanError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusAccepted, scan)
}

func (server *Server) writeScheduleScanError(writer http.ResponseWriter, request *http.Request, err error) {
	if errors.Is(err, scheduler.ErrQueueFull) {
		writer.Header().Set("Retry-After", "5")
		writeError(writer, request, http.StatusServiceUnavailable, "scan_queue_full", "scan capacity is temporarily unavailable; retry later")
		return
	}
	if errors.Is(err, scheduler.ErrSchedulerClosed) {
		writer.Header().Set("Retry-After", "5")
		writeError(writer, request, http.StatusServiceUnavailable, "scan_unavailable", "scan scheduling is temporarily unavailable; retry later")
		return
	}
	var requestError *scheduler.RequestError
	if errors.As(err, &requestError) {
		writeError(writer, request, http.StatusBadRequest, "scan_rejected", requestError.Error())
		return
	}
	server.logger.Error("scan scheduling failed", "request_id", requestID(request), "error", err)
	writer.Header().Set("Retry-After", "5")
	writeError(writer, request, http.StatusServiceUnavailable, "scan_unavailable", "scan scheduling is temporarily unavailable; retry later")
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
	authenticatedSensorID, err := auth.Tokens(server.config.Authentication.SensorTokens).AuthenticateAny(request.Header.Get("Authorization"))
	if err != nil {
		writeError(writer, request, http.StatusUnauthorized, "unauthorized", "sensor authentication failed")
		return
	}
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
	decodeErr := decoder.Decode(&event)
	if decodeErr == nil {
		if trailingErr := decoder.Decode(&struct{}{}); trailingErr != io.EOF {
			decodeErr = errors.New("request body must contain one JSON object")
		}
	}
	if decodeErr != nil {
		if quarantineErr := server.store.Quarantine(request.Context(), authenticatedSensorID, "", "JSON decode: "+decodeErr.Error(), quarantineDiagnostic(len(raw), contracts.Event{})); quarantineErr != nil {
			server.metrics.IngestionErrors.Add(1)
			server.internalError(writer, request, quarantineErr)
			return
		}
		server.metrics.QuarantinedEvents.Add(1)
		writeError(writer, request, http.StatusBadRequest, "invalid_event", "event JSON is invalid")
		return
	}
	if event.SensorID != authenticatedSensorID {
		writeError(writer, request, http.StatusUnauthorized, "unauthorized", "sensor authentication failed")
		return
	}
	if err := events.Validate(event, time.Now().UTC()); err != nil {
		if quarantineErr := server.store.Quarantine(request.Context(), authenticatedSensorID, boundedDiagnosticID(event.EventID), err.Error(), quarantineDiagnostic(len(raw), event)); quarantineErr != nil {
			server.metrics.IngestionErrors.Add(1)
			server.internalError(writer, request, quarantineErr)
			return
		}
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

func quarantineDiagnostic(bodyBytes int, event contracts.Event) []byte {
	diagnostic := map[string]any{
		"body_bytes":     bodyBytes,
		"schema_version": event.SchemaVersion,
		"kind":           event.Kind,
	}
	if !event.ObservedAt.IsZero() {
		diagnostic["observed_at"] = event.ObservedAt.UTC()
	}
	encoded, _ := json.Marshal(diagnostic)
	return encoded
}

func boundedDiagnosticID(value string) string {
	if len(value) > 128 {
		return value[:128]
	}
	return value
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

func (server *Server) openapi(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "application/yaml")
	_, _ = io.WriteString(writer, apidocs.Document())
}

func (server *Server) webHandler(root fs.FS) http.Handler {
	files := http.FileServer(http.FS(root))
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assetPath := pathpkg.Clean(strings.TrimPrefix(request.URL.Path, "/"))
		if assetPath == ".." || strings.HasPrefix(assetPath, "../") || strings.Contains(assetPath, `\`) || !fs.ValidPath(assetPath) {
			writeError(writer, request, http.StatusBadRequest, "invalid_path", "path is invalid")
			return
		}
		if assetPath == "." {
			assetPath = "index.html"
		}
		if _, err := fs.Stat(root, assetPath); err == nil {
			if contentType := mime.TypeByExtension(pathpkg.Ext(assetPath)); contentType != "" {
				writer.Header().Set("Content-Type", contentType)
			}
			files.ServeHTTP(writer, request)
			return
		}
		if _, err := fs.Stat(root, "index.html"); err != nil {
			writeError(writer, request, http.StatusServiceUnavailable, "web_unavailable", "web console assets are unavailable")
			return
		}
		fallback := request.Clone(request.Context())
		fallbackURL := *request.URL
		fallbackURL.Path = "/"
		fallback.URL = &fallbackURL
		files.ServeHTTP(writer, fallback)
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
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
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
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && strings.EqualFold(parsed.Host, request.Host)
}

func requiresJSON(request *http.Request) bool {
	if !strings.HasPrefix(request.URL.Path, "/api/v1/") || (request.Method != http.MethodPost && request.Method != http.MethodPatch && request.Method != http.MethodPut) {
		return false
	}
	return true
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

func listOptions(request *http.Request) (storage.ListOptions, error) {
	limit, err := queryLimit(request)
	if err != nil {
		return storage.ListOptions{}, err
	}
	return storage.ListOptions{Limit: limit, Cursor: request.URL.Query().Get("cursor"), Query: request.URL.Query().Get("q")}, nil
}

func queryLimit(request *http.Request) (int, error) {
	values, exists := request.URL.Query()["limit"]
	if !exists {
		return 0, nil
	}
	if len(values) != 1 || values[0] == "" {
		return 0, errors.New("limit must be one integer from 1 through 200")
	}
	limit, err := strconv.Atoi(values[0])
	if err != nil || limit < 1 || limit > 200 {
		return 0, errors.New("limit must be one integer from 1 through 200")
	}
	return limit, nil
}

func invalidCursorError(err error) bool {
	if err == nil {
		return false
	}
	switch err.Error() {
	case "invalid cursor", "invalid investigation cursor", "invalid suppression cursor":
		return true
	default:
		return false
	}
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
