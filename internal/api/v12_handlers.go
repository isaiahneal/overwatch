package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const maximumSearchQueryBytes = 256

func (server *Server) search(writer http.ResponseWriter, request *http.Request) {
	query := strings.TrimSpace(request.URL.Query().Get("q"))
	if query == "" {
		writeError(writer, request, http.StatusBadRequest, "invalid_search", "q must not be blank")
		return
	}
	if len(query) > maximumSearchQueryBytes {
		writeError(writer, request, http.StatusBadRequest, "invalid_search", "q must not exceed 256 bytes")
		return
	}
	limit, err := queryLimit(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	items, err := server.store.Search(request.Context(), query, limit)
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	for index := range items {
		if route, ok := canonicalSearchRoute(items[index].Type, items[index].ID); ok {
			items[index].Route = route
		}
	}
	writeJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func canonicalSearchRoute(resourceType, resourceID string) (string, bool) {
	page, ok := map[string]string{
		"asset":         "assets",
		"flow":          "flows",
		"alert":         "alerts",
		"investigation": "investigations",
		"scan":          "scans",
	}[resourceType]
	if !ok || resourceID == "" {
		return "", false
	}
	return "#" + page + "?id=" + url.QueryEscape(resourceID), true
}

func (server *Server) listInvestigations(writer http.ResponseWriter, request *http.Request) {
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	options.Status = request.URL.Query().Get("status")
	page, err := server.store.ListInvestigations(request.Context(), options)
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

func (server *Server) getInvestigation(writer http.ResponseWriter, request *http.Request) {
	item, err := server.store.GetInvestigation(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "investigation not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, item)
}

func (server *Server) investigationEvidence(writer http.ResponseWriter, request *http.Request) {
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	page, err := server.store.InvestigationEvidence(request.Context(), request.PathValue("id"), options)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "investigation not found")
		return
	}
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

func (server *Server) updateInvestigation(writer http.ResponseWriter, request *http.Request) {
	statuses := map[string]string{"acknowledge": "acknowledged", "resolve": "resolved", "reopen": "open"}
	status, exists := statuses[request.PathValue("action")]
	if !exists {
		writeError(writer, request, http.StatusBadRequest, "invalid_action", "unsupported investigation action")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	item, err := server.store.UpdateInvestigation(request.Context(), request.PathValue("id"), status, requestActor(request), body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "investigation not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("investigation.updated", item)
	writeJSON(writer, http.StatusOK, item)
}

func (server *Server) assetTimeline(writer http.ResponseWriter, request *http.Request) {
	limit, err := queryLimit(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	options := storage.TimelineOptions{Limit: limit, Cursor: request.URL.Query().Get("cursor")}
	if value := request.URL.Query().Get("from"); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			writeError(writer, request, http.StatusBadRequest, "invalid_time", "from must use RFC3339")
			return
		}
		options.From = &parsed
	}
	if value := request.URL.Query().Get("to"); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			writeError(writer, request, http.StatusBadRequest, "invalid_time", "to must use RFC3339")
			return
		}
		options.To = &parsed
	}
	if value := strings.TrimSpace(request.URL.Query().Get("types")); value != "" {
		options.Types = strings.Split(value, ",")
		if len(options.Types) > 16 {
			writeError(writer, request, http.StatusBadRequest, "invalid_types", "at most 16 timeline types are allowed")
			return
		}
	}
	page, err := server.store.AssetTimeline(request.Context(), request.PathValue("id"), options)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "asset not found")
		return
	}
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

func (server *Server) updateAssetRole(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Role   string `json:"role"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	asset, err := server.store.UpdateAssetRole(request.Context(), request.PathValue("id"), body.Role, requestActor(request), body.Reason)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if errors.Is(err, storage.ErrInvalidInput) {
		writeError(writer, request, http.StatusBadRequest, "invalid_role", err.Error())
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("asset.role.changed", asset)
	writeJSON(writer, http.StatusOK, asset)
}

func (server *Server) listSuppressions(writer http.ResponseWriter, request *http.Request) {
	options, err := listOptions(request)
	if err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_limit", err.Error())
		return
	}
	page, err := server.store.ListSuppressions(request.Context(), options)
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

func (server *Server) createSuppression(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Scope            string     `json:"scope"`
		MatchValue       string     `json:"match_value"`
		Reason           string     `json:"reason"`
		ExpiresAt        *time.Time `json:"expires_at"`
		ConfirmPermanent bool       `json:"confirm_permanent"`
	}
	if err := decodeJSON(writer, request, server.config.Server.RequestBodyLimitBytes, &body); err != nil {
		writeError(writer, request, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	item, err := server.store.CreateSuppression(request.Context(), contracts.Suppression{Scope: body.Scope, MatchValue: body.MatchValue, Reason: body.Reason, Actor: requestActor(request), ExpiresAt: body.ExpiresAt, ConfirmedPermanent: body.ConfirmPermanent})
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "suppression target investigation not found")
		return
	}
	if errors.Is(err, storage.ErrInvalidInput) {
		writeError(writer, request, http.StatusBadRequest, "invalid_suppression", err.Error())
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("suppression.created", item)
	writeJSON(writer, http.StatusCreated, item)
}

func (server *Server) deleteSuppression(writer http.ResponseWriter, request *http.Request) {
	err := server.store.DeleteSuppression(request.Context(), request.PathValue("id"), requestActor(request))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "suppression not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	server.bus.Publish("suppression.deleted", map[string]string{"id": request.PathValue("id")})
	writer.WriteHeader(http.StatusNoContent)
}

func (server *Server) scanDiff(writer http.ResponseWriter, request *http.Request) {
	diff, err := server.store.ScanDiff(request.Context(), request.PathValue("id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(writer, request, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, diff)
}
func (server *Server) listDatasets(writer http.ResponseWriter, request *http.Request) {
	items, err := server.store.ListDatasets(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"items": items})
}
func (server *Server) privacySummary(writer http.ResponseWriter, request *http.Request) {
	summary, err := server.store.PrivacySummary(request.Context())
	if err != nil {
		server.internalError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, summary)
}
