package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const (
	MaxReenrichmentBatch      = 500
	reenrichmentCursorVersion = 1
	maximumReenrichmentCursor = 2048
	maximumReenrichmentRowID  = 192
	sha256HexLength           = 64
)

var (
	ErrInvalidReenrichmentInput   = errors.New("invalid re-enrichment input")
	ErrReenrichmentDatasetChanged = errors.New("active enrichment datasets changed")
)

type ReenrichmentResult struct {
	ExaminedFlows       int    `json:"examined_flows"`
	UpdatedFlows        int    `json:"updated_flows"`
	ClearedFlows        int    `json:"cleared_flows"`
	UpdatedDomains      int    `json:"updated_domains"`
	ExaminedAssets      int    `json:"examined_assets"`
	UpdatedAssets       int    `json:"updated_assets"`
	ClearedAssets       int    `json:"cleared_assets"`
	ActiveGeneration    uint64 `json:"active_generation"`
	ActiveDatasetDigest string `json:"active_dataset_digest"`
	NextCursor          string `json:"next_cursor,omitempty"`
	Complete            bool   `json:"complete"`
}

type reenrichmentCursor struct {
	Version     int    `json:"v"`
	Digest      string `json:"digest"`
	Phase       string `json:"phase"`
	After       string `json:"after,omitempty"`
	FlowUpper   string `json:"flow_upper,omitempty"`
	DomainUpper string `json:"domain_upper,omitempty"`
	AssetUpper  string `json:"asset_upper,omitempty"`
}

// ReenrichHistory applies one content-bound, bounded page of the active local
// datasets. The cursor carries fixed phase upper bounds and the stable dataset
// digest, so it can resume in a fresh process without silently mixing dataset
// versions. Occurrence-time detections are never rewritten.
func (s *Store) ReenrichHistory(ctx context.Context, cursor string, limit int) (ReenrichmentResult, error) {
	if limit < 1 || limit > MaxReenrichmentBatch {
		return ReenrichmentResult{}, fmt.Errorf("%w: batch limit must be between 1 and %d", ErrInvalidReenrichmentInput, MaxReenrichmentBatch)
	}

	// Keep one bounded batch on a single activated dataset while still allowing
	// normal ingestion. ConfigureLocalEnrichment takes the same reload mutex.
	s.localReloadMu.Lock()
	defer s.localReloadMu.Unlock()
	activation, digest := s.localEnrichmentIdentity()
	result := ReenrichmentResult{
		ActiveGeneration:    uint64(activation), // #nosec G115 -- migration 12 constrains the activation order to non-negative bigint values.
		ActiveDatasetDigest: digest,
	}
	if digest == "" {
		return result, errors.New("local enrichment datasets have not been configured")
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return result, fmt.Errorf("begin re-enrichment batch: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	activationCurrent, err := lockLocalEnrichmentActivation(ctx, tx, activation, digest)
	if err != nil {
		return result, err
	}
	if !activationCurrent {
		return result, fmt.Errorf("%w: process activation %d/%s is not database-current", ErrReenrichmentDatasetChanged, activation, digest)
	}

	var state reenrichmentCursor
	if cursor == "" {
		state, err = captureReenrichmentCursor(ctx, tx, digest)
	} else {
		state, err = parseReenrichmentCursor(cursor)
		if err == nil && state.Digest != digest {
			err = fmt.Errorf("%w: cursor=%s active=%s", ErrReenrichmentDatasetChanged, state.Digest, digest)
		}
	}
	if err != nil {
		return result, err
	}

	remaining := limit
	if state.Phase == "flow" {
		rows, more, lastID, loadErr := loadReenrichmentFlows(ctx, tx, state.After, state.FlowUpper, remaining)
		if loadErr != nil {
			return result, loadErr
		}
		for _, row := range rows {
			result.ExaminedFlows++
			remoteIP, reliable := reliableHistoricalRemoteEndpoint(row)
			if !reliable {
				continue
			}
			enrichment, enrichErr := s.localFlowEnrichmentForRemoteIP(remoteIP)
			if enrichErr != nil {
				return result, fmt.Errorf("re-enrich flow %s: %w", row.id, enrichErr)
			}
			updated, cleared, replaceErr := replaceReenrichedFlow(ctx, tx, row.id, enrichment)
			if replaceErr != nil {
				return result, replaceErr
			}
			result.UpdatedFlows += updated
			result.ClearedFlows += cleared
			if rebuildErr := rebuildFlowSearchEntry(ctx, tx, row.id); rebuildErr != nil {
				return result, rebuildErr
			}
		}
		remaining -= len(rows)
		if more {
			state.After = lastID
			result.NextCursor, err = encodeReenrichmentCursor(state)
			if err != nil {
				return result, err
			}
			return commitReenrichmentResult(ctx, tx, result)
		}
		state.Phase, state.After = "domain", ""
		if remaining == 0 {
			result.NextCursor, err = encodeReenrichmentCursor(state)
			if err != nil {
				return result, err
			}
			return commitReenrichmentResult(ctx, tx, result)
		}
	}

	if state.Phase == "domain" {
		rows, more, lastID, loadErr := loadReenrichmentDomains(ctx, tx, state.After, state.DomainUpper, remaining)
		if loadErr != nil {
			return result, loadErr
		}
		for _, row := range rows {
			suffix, registrable, subdomain := s.domainParts(row.domain)
			command, updateErr := tx.Exec(ctx, `UPDATE domain_attribution_evidence AS evidence
				SET public_suffix=$2,registrable_domain=$3,subdomain=$4,managed_psl_activation=$5
				FROM local_enrichment_activation_state AS activation
				WHERE evidence.id=$1 AND activation.singleton
				AND activation.activation_order=$5 AND activation.dataset_digest=$6
				AND evidence.managed_psl_activation<=$5
				AND (evidence.public_suffix,evidence.registrable_domain,evidence.subdomain,evidence.managed_psl_activation)
					IS DISTINCT FROM ($2,$3,$4,$5)`, row.id, suffix, registrable, subdomain, activation, digest)
			if updateErr != nil {
				return result, fmt.Errorf("re-enrich domain %s: %w", row.id, updateErr)
			}
			result.UpdatedDomains += int(command.RowsAffected())
		}
		remaining -= len(rows)
		if more {
			state.After = lastID
			result.NextCursor, err = encodeReenrichmentCursor(state)
			if err != nil {
				return result, err
			}
			return commitReenrichmentResult(ctx, tx, result)
		}
		state.Phase, state.After = "asset", ""
		if remaining == 0 {
			result.NextCursor, err = encodeReenrichmentCursor(state)
			if err != nil {
				return result, err
			}
			return commitReenrichmentResult(ctx, tx, result)
		}
	}

	if state.Phase == "asset" {
		rows, more, lastID, loadErr := loadReenrichmentAssets(ctx, tx, state.After, state.AssetUpper, remaining)
		if loadErr != nil {
			return result, loadErr
		}
		for _, row := range rows {
			result.ExaminedAssets++
			vendor, vendorErr := s.currentOUIVendor(row.macs)
			if vendorErr != nil {
				return result, fmt.Errorf("re-enrich asset %s OUI: %w", row.id, vendorErr)
			}
			command, updateErr := tx.Exec(ctx, `UPDATE assets AS asset
				SET vendor=NULLIF($2,''),local_oui_activation=$3,version=version+1
				FROM local_enrichment_activation_state AS activation
				WHERE asset.id=$1 AND asset.vendor_source='local-oui'
				AND activation.singleton AND activation.activation_order=$3 AND activation.dataset_digest=$4
				AND asset.local_oui_activation<=$3
				AND (asset.vendor,asset.local_oui_activation) IS DISTINCT FROM (NULLIF($2,''),$3)`, row.id, vendor, activation, digest)
			if updateErr != nil {
				return result, fmt.Errorf("re-enrich asset %s: %w", row.id, updateErr)
			}
			if command.RowsAffected() > 0 {
				if vendor == "" {
					result.ClearedAssets += int(command.RowsAffected())
				} else {
					result.UpdatedAssets += int(command.RowsAffected())
				}
			}
			if rebuildErr := rebuildAssetSearchEntry(ctx, tx, row.id); rebuildErr != nil {
				return result, rebuildErr
			}
		}
		if more {
			state.After = lastID
			result.NextCursor, err = encodeReenrichmentCursor(state)
			if err != nil {
				return result, err
			}
			return commitReenrichmentResult(ctx, tx, result)
		}
		result.Complete = true
	}
	return commitReenrichmentResult(ctx, tx, result)
}

func commitReenrichmentResult(ctx context.Context, tx pgx.Tx, result ReenrichmentResult) (ReenrichmentResult, error) {
	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("commit re-enrichment batch: %w", err)
	}
	return result, nil
}

func captureReenrichmentCursor(ctx context.Context, tx pgx.Tx, digest string) (reenrichmentCursor, error) {
	state := reenrichmentCursor{Version: reenrichmentCursorVersion, Digest: digest, Phase: "flow"}
	if err := tx.QueryRow(ctx, `SELECT
		COALESCE((SELECT max(id) FROM flows),''),
		COALESCE((SELECT max(id) FROM domain_attribution_evidence),''),
		COALESCE((SELECT max(id) FROM assets),'')`).Scan(&state.FlowUpper, &state.DomainUpper, &state.AssetUpper); err != nil {
		return state, fmt.Errorf("capture re-enrichment bounds: %w", err)
	}
	return state, nil
}

func encodeReenrichmentCursor(state reenrichmentCursor) (string, error) {
	if err := validateReenrichmentCursor(state); err != nil {
		return "", err
	}
	document, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("encode re-enrichment cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(document), nil
}

func parseReenrichmentCursor(cursor string) (reenrichmentCursor, error) {
	if cursor == "" || cursor != strings.TrimSpace(cursor) {
		return reenrichmentCursor{}, fmt.Errorf("%w: cursor is empty or contains surrounding whitespace", ErrInvalidReenrichmentInput)
	}
	if len(cursor) > maximumReenrichmentCursor {
		return reenrichmentCursor{}, fmt.Errorf("%w: cursor exceeds %d bytes", ErrInvalidReenrichmentInput, maximumReenrichmentCursor)
	}
	document, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return reenrichmentCursor{}, fmt.Errorf("%w: malformed cursor encoding", ErrInvalidReenrichmentInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	var state reenrichmentCursor
	if err := decoder.Decode(&state); err != nil {
		return reenrichmentCursor{}, fmt.Errorf("%w: malformed cursor document", ErrInvalidReenrichmentInput)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return reenrichmentCursor{}, fmt.Errorf("%w: cursor contains trailing data", ErrInvalidReenrichmentInput)
	}
	if err := validateReenrichmentCursor(state); err != nil {
		return reenrichmentCursor{}, err
	}
	return state, nil
}

func validateReenrichmentCursor(state reenrichmentCursor) error {
	if state.Version != reenrichmentCursorVersion {
		return fmt.Errorf("%w: unsupported cursor version", ErrInvalidReenrichmentInput)
	}
	if len(state.Digest) != sha256HexLength {
		return fmt.Errorf("%w: invalid dataset digest", ErrInvalidReenrichmentInput)
	}
	decodedDigest, err := hex.DecodeString(state.Digest)
	if err != nil || len(decodedDigest) != sha256HexLength/2 || state.Digest != strings.ToLower(state.Digest) {
		return fmt.Errorf("%w: invalid dataset digest", ErrInvalidReenrichmentInput)
	}
	if state.Phase != "flow" && state.Phase != "domain" && state.Phase != "asset" {
		return fmt.Errorf("%w: invalid phase", ErrInvalidReenrichmentInput)
	}
	for name, value := range map[string]string{
		"after": state.After, "flow upper": state.FlowUpper,
		"domain upper": state.DomainUpper, "asset upper": state.AssetUpper,
	} {
		if len(value) > maximumReenrichmentRowID || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%w: invalid %s bound", ErrInvalidReenrichmentInput, name)
		}
	}
	upper := map[string]string{"flow": state.FlowUpper, "domain": state.DomainUpper, "asset": state.AssetUpper}[state.Phase]
	if state.After != "" && (upper == "" || state.After > upper) {
		return fmt.Errorf("%w: cursor position exceeds phase bound", ErrInvalidReenrichmentInput)
	}
	return nil
}

type reenrichmentFlow struct {
	id                   string
	direction            string
	initiatorIP          string
	responderIP          string
	initiatorInferred    bool
	enrichmentEndpointIP string
}

func loadReenrichmentFlows(ctx context.Context, tx pgx.Tx, after, upper string, limit int) ([]reenrichmentFlow, bool, string, error) {
	if upper == "" {
		return nil, false, after, nil
	}
	rows, err := tx.Query(ctx, `SELECT f.id,f.direction,host(f.initiator_ip),host(f.responder_ip),f.initiator_inferred,
		COALESCE(host(e.enrichment_endpoint_ip),'')
		FROM flows f LEFT JOIN flow_enrichments e ON e.flow_id=f.id
		WHERE f.id>$1 AND f.id<=$2 ORDER BY f.id LIMIT $3`, after, upper, limit+1)
	if err != nil {
		return nil, false, "", fmt.Errorf("load flows for re-enrichment: %w", err)
	}
	defer rows.Close()
	items := make([]reenrichmentFlow, 0, limit+1)
	for rows.Next() {
		var item reenrichmentFlow
		if err := rows.Scan(&item.id, &item.direction, &item.initiatorIP, &item.responderIP, &item.initiatorInferred, &item.enrichmentEndpointIP); err != nil {
			return nil, false, "", fmt.Errorf("scan flow for re-enrichment: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, "", err
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	lastID := after
	if len(items) > 0 {
		lastID = items[len(items)-1].id
	}
	return items, more, lastID, nil
}

func reliableHistoricalRemoteEndpoint(row reenrichmentFlow) (string, bool) {
	if endpoint := net.ParseIP(row.enrichmentEndpointIP); endpoint != nil && endpoint.IsGlobalUnicast() && !isHostLocal(endpoint) {
		return endpoint.String(), true
	}
	if row.initiatorInferred {
		return "", false
	}
	initiator, responder := net.ParseIP(row.initiatorIP), net.ParseIP(row.responderIP)
	if initiator == nil || responder == nil {
		return "", false
	}
	var candidate net.IP
	switch strings.ToLower(strings.TrimSpace(row.direction)) {
	case "outbound":
		candidate = responder
	case "inbound":
		candidate = initiator
	default:
		initiatorLocal, responderLocal := isHostLocal(initiator), isHostLocal(responder)
		if initiatorLocal == responderLocal {
			return "", false
		}
		if initiatorLocal {
			candidate = responder
		} else {
			candidate = initiator
		}
	}
	if !candidate.IsGlobalUnicast() || isHostLocal(candidate) {
		return "", false
	}
	return candidate.String(), true
}

func (s *Store) localFlowEnrichmentForRemoteIP(remoteIP string) (localFlowEnrichment, error) {
	event := contracts.Event{
		Direction:   "outbound",
		Source:      contracts.Endpoint{IP: "127.0.0.1"},
		Destination: contracts.Endpoint{IP: remoteIP},
		Metadata:    map[string]any{},
	}
	_, result, err := s.applyLocalEnrichment(event)
	return result, err
}

func replaceReenrichedFlow(ctx context.Context, tx pgx.Tx, flowID string, value localFlowEnrichment) (updated, cleared int, err error) {
	if value.enrichmentEndpointIP == "" {
		return 0, 0, nil
	}
	priorAvailable := false
	queryErr := tx.QueryRow(ctx, `SELECT asn IS NOT NULL OR cloud_provider<>''
		FROM flow_enrichments WHERE flow_id=$1 FOR UPDATE`, flowID).Scan(&priorAvailable)
	if queryErr != nil && queryErr != pgx.ErrNoRows {
		return 0, 0, fmt.Errorf("load prior flow enrichment: %w", queryErr)
	}
	command, insertErr := tx.Exec(ctx, `INSERT INTO flow_enrichments(
		flow_id,asn,asn_organization,network_prefix,cloud_provider,cloud_service,cloud_region,
		source_dataset,dataset_version,confidence,match_basis,enrichment_endpoint_ip,local_enrichment_activation,enriched_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,now()
		FROM local_enrichment_activation_state
		WHERE singleton AND activation_order=$13 AND dataset_digest=$14
		ON CONFLICT(flow_id) DO UPDATE SET
			asn=EXCLUDED.asn,asn_organization=EXCLUDED.asn_organization,
			network_prefix=EXCLUDED.network_prefix,cloud_provider=EXCLUDED.cloud_provider,
			cloud_service=EXCLUDED.cloud_service,cloud_region=EXCLUDED.cloud_region,
			source_dataset=EXCLUDED.source_dataset,dataset_version=EXCLUDED.dataset_version,
			confidence=EXCLUDED.confidence,match_basis=EXCLUDED.match_basis,
			enrichment_endpoint_ip=EXCLUDED.enrichment_endpoint_ip,
			local_enrichment_activation=EXCLUDED.local_enrichment_activation,enriched_at=now()
		WHERE flow_enrichments.local_enrichment_activation<=EXCLUDED.local_enrichment_activation
		AND (flow_enrichments.asn,flow_enrichments.asn_organization,flow_enrichments.network_prefix,
			flow_enrichments.cloud_provider,flow_enrichments.cloud_service,flow_enrichments.cloud_region,
			flow_enrichments.source_dataset,flow_enrichments.dataset_version,flow_enrichments.confidence,
			flow_enrichments.match_basis,flow_enrichments.enrichment_endpoint_ip,
			flow_enrichments.local_enrichment_activation)
		IS DISTINCT FROM
			(EXCLUDED.asn,EXCLUDED.asn_organization,EXCLUDED.network_prefix,
			EXCLUDED.cloud_provider,EXCLUDED.cloud_service,EXCLUDED.cloud_region,
			EXCLUDED.source_dataset,EXCLUDED.dataset_version,EXCLUDED.confidence,
			EXCLUDED.match_basis,EXCLUDED.enrichment_endpoint_ip,
			EXCLUDED.local_enrichment_activation)`,
		flowID, nullablePositiveInt64(value.asn), value.asnOrganization, nullString(value.networkPrefix),
		value.cloudProvider, value.cloudService, value.cloudRegion, value.sourceDataset,
		value.datasetVersion, value.confidence, value.matchBasis, nullString(value.enrichmentEndpointIP),
		value.activationOrder, value.datasetDigest)
	if insertErr != nil {
		return 0, 0, fmt.Errorf("persist re-enriched flow: %w", insertErr)
	}
	if command.RowsAffected() == 0 {
		return 0, 0, nil
	}
	if value.available() {
		return int(command.RowsAffected()), 0, nil
	}
	if priorAvailable {
		return 0, int(command.RowsAffected()), nil
	}
	// A new or changed no-match provenance row is still an actual flow update;
	// only replacement of previously available ASN/cloud fields is a clear.
	return int(command.RowsAffected()), 0, nil
}

type reenrichmentDomain struct{ id, domain string }

func loadReenrichmentDomains(ctx context.Context, tx pgx.Tx, after, upper string, limit int) ([]reenrichmentDomain, bool, string, error) {
	if upper == "" {
		return nil, false, after, nil
	}
	rows, err := tx.Query(ctx, `SELECT id,normalized_domain FROM domain_attribution_evidence
		WHERE id>$1 AND id<=$2 ORDER BY id LIMIT $3`, after, upper, limit+1)
	if err != nil {
		return nil, false, "", fmt.Errorf("load domains for re-enrichment: %w", err)
	}
	defer rows.Close()
	items := make([]reenrichmentDomain, 0, limit+1)
	for rows.Next() {
		var item reenrichmentDomain
		if err := rows.Scan(&item.id, &item.domain); err != nil {
			return nil, false, "", fmt.Errorf("scan domain for re-enrichment: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, "", err
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	lastID := after
	if len(items) > 0 {
		lastID = items[len(items)-1].id
	}
	return items, more, lastID, nil
}

type reenrichmentAsset struct {
	id   string
	macs []string
}

func loadReenrichmentAssets(ctx context.Context, tx pgx.Tx, after, upper string, limit int) ([]reenrichmentAsset, bool, string, error) {
	if upper == "" {
		return nil, false, after, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.id,ARRAY(
		SELECT m.address::text FROM mac_addresses m WHERE m.asset_id=a.id
		ORDER BY m.last_seen DESC,m.id DESC LIMIT 256)
		FROM assets a
		WHERE a.vendor_source='local-oui' AND a.id>$1 AND a.id<=$2
		ORDER BY a.id LIMIT $3`, after, upper, limit+1)
	if err != nil {
		return nil, false, "", fmt.Errorf("load assets for OUI re-enrichment: %w", err)
	}
	defer rows.Close()
	items := make([]reenrichmentAsset, 0, limit+1)
	for rows.Next() {
		var item reenrichmentAsset
		if err := rows.Scan(&item.id, &item.macs); err != nil {
			return nil, false, "", fmt.Errorf("scan asset for OUI re-enrichment: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, "", err
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	lastID := after
	if len(items) > 0 {
		lastID = items[len(items)-1].id
	}
	return items, more, lastID, nil
}

func (s *Store) currentOUIVendor(macs []string) (string, error) {
	s.localEnrichmentMu.RLock()
	defer s.localEnrichmentMu.RUnlock()
	if s.oui == nil {
		return "", nil
	}
	for _, mac := range macs {
		match, err := s.oui.Lookup(mac)
		if err != nil {
			return "", err
		}
		if match.Found {
			return match.Organization, nil
		}
	}
	return "", nil
}
