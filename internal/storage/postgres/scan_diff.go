package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/isaiahneal/overwatch/internal/scanner"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const maximumComparableScanFindings = 65536

// PreviousScanSnapshot returns the immediately preceding comparable normalized
// scan and a bounded set of older addresses used to distinguish returned hosts.
// Raw scanner output is never retained or reconstructed here.
func (s *Store) PreviousScanSnapshot(ctx context.Context, current contracts.ScanRun) (string, []scanner.Host, map[string]bool, error) {
	var previousID string
	err := s.pool.QueryRow(ctx, `
		SELECT id
		FROM scan_runs
		WHERE id<>$1 AND sensor_id=$2 AND profile=$3 AND authorized_scope=$4::cidr
		  AND status='completed' AND started_at<$5
		ORDER BY started_at DESC,id DESC
		LIMIT 1`, current.ID, current.SensorID, current.Profile, current.AuthorizedScope, current.StartedAt).Scan(&previousID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", []scanner.Host{}, map[string]bool{}, nil
	}
	if err != nil {
		return "", nil, nil, fmt.Errorf("select previous comparable scan: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT finding_type,COALESCE(host(address),''),details
		FROM scan_findings
		WHERE scan_id=$1
		ORDER BY address,finding_type,id
		LIMIT $2`, previousID, maximumComparableScanFindings+1)
	if err != nil {
		return "", nil, nil, fmt.Errorf("list previous scan findings: %w", err)
	}
	defer rows.Close()
	byAddress := map[string]*scanner.Host{}
	count := 0
	for rows.Next() {
		count++
		if count > maximumComparableScanFindings {
			return "", nil, nil, fmt.Errorf("previous scan exceeds %d comparable findings", maximumComparableScanFindings)
		}
		var findingType, address string
		var raw []byte
		if err := rows.Scan(&findingType, &address, &raw); err != nil {
			return "", nil, nil, fmt.Errorf("scan previous finding: %w", err)
		}
		if address == "" {
			continue
		}
		host := byAddress[address]
		if host == nil {
			host = &scanner.Host{Addresses: []string{address}, Status: "up", Hostnames: []string{}, MACAddresses: []string{}, Services: []contracts.Service{}}
			byAddress[address] = host
		}
		switch findingType {
		case "host":
			var details struct {
				Hostname     string   `json:"hostname"`
				Hostnames    []string `json:"hostnames"`
				MACAddresses []string `json:"mac_addresses"`
				Vendor       string   `json:"vendor"`
				OS           string   `json:"os"`
				Status       string   `json:"status"`
			}
			if err := json.Unmarshal(raw, &details); err != nil {
				return "", nil, nil, fmt.Errorf("decode previous host finding: %w", err)
			}
			host.Hostnames = append(host.Hostnames, details.Hostnames...)
			if details.Hostname != "" {
				host.Hostnames = append(host.Hostnames, details.Hostname)
			}
			host.MACAddresses = append(host.MACAddresses, details.MACAddresses...)
			host.Vendor, host.OS = details.Vendor, details.OS
			if details.Status != "" {
				host.Status = details.Status
			}
		case "service":
			var details struct {
				Hostname string            `json:"hostname"`
				Service  contracts.Service `json:"service"`
			}
			if err := json.Unmarshal(raw, &details); err != nil {
				return "", nil, nil, fmt.Errorf("decode previous service finding: %w", err)
			}
			if details.Hostname != "" {
				host.Hostnames = append(host.Hostnames, details.Hostname)
			}
			if details.Service.Port > 0 {
				host.Services = append(host.Services, details.Service)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, nil, err
	}
	hosts := make([]scanner.Host, 0, len(byAddress))
	for _, host := range byAddress {
		hosts = append(hosts, *host)
	}

	seenRows, err := s.pool.Query(ctx, `
		SELECT DISTINCT host(sf.address)
		FROM scan_findings sf
		JOIN scan_runs sr ON sr.id=sf.scan_id
		WHERE sr.sensor_id=$1 AND sr.profile=$2 AND sr.authorized_scope=$3::cidr
		  AND sr.started_at<$4 AND sf.address IS NOT NULL
		LIMIT 4097`, current.SensorID, current.Profile, current.AuthorizedScope, current.StartedAt)
	if err != nil {
		return "", nil, nil, fmt.Errorf("list prior scan addresses: %w", err)
	}
	defer seenRows.Close()
	seen := map[string]bool{}
	for seenRows.Next() {
		var address string
		if err := seenRows.Scan(&address); err != nil {
			return "", nil, nil, err
		}
		seen[address] = true
		if len(seen) > 4096 {
			return "", nil, nil, errors.New("prior scan address history exceeds 4096 hosts")
		}
	}
	return previousID, hosts, seen, seenRows.Err()
}

// RecordScanDiff atomically persists a bounded deterministic diff. Retries are
// idempotent because the calculator produces stable item identifiers.
func (s *Store) RecordScanDiff(ctx context.Context, diff contracts.ScanDiff) error {
	ctx = withPolicyTime(ctx, s.currentTime())
	if len(diff.Items) > 32768 {
		return errors.New("scan diff exceeds 32768 items")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, item := range diff.Items {
		before, err := json.Marshal(item.Before)
		if err != nil {
			return fmt.Errorf("encode prior scan state: %w", err)
		}
		after, err := json.Marshal(item.After)
		if err != nil {
			return fmt.Errorf("encode current scan state: %w", err)
		}
		var assetID *string
		err = tx.QueryRow(ctx, `
			INSERT INTO scan_differences(id,scan_id,previous_scan_id,asset_id,difference_type,address,summary,before_state,after_state,observed_at)
			VALUES($1,$2,NULLIF($3,''),(
				SELECT asset_id FROM scan_findings
				WHERE scan_id IN ($2,NULLIF($3,'')) AND address=NULLIF($5,'')::inet AND asset_id IS NOT NULL
				ORDER BY (scan_id=$2) DESC,observed_at DESC,id DESC LIMIT 1
			),$4,NULLIF($5,'')::inet,$6,$7,$8,$9)
			ON CONFLICT DO NOTHING RETURNING asset_id`, item.ID, diff.ScanID, diff.PreviousScanID, item.Type, item.Address, item.Summary, before, after, item.ObservedAt).Scan(&assetID)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("persist scan difference: %w", err)
		}
		if item.Type == scanner.DifferenceClosedPort && assetID != nil && s.detectionEnabled("service.disappeared") {
			protocol := strings.ToLower(mapString(item.Before, "protocol"))
			port := mapInt(item.Before, "port")
			if protocol != "" && port > 0 && port <= 65535 {
				if _, err := tx.Exec(ctx, `UPDATE services SET active=false WHERE asset_id=$1 AND protocol=$2 AND port=$3`, *assetID, protocol, port); err != nil {
					return fmt.Errorf("mark disappeared service inactive: %w", err)
				}
				evidence := []contracts.Evidence{{ID: item.ID, Source: "active-discovery-diff", Summary: item.Summary, Confidence: 0.85}}
				metadata := map[string]any{"surface": "discovery", "subject": fmt.Sprintf("%s/%d", protocol, port), "scan_id": diff.ScanID, "previous_scan_id": diff.PreviousScanID, "address": item.Address, "before": item.Before, "after": item.After}
				why := fmt.Sprintf("Comparable scan %s no longer observed %s/%d on %s after it appeared in scan %s. A stopped service, firewall change, sleep state, scan reachability, or transient fingerprint failure can explain the difference.", diff.ScanID, protocol, port, item.Address, diff.PreviousScanID)
				if _, err := upsertDetectionWithMetadata(ctx, tx, "service.disappeared", "Previously observed service disappeared", "low", 0.72, *assetID, why, "Confirm reachability and scan completeness, then compare the host and service state before treating the disappearance as a security event.", evidence, metadata, fmt.Sprintf("service.disappeared:%s:%s:%d:%s", *assetID, protocol, port, diff.ScanID), item.ObservedAt); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit(ctx)
}
