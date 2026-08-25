package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const returnedAfterAbsenceWindow = 30 * 24 * time.Hour

func (s *Store) ingestReturnedAfterAbsence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) (string, error) {
	var previous *time.Time
	err := tx.QueryRow(ctx, `SELECT max(observed_at) FROM observations WHERE asset_id=$1 AND event_id<>$2 AND observed_at<$3`, assetID, event.EventID, event.ObservedAt).Scan(&previous)
	if err == pgx.ErrNoRows || previous == nil || previous.IsZero() {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("load previous asset observation: %w", err)
	}
	absence := event.ObservedAt.Sub(*previous)
	if absence < returnedAfterAbsenceWindow {
		return "", nil
	}
	why := fmt.Sprintf("Asset %s returned after %s without an observation at this sensor. Power-off, travel, network segmentation, or incomplete sensor placement are common explanations; this is low-priority context rather than proof of compromise.", assetID, absence.Round(time.Hour))
	metadata := map[string]any{"surface": "network", "subject": assetID, "flow_id": flowID, "absence_duration": absence.String(), "previous_observation": *previous, "coverage_limited": true}
	return upsertDetectionWithMetadata(ctx, tx, "asset.returned_after_absence", "Asset returned after a long absence", "low", 0.64, assetID, why, "Confirm whether the device was expected to be offline and compare its current identity, role, services, and destinations with prior history.", event.Evidence, metadata, "asset.returned_after_absence:"+assetID+":"+event.ObservedAt.UTC().Format("2006-01"), event.ObservedAt)
}

func (s *Store) ingestIdentityChangeIntelligence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, priorAssetID, flowID string) (string, error) {
	if !strings.EqualFold(event.Transport, "arp") || event.Source.IP == "" || event.Source.MAC == "" {
		return "", nil
	}
	var priorRole, priorDeviceType, priorName string
	if err := tx.QueryRow(ctx, `SELECT role,device_type,display_name FROM assets WHERE id=$1`, priorAssetID).Scan(&priorRole, &priorDeviceType, &priorName); err != nil {
		return "", fmt.Errorf("load prior identity context: %w", err)
	}
	metadata := map[string]any{
		"surface": "network", "subject": event.Source.IP, "flow_id": flowID,
		"address": event.Source.IP, "observed_mac": strings.ToLower(event.Source.MAC),
		"asset_id": assetID, "prior_asset_id": priorAssetID, "prior_asset_role": priorRole,
	}
	lastAlertID := ""
	if s.detectionEnabled("network.arp_conflict") {
		why := fmt.Sprintf("ARP metadata directly attributed %s to MAC %s while the same sensor still had a conflicting current asset identity %s (%s). DHCP reuse, stale observation state, virtualization, failover, or a legitimate device replacement can explain this; overlapping ARP ownership can also indicate spoofing.", event.Source.IP, strings.ToLower(event.Source.MAC), priorName, priorAssetID)
		alertID, err := upsertDetectionWithMetadata(ctx, tx, "network.arp_conflict", "ARP identity conflict", "high", 0.9, assetID, why, "Confirm current DHCP leases and ARP tables from more than one trusted host before isolating either device.", event.Evidence, metadata, "network.arp_conflict:"+event.SensorID+":"+event.Source.IP, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	if s.detectionEnabled("asset.identity_changed") {
		why := fmt.Sprintf("Asset evidence for %s changed from prior asset %s to MAC %s. This is a direct link-layer change, but it can reflect DHCP address reuse or legitimate hardware replacement rather than hostile activity.", event.Source.IP, priorAssetID, strings.ToLower(event.Source.MAC))
		alertID, err := upsertDetectionWithMetadata(ctx, tx, "asset.identity_changed", "Asset network identity changed", "medium", 0.76, assetID, why, "Compare DHCP lease history, vendor evidence, hostnames, and operator inventory before merging or splitting identities.", event.Evidence, metadata, "asset.identity_changed:"+event.SensorID+":"+event.Source.IP, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	if s.detectionEnabled("network.gateway_mac_changed") && (priorRole == "network-device" || priorDeviceType == "gateway") {
		why := fmt.Sprintf("The address associated with network device %s (%s) was observed with MAC %s instead of its prior strong identity. Router replacement, HA failover, virtualization, or interface changes are common benign explanations; an unexpected change can also redirect local traffic.", priorName, event.Source.IP, strings.ToLower(event.Source.MAC))
		alertID, err := upsertDetectionWithMetadata(ctx, tx, "network.gateway_mac_changed", "Gateway or network-device MAC changed", "high", 0.9, assetID, why, "Verify the router or gateway chassis, failover state, DHCP/ARP tables, and switch port before taking containment action.", event.Evidence, metadata, "network.gateway_mac_changed:"+event.SensorID+":"+event.Source.IP, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	return lastAlertID, nil
}
