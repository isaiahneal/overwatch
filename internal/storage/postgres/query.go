package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/trafficintel"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) Summary(ctx context.Context) (contracts.Summary, error) {
	var summary contracts.Summary
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM assets WHERE merged_into_asset_id IS NULL AND last_seen >= now()-interval '24 hours'),
		(SELECT count(*) FROM assets WHERE first_seen >= now()-interval '24 hours'),
		(SELECT count(*) FROM alerts WHERE status IN ('open','acknowledged')),
		(SELECT count(*) FROM alerts a JOIN detections d ON d.id=a.detection_id WHERE a.status IN ('open','acknowledged') AND d.severity='critical'),
		(SELECT count(*) FROM scan_runs WHERE started_at >= now()-interval '24 hours'),
		COALESCE((SELECT sum(packet_drops) FROM sensors),0), now()`).Scan(&summary.ActiveAssets, &summary.NewAssets, &summary.OpenAlerts, &summary.CriticalAlerts, &summary.RecentScans, &summary.SensorPacketDrops, &summary.GeneratedAt)
	if err != nil {
		return summary, fmt.Errorf("query summary: %w", err)
	}
	return summary, nil
}

func (s *Store) ListAssets(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.Asset], error) {
	limit := normalizedLimit(options.Limit)
	cursorTime, cursorID, err := decodeCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.Asset]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT a.id,a.display_name,COALESCE(a.user_label,''),a.device_type,COALESCE(a.vendor,''),a.identity_confidence,a.confidence_reason,a.first_seen,a.last_seen,a.tags,
		ARRAY(SELECT DISTINCT m.address::text FROM mac_addresses m WHERE m.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) ORDER BY m.address::text),
		ARRAY(SELECT DISTINCT host(i.address) FROM ip_address_observations i WHERE i.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) AND i.current ORDER BY host(i.address)),
		ARRAY(SELECT DISTINCT h.name FROM hostnames h WHERE h.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) ORDER BY h.name)
		FROM assets a WHERE a.merged_into_asset_id IS NULL
		AND ($1='' OR a.display_name ILIKE '%%'||$1||'%%' OR COALESCE(a.user_label,'') ILIKE '%%'||$1||'%%' OR COALESCE(a.vendor,'') ILIKE '%%'||$1||'%%' OR a.device_type ILIKE '%%'||$1||'%%'
			OR EXISTS(SELECT 1 FROM assets child JOIN ip_address_observations i ON i.asset_id=child.id WHERE (child.id=a.id OR child.merged_into_asset_id=a.id) AND host(i.address) ILIKE '%%'||$1||'%%')
			OR EXISTS(SELECT 1 FROM assets child JOIN mac_addresses m ON m.asset_id=child.id WHERE (child.id=a.id OR child.merged_into_asset_id=a.id) AND m.address::text ILIKE '%%'||$1||'%%')
			OR EXISTS(SELECT 1 FROM assets child JOIN hostnames h ON h.asset_id=child.id WHERE (child.id=a.id OR child.merged_into_asset_id=a.id) AND h.name ILIKE '%%'||$1||'%%')
			OR EXISTS(SELECT 1 FROM assets child JOIN services s ON s.asset_id=child.id WHERE (child.id=a.id OR child.merged_into_asset_id=a.id) AND s.active AND (s.name ILIKE '%%'||$1||'%%' OR s.product ILIKE '%%'||$1||'%%' OR s.protocol ILIKE '%%'||$1||'%%' OR s.port::text=$1)))
		AND ($2::timestamptz IS NULL OR (a.last_seen,a.id)<($2,$3))
		ORDER BY a.last_seen DESC,a.id DESC LIMIT $4`, options.Query, cursorTime, cursorID, limit+1)
	if err != nil {
		return contracts.Page[contracts.Asset]{}, fmt.Errorf("list assets: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.Asset]{Items: []contracts.Asset{}}
	for rows.Next() {
		var asset contracts.Asset
		if err := rows.Scan(&asset.ID, &asset.DisplayName, &asset.UserLabel, &asset.DeviceType, &asset.Vendor, &asset.IdentityConfidence, &asset.ConfidenceReason, &asset.FirstSeen, &asset.LastSeen, &asset.Tags, &asset.MACs, &asset.IPs, &asset.Hostnames); err != nil {
			return page, fmt.Errorf("scan asset: %w", err)
		}
		asset.Services = []contracts.Service{}
		page.Items = append(page.Items, asset)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("iterate assets: %w", err)
	}
	rows.Close()
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeCursor(last.LastSeen, last.ID)
		page.Items = page.Items[:limit]
	}
	if err := s.hydrateAssetServices(ctx, page.Items); err != nil {
		return page, err
	}
	if err := s.hydrateAssetEvidence(ctx, page.Items); err != nil {
		return page, err
	}
	if err := s.hydrateThisDeviceAssets(ctx, page.Items); err != nil {
		return page, err
	}
	return page, nil
}

func (s *Store) hydrateAssetEvidence(ctx context.Context, assets []contracts.Asset) error {
	if len(assets) == 0 {
		return nil
	}
	assetIDs := make([]string, len(assets))
	assetIndex := make(map[string]int, len(assets))
	for index := range assets {
		assetIDs[index] = assets[index].ID
		assetIndex[assets[index].ID] = index
		assets[index].IdentityEvidence = []contracts.Evidence{}
	}
	rows, err := s.pool.Query(ctx, `SELECT parent.id,o.evidence
		FROM assets parent
		JOIN assets child ON child.id=parent.id OR child.merged_into_asset_id=parent.id
		JOIN observations o ON o.asset_id=child.id
		WHERE parent.id=ANY($1::text[]) AND jsonb_array_length(o.evidence)>0
		ORDER BY parent.id,o.observed_at DESC`, assetIDs)
	if err != nil {
		return fmt.Errorf("list asset identity evidence: %w", err)
	}
	defer rows.Close()
	seen := make(map[string]map[string]bool, len(assets))
	for rows.Next() {
		var assetID string
		var encoded []byte
		if err := rows.Scan(&assetID, &encoded); err != nil {
			return fmt.Errorf("scan asset identity evidence: %w", err)
		}
		index, exists := assetIndex[assetID]
		if !exists || len(assets[index].IdentityEvidence) >= 12 {
			continue
		}
		var evidence []contracts.Evidence
		if err := json.Unmarshal(encoded, &evidence); err != nil {
			return fmt.Errorf("decode asset identity evidence: %w", err)
		}
		if seen[assetID] == nil {
			seen[assetID] = make(map[string]bool)
		}
		for _, item := range evidence {
			key := item.ID + "\x00" + item.Source + "\x00" + item.Summary
			if seen[assetID][key] || len(assets[index].IdentityEvidence) >= 12 {
				continue
			}
			seen[assetID][key] = true
			assets[index].IdentityEvidence = append(assets[index].IdentityEvidence, item)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate asset identity evidence: %w", err)
	}
	return nil
}

func (s *Store) hydrateThisDeviceAssets(ctx context.Context, assets []contracts.Asset) error {
	if len(assets) == 0 || s.localSensorID == "" || len(s.localAddresses) == 0 {
		return nil
	}
	assetIDs := make([]string, len(assets))
	assetIndex := make(map[string]int, len(assets))
	for index := range assets {
		assetIDs[index] = assets[index].ID
		assetIndex[assets[index].ID] = index
	}
	addresses := make([]string, 0, len(s.localAddresses))
	for address := range s.localAddresses {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT parent.id
		FROM ip_address_observations i
		JOIN assets child ON child.id=i.asset_id
		JOIN assets parent ON parent.id=COALESCE(child.merged_into_asset_id,child.id)
		WHERE i.sensor_id=$1 AND host(i.address)=ANY($2::text[]) AND parent.id=ANY($3::text[])`, s.localSensorID, addresses, assetIDs)
	if err != nil {
		return fmt.Errorf("identify local device assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var assetID string
		if err := rows.Scan(&assetID); err != nil {
			return fmt.Errorf("scan local device asset: %w", err)
		}
		if index, exists := assetIndex[assetID]; exists {
			assets[index].ThisDevice = true
			if assets[index].DeviceType == "unknown" {
				assets[index].DeviceType = "computer"
			}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate local device assets: %w", err)
	}
	return nil
}

func (s *Store) hydrateAssetServices(ctx context.Context, assets []contracts.Asset) error {
	if len(assets) == 0 {
		return nil
	}
	assetIDs := make([]string, len(assets))
	assetIndex := make(map[string]int, len(assets))
	for index := range assets {
		assetIDs[index] = assets[index].ID
		assetIndex[assets[index].ID] = index
		assets[index].Services = []contracts.Service{}
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (parent.id,s.protocol,s.port)
		parent.id,s.port,s.protocol,s.name,s.product,s.version,s.extra_info,s.confidence
		FROM assets parent
		JOIN assets child ON child.id=parent.id OR child.merged_into_asset_id=parent.id
		JOIN services s ON s.asset_id=child.id AND s.active
		WHERE parent.id=ANY($1::text[])
		ORDER BY parent.id,s.protocol,s.port,s.last_seen DESC`, assetIDs)
	if err != nil {
		return fmt.Errorf("list asset services: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var assetID string
		var service contracts.Service
		if err := rows.Scan(&assetID, &service.Port, &service.Protocol, &service.Name, &service.Product, &service.Version, &service.ExtraInfo, &service.Confidence); err != nil {
			return fmt.Errorf("scan asset service: %w", err)
		}
		if index, exists := assetIndex[assetID]; exists {
			assets[index].Services = append(assets[index].Services, service)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate asset services: %w", err)
	}
	return nil
}

func (s *Store) GetAsset(ctx context.Context, assetID string) (contracts.Asset, error) {
	var asset contracts.Asset
	err := s.pool.QueryRow(ctx, `SELECT a.id,a.display_name,COALESCE(a.user_label,''),a.device_type,COALESCE(a.vendor,''),a.identity_confidence,a.confidence_reason,a.first_seen,a.last_seen,a.tags,
		ARRAY(SELECT DISTINCT m.address::text FROM mac_addresses m WHERE m.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) ORDER BY m.address::text),
		ARRAY(SELECT DISTINCT host(i.address) FROM ip_address_observations i WHERE i.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) AND i.current ORDER BY host(i.address)),
		ARRAY(SELECT DISTINCT h.name FROM hostnames h WHERE h.asset_id IN (SELECT child.id FROM assets child WHERE child.id=a.id OR child.merged_into_asset_id=a.id) ORDER BY h.name)
		FROM assets a WHERE a.id=$1 AND a.merged_into_asset_id IS NULL`, assetID).Scan(&asset.ID, &asset.DisplayName, &asset.UserLabel, &asset.DeviceType, &asset.Vendor, &asset.IdentityConfidence, &asset.ConfidenceReason, &asset.FirstSeen, &asset.LastSeen, &asset.Tags, &asset.MACs, &asset.IPs, &asset.Hostnames)
	if err == pgx.ErrNoRows {
		return asset, storage.ErrNotFound
	}
	if err != nil {
		return asset, fmt.Errorf("get asset: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (protocol,port) port,protocol,name,product,version,extra_info,confidence FROM services WHERE asset_id IN (SELECT child.id FROM assets child WHERE child.id=$1 OR child.merged_into_asset_id=$1) AND active ORDER BY protocol,port,last_seen DESC`, assetID)
	if err != nil {
		return asset, fmt.Errorf("list asset services: %w", err)
	}
	defer rows.Close()
	asset.Services = []contracts.Service{}
	for rows.Next() {
		var service contracts.Service
		if err := rows.Scan(&service.Port, &service.Protocol, &service.Name, &service.Product, &service.Version, &service.ExtraInfo, &service.Confidence); err != nil {
			return asset, fmt.Errorf("scan asset service: %w", err)
		}
		asset.Services = append(asset.Services, service)
	}
	if err := rows.Err(); err != nil {
		return asset, err
	}
	rows.Close()
	assets := []contracts.Asset{asset}
	if err := s.hydrateAssetEvidence(ctx, assets); err != nil {
		return asset, err
	}
	if err := s.hydrateThisDeviceAssets(ctx, assets); err != nil {
		return asset, err
	}
	return assets[0], nil
}

func (s *Store) ListFlows(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.Flow], error) {
	limit := normalizedLimit(options.Limit)
	cursorTime, cursorID, err := decodeCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.Flow]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id,sensor_id,protocol,host(source_ip),source_port,host(destination_ip),destination_port,packets_forward,packets_reverse,bytes_forward,bytes_reverse,first_seen,last_seen,direction,host(initiator_ip),initiator_port,host(responder_ip),responder_port,initiator_inferred FROM flows WHERE ($1::timestamptz IS NULL OR (last_seen,id)<($1,$2)) ORDER BY last_seen DESC,id DESC LIMIT $3`, cursorTime, cursorID, limit+1)
	if err != nil {
		return contracts.Page[contracts.Flow]{}, fmt.Errorf("list flows: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.Flow]{Items: []contracts.Flow{}}
	for rows.Next() {
		var flow contracts.Flow
		if err := rows.Scan(&flow.ID, &flow.SensorID, &flow.Protocol, &flow.SourceIP, &flow.SourcePort, &flow.DestinationIP, &flow.DestinationPort, &flow.PacketsForward, &flow.PacketsReverse, &flow.BytesForward, &flow.BytesReverse, &flow.FirstSeen, &flow.LastSeen, &flow.Direction, &flow.InitiatorIP, &flow.InitiatorPort, &flow.ResponderIP, &flow.ResponderPort, &flow.InitiatorInferred); err != nil {
			return page, fmt.Errorf("scan flow: %w", err)
		}
		if flow.InitiatorIP == flow.SourceIP && flow.InitiatorPort == flow.SourcePort {
			flow.InitiatorPackets, flow.ResponderPackets = flow.PacketsForward, flow.PacketsReverse
			flow.InitiatorBytes, flow.ResponderBytes = flow.BytesForward, flow.BytesReverse
		} else {
			flow.InitiatorPackets, flow.ResponderPackets = flow.PacketsReverse, flow.PacketsForward
			flow.InitiatorBytes, flow.ResponderBytes = flow.BytesReverse, flow.BytesForward
		}
		page.Items = append(page.Items, flow)
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeCursor(last.LastSeen, last.ID)
		page.Items = page.Items[:limit]
	}
	if err := s.hydrateFlowEndpoints(ctx, page.Items); err != nil {
		return page, err
	}
	return page, rows.Err()
}

type endpointIdentity struct {
	assetID, name, deviceType, vendor string
}

func (s *Store) hydrateFlowEndpoints(ctx context.Context, flows []contracts.Flow) error {
	if len(flows) == 0 {
		return nil
	}
	addresses := make([]string, 0, len(flows)*2)
	seen := make(map[string]bool, len(flows)*2)
	for _, flow := range flows {
		for _, address := range []string{flow.InitiatorIP, flow.ResponderIP} {
			if !seen[address] {
				seen[address] = true
				addresses = append(addresses, address)
			}
		}
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (host(i.address)) host(i.address),parent.id,parent.display_name,parent.device_type,COALESCE(parent.vendor,'')
		FROM ip_address_observations i
		JOIN assets child ON child.id=i.asset_id
		JOIN assets parent ON parent.id=COALESCE(child.merged_into_asset_id,child.id)
		WHERE host(i.address)=ANY($1::text[])
		ORDER BY host(i.address),i.last_seen DESC`, addresses)
	if err != nil {
		return fmt.Errorf("list flow endpoint identities: %w", err)
	}
	identities := make(map[string]endpointIdentity, len(addresses))
	for rows.Next() {
		var address string
		var identity endpointIdentity
		if err := rows.Scan(&address, &identity.assetID, &identity.name, &identity.deviceType, &identity.vendor); err != nil {
			rows.Close()
			return fmt.Errorf("scan flow endpoint identity: %w", err)
		}
		identities[address] = identity
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate flow endpoint identities: %w", err)
	}
	rows.Close()
	domains := make(map[string][]string, len(addresses))
	domainRows, err := s.pool.Query(ctx, `SELECT sensor_id,address,domain FROM (
		SELECT sensor_id,host(address) AS address,domain,last_seen,
			row_number() OVER (PARTITION BY sensor_id,address ORDER BY last_seen DESC,domain) AS rank
		FROM domain_resolutions WHERE host(address)=ANY($1::text[])
	) ranked WHERE rank<=5 ORDER BY sensor_id,address,last_seen DESC,domain`, addresses)
	if err != nil {
		return fmt.Errorf("list flow endpoint domains: %w", err)
	}
	for domainRows.Next() {
		var sensorID, address, domain string
		if err := domainRows.Scan(&sensorID, &address, &domain); err != nil {
			domainRows.Close()
			return fmt.Errorf("scan flow endpoint domain: %w", err)
		}
		key := sensorID + "\x00" + address
		if len(domains[key]) >= 5 || containsString(domains[key], domain) {
			continue
		}
		domains[key] = append(domains[key], domain)
	}
	if err := domainRows.Err(); err != nil {
		domainRows.Close()
		return fmt.Errorf("iterate flow endpoint domains: %w", err)
	}
	domainRows.Close()
	for index := range flows {
		flows[index].Initiator = s.flowEndpoint(flows[index].SensorID, flows[index].InitiatorIP, flows[index].InitiatorPort, identities[flows[index].InitiatorIP], domains[flows[index].SensorID+"\x00"+flows[index].InitiatorIP])
		flows[index].Responder = s.flowEndpoint(flows[index].SensorID, flows[index].ResponderIP, flows[index].ResponderPort, identities[flows[index].ResponderIP], domains[flows[index].SensorID+"\x00"+flows[index].ResponderIP])
		flows[index].Intelligence = s.classifyFlow(flows[index])
	}
	return nil
}

func (s *Store) flowEndpoint(sensorID, address string, port uint16, identity endpointIdentity, domains []string) contracts.FlowEndpoint {
	endpoint := contracts.FlowEndpoint{IP: address, Port: port, AssetID: identity.assetID, Name: identity.name, DeviceType: identity.deviceType, Vendor: identity.vendor, Domains: domains}
	endpoint.ThisDevice = s.isThisDevice(sensorID, address)
	if endpoint.ThisDevice && (endpoint.DeviceType == "" || endpoint.DeviceType == "unknown") {
		endpoint.DeviceType = "computer"
	}
	endpoint.Local = endpoint.ThisDevice || identity.assetID != ""
	if endpoint.Name == "" {
		endpoint.Name = address
	}
	if endpoint.DeviceType == "" {
		endpoint.DeviceType = "external"
	}
	if parsed, err := netip.ParseAddr(address); err == nil {
		endpoint.Local = endpoint.Local || parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified() || address == "255.255.255.255"
	}
	if !endpoint.Local {
		endpoint.AssetID = ""
		endpoint.Name = address
		if len(endpoint.Domains) > 0 {
			endpoint.Name = endpoint.Domains[0]
		}
		endpoint.DeviceType = "external"
		endpoint.Vendor = ""
	}
	if s.geo != nil {
		endpoint.Geo = s.geo.Resolve(address)
	} else if endpoint.Local {
		endpoint.Geo = contracts.GeoLocation{Scope: "local"}
	} else {
		endpoint.Geo = contracts.GeoLocation{Scope: "external", Approximate: true}
	}
	if s.countryWatched(endpoint.Geo.CountryCode) {
		endpoint.Geo.CountryWatched = true
		endpoint.Geo.WatchlistReason = "Matches the locally configured destination-country watchlist"
	}
	return endpoint
}

func (s *Store) classifyFlow(flow contracts.Flow) []contracts.TrafficClassification {
	target := flow.Responder
	if target.Local && !flow.Initiator.Local {
		target = flow.Initiator
	}
	classified := trafficintel.Classify(trafficintel.Context{
		Protocol: flow.Protocol, DestinationIP: target.IP, Port: target.Port,
		Domains: target.Domains, Local: target.Local,
	})
	if target.Geo.CountryWatched {
		country := target.Geo.Country
		if country == "" {
			country = target.Geo.CountryCode
		}
		classified = append(classified, contracts.TrafficClassification{
			Category: "destination-risk", Service: "Watched jurisdiction", Provider: country,
			Confidence: 0.88,
			Basis:      "Approximate local GeoIP country code matches the configured watchlist; CDN, VPN, carrier, and anycast routing can mislead",
		})
	}
	if classified == nil {
		return []contracts.TrafficClassification{}
	}
	return classified
}

func (s *Store) ListAlerts(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.Alert], error) {
	limit := normalizedLimit(options.Limit)
	status := options.Status
	rows, err := s.pool.Query(ctx, `SELECT a.id,d.rule_id,d.title,d.severity,d.confidence,a.status,COALESCE(d.asset_id,''),d.why,d.recommendation,d.evidence,d.metadata,d.first_occurrence,d.last_occurrence,d.occurrence_count FROM alerts a JOIN detections d ON d.id=a.detection_id WHERE ($1='' OR a.status=$1) ORDER BY d.last_occurrence DESC,a.id DESC LIMIT $2`, status, limit)
	if err != nil {
		return contracts.Page[contracts.Alert]{}, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.Alert]{Items: []contracts.Alert{}}
	for rows.Next() {
		var alert contracts.Alert
		var evidence, metadata []byte
		if err := rows.Scan(&alert.ID, &alert.RuleID, &alert.Title, &alert.Severity, &alert.Confidence, &alert.Status, &alert.AssetID, &alert.Why, &alert.Recommendation, &evidence, &metadata, &alert.FirstOccurrence, &alert.LastOccurrence, &alert.OccurrenceCount); err != nil {
			return page, fmt.Errorf("scan alert: %w", err)
		}
		if err := json.Unmarshal(evidence, &alert.Evidence); err != nil {
			return page, fmt.Errorf("decode alert evidence: %w", err)
		}
		if err := json.Unmarshal(metadata, &alert.Metadata); err != nil {
			return page, fmt.Errorf("decode alert metadata: %w", err)
		}
		page.Items = append(page.Items, alert)
	}
	return page, rows.Err()
}

func (s *Store) UpdateAlert(ctx context.Context, alertID, status, actor, reason string) (contracts.Alert, error) {
	if status != "acknowledged" && status != "resolved" && status != "suppressed" && status != "open" {
		return contracts.Alert{}, fmt.Errorf("invalid alert status %q", status)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return contracts.Alert{}, fmt.Errorf("begin alert update: %w", err)
	}
	defer tx.Rollback(ctx)
	var from string
	if err := tx.QueryRow(ctx, `SELECT status FROM alerts WHERE id=$1 FOR UPDATE`, alertID).Scan(&from); err == pgx.ErrNoRows {
		return contracts.Alert{}, storage.ErrNotFound
	} else if err != nil {
		return contracts.Alert{}, fmt.Errorf("lock alert: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE alerts SET status=$2,suppression_reason=CASE WHEN $2='suppressed' THEN $3 ELSE suppression_reason END,version=version+1,updated_at=now() WHERE id=$1`, alertID, status, reason); err != nil {
		return contracts.Alert{}, fmt.Errorf("update alert: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO alert_state_transitions(id,alert_id,from_status,to_status,actor,reason) VALUES($1,$2,$3,$4,$5,$6)`, ids.New(), alertID, from, status, actor, nullString(reason)); err != nil {
		return contracts.Alert{}, fmt.Errorf("audit alert transition: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return contracts.Alert{}, fmt.Errorf("commit alert update: %w", err)
	}
	page, err := s.ListAlerts(ctx, storage.ListOptions{Limit: 200})
	if err != nil {
		return contracts.Alert{}, err
	}
	for _, alert := range page.Items {
		if alert.ID == alertID {
			return alert, nil
		}
	}
	return contracts.Alert{}, storage.ErrNotFound
}

func (s *Store) ListScans(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.ScanRun], error) {
	limit := normalizedLimit(options.Limit)
	rows, err := s.pool.Query(ctx, `SELECT id,sensor_id,initiator,profile,authorized_scope::text,actual_targets,exclusions,COALESCE(nmap_version,''),status,started_at,finished_at,target_count,batch_count,discovered_assets,warnings,errors,effective_options FROM scan_runs ORDER BY started_at DESC,id DESC LIMIT $1`, limit)
	if err != nil {
		return contracts.Page[contracts.ScanRun]{}, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.ScanRun]{Items: []contracts.ScanRun{}}
	for rows.Next() {
		var scan contracts.ScanRun
		var targets, exclusions, warnings, errorsJSON, optionsJSON []byte
		if err := rows.Scan(&scan.ID, &scan.SensorID, &scan.Initiator, &scan.Profile, &scan.AuthorizedScope, &targets, &exclusions, &scan.ScannerVersion, &scan.Status, &scan.StartedAt, &scan.FinishedAt, &scan.TargetCount, &scan.BatchCount, &scan.Discovered, &warnings, &errorsJSON, &optionsJSON); err != nil {
			return page, fmt.Errorf("scan scan run: %w", err)
		}
		_ = json.Unmarshal(targets, &scan.ActualTargets)
		_ = json.Unmarshal(exclusions, &scan.Exclusions)
		_ = json.Unmarshal(warnings, &scan.Warnings)
		_ = json.Unmarshal(errorsJSON, &scan.Errors)
		_ = json.Unmarshal(optionsJSON, &scan.EffectiveOptions)
		page.Items = append(page.Items, scan)
	}
	return page, rows.Err()
}

func (s *Store) ListSensors(ctx context.Context) ([]contracts.Sensor, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,name,version,host,capture_state,last_heartbeat,packet_rate,packet_drops,spool_bytes,clock_drift_ms,host_monitor_state,last_host_scan,host_processes_inspected,host_files_inspected,host_memory_regions_inspected,host_coverage FROM sensors ORDER BY COALESCE(last_heartbeat,created_at) DESC,id`)
	if err != nil {
		return nil, fmt.Errorf("list sensors: %w", err)
	}
	defer rows.Close()
	sensors := []contracts.Sensor{}
	for rows.Next() {
		var sensor contracts.Sensor
		var coverage []byte
		if err := rows.Scan(&sensor.ID, &sensor.Name, &sensor.Version, &sensor.Host, &sensor.CaptureState, &sensor.LastHeartbeat, &sensor.PacketRate, &sensor.PacketDrops, &sensor.SpoolBytes, &sensor.ClockDriftMS, &sensor.HostMonitorState, &sensor.LastHostScan, &sensor.HostProcessesInspected, &sensor.HostFilesInspected, &sensor.HostMemoryRegionsInspected, &coverage); err != nil {
			return nil, fmt.Errorf("scan sensor: %w", err)
		}
		if err := json.Unmarshal(coverage, &sensor.HostCoverage); err != nil {
			return nil, fmt.Errorf("decode sensor host coverage: %w", err)
		}
		sensors = append(sensors, sensor)
	}
	return sensors, rows.Err()
}

func (s *Store) CreateScan(ctx context.Context, scan contracts.ScanRun) error {
	options, _ := json.Marshal(scan.EffectiveOptions)
	targets, _ := json.Marshal(scan.ActualTargets)
	exclusions, _ := json.Marshal(scan.Exclusions)
	if _, err := s.pool.Exec(ctx, `INSERT INTO sensors(id,name,last_heartbeat,updated_at) VALUES($1,$1,now(),now()) ON CONFLICT(id) DO NOTHING`, scan.SensorID); err != nil {
		return fmt.Errorf("ensure scan sensor: %w", err)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_runs(id,sensor_id,initiator,profile,authorized_scope,actual_targets,exclusions,status,started_at,target_count,batch_count,discovered_assets,warnings,errors,effective_options,nmap_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'[]','[]',$13,$14)`, scan.ID, scan.SensorID, scan.Initiator, scan.Profile, scan.AuthorizedScope, targets, exclusions, scan.Status, scan.StartedAt, scan.TargetCount, scan.BatchCount, scan.Discovered, options, nullString(scan.ScannerVersion))
	if err != nil {
		return fmt.Errorf("create scan: %w", err)
	}
	return nil
}

func (s *Store) RecordScanBatch(ctx context.Context, batch contracts.ScanBatch) error {
	targets, _ := json.Marshal(batch.Targets)
	warnings, _ := json.Marshal(batch.Warnings)
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_batches(id,scan_id,batch_number,targets,status,exit_status,stderr,runtime_ms,warnings,started_at,finished_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, batch.ID, batch.ScanID, batch.Number, targets, batch.Status, batch.ExitStatus, batch.Error, batch.Runtime.Milliseconds(), warnings, batch.StartedAt, batch.FinishedAt)
	if err != nil {
		return fmt.Errorf("record scan batch: %w", err)
	}
	return nil
}

func (s *Store) RecordScanFinding(ctx context.Context, finding contracts.ScanFinding) error {
	details, _ := json.Marshal(finding.Details)
	_, err := s.pool.Exec(ctx, `INSERT INTO scan_findings(id,scan_id,batch_id,asset_id,finding_type,address,details,observed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, finding.ID, finding.ScanID, finding.BatchID, nullString(finding.AssetID), finding.Type, nullString(finding.Address), details, finding.ObservedAt)
	if err != nil {
		return fmt.Errorf("record scan finding: %w", err)
	}
	return nil
}

func (s *Store) UpdateScan(ctx context.Context, scan contracts.ScanRun) error {
	warnings, _ := json.Marshal(scan.Warnings)
	errorsJSON, _ := json.Marshal(scan.Errors)
	options, _ := json.Marshal(scan.EffectiveOptions)
	command, err := s.pool.Exec(ctx, `UPDATE scan_runs SET status=$2,finished_at=$3,target_count=$4,batch_count=$5,discovered_assets=$6,warnings=$7,errors=$8,effective_options=$9 WHERE id=$1`, scan.ID, scan.Status, scan.FinishedAt, scan.TargetCount, scan.BatchCount, scan.Discovered, warnings, errorsJSON, options)
	if err != nil {
		return fmt.Errorf("update scan: %w", err)
	}
	if command.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func normalizedLimit(limit int) int {
	if limit < 1 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func encodeCursor(timestamp time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(timestamp.UTC().Format(time.RFC3339Nano) + "|" + id))
}

func decodeCursor(cursor string) (any, string, error) {
	if cursor == "" {
		return nil, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, "", fmt.Errorf("invalid cursor")
	}
	stamp, id, ok := strings.Cut(string(decoded), "|")
	if !ok || id == "" {
		return nil, "", fmt.Errorf("invalid cursor")
	}
	parsed, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return nil, "", fmt.Errorf("invalid cursor")
	}
	return parsed, id, nil
}
