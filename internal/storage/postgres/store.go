package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool               *pgxpool.Pool
	now                func() time.Time
	detectionRules     map[string]bool
	geo                *enrichment.GeoResolver
	asn                *enrichment.ASNResolver
	oui                *enrichment.OUIDatabase
	cloud              *enrichment.CloudMatcher
	cloudVersion       string
	localSensorID      string
	localAddresses     map[string]struct{}
	watchedCountries   map[string]struct{}
	localReloadMu      sync.Mutex
	localEnrichmentMu  sync.RWMutex
	publicSuffix       *enrichment.SuffixDatabase
	localFingerprint   string
	localDatasetDigest string
	localActivation    int64
	localGeneration    uint64
	asnAvailable       bool
	ouiAvailable       bool
	cloudAvailable     bool
	suffixAvailable    bool
	// Test-only synchronization points prove that path replacement cannot make
	// the bytes parsed differ from the bytes hashed for an active generation.
	localEnrichmentAfterSnapshot func()
	localEnrichmentAfterParse    func()
}

const localEnrichmentActivationDatabaseTimeout = 10 * time.Second

type policyTimeContextKey struct{}

type localEnrichmentCurrentContextKey struct{}

func Open(ctx context.Context, cfg config.Database) (*Store, error) {
	poolConfig, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}
	poolConfig.MaxConns = cfg.MaxConnections
	poolConfig.MinConns = cfg.MinConnections
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return &Store{pool: pool, now: time.Now}, nil
}

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

func (s *Store) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func withPolicyTime(ctx context.Context, at time.Time) context.Context {
	return context.WithValue(ctx, policyTimeContextKey{}, at.UTC())
}

func currentPolicyTime(ctx context.Context) time.Time {
	if at, ok := ctx.Value(policyTimeContextKey{}).(time.Time); ok {
		return at.UTC()
	}
	return time.Now().UTC()
}

func withLocalEnrichmentCurrent(ctx context.Context, current bool) context.Context {
	return context.WithValue(ctx, localEnrichmentCurrentContextKey{}, current)
}

func localEnrichmentCurrent(ctx context.Context) bool {
	current, present := ctx.Value(localEnrichmentCurrentContextKey{}).(bool)
	return !present || current
}

func (s *Store) ConfigureDetections(rules map[string]bool) {
	s.detectionRules = make(map[string]bool, len(rules))
	for ruleID, enabled := range rules {
		s.detectionRules[ruleID] = enabled
	}
}

// ConfigureLocalDevice identifies addresses assigned to the host running the
// local sensor. The sensor ID check prevents a remote sensor that happens to
// reuse the same private address from being labeled as this control-plane host.
func (s *Store) ConfigureLocalDevice(sensorID string) {
	s.localSensorID = strings.TrimSpace(sensorID)
	s.localAddresses = interfaceAddressSet()
}

func interfaceAddressSet() map[string]struct{} {
	result := make(map[string]struct{})
	interfaces, err := net.Interfaces()
	if err != nil {
		return result
	}
	for _, networkInterface := range interfaces {
		addresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, address := range addresses {
			host, _, parseErr := net.ParseCIDR(address.String())
			if parseErr == nil && !host.IsUnspecified() {
				result[host.String()] = struct{}{}
			}
		}
	}
	return result
}

func (s *Store) isThisDevice(sensorID, address string) bool {
	if s.localSensorID == "" || sensorID != s.localSensorID {
		return false
	}
	_, exists := s.localAddresses[address]
	return exists
}

func (s *Store) ConfigureGeoIP(path, source string) error {
	resolver, err := enrichment.OpenGeoResolver(path, source)
	if err != nil {
		return err
	}
	s.geo = resolver
	return nil
}

// ConfigureLocalEnrichment atomically activates validated local datasets.
// Files absent at initial startup are an explicit unavailable state. Once a
// configured dataset has been activated, disappearance, malformed content, or
// an oversized replacement retains the complete last-known-good generation.
func (s *Store) ConfigureLocalEnrichment(cfg config.Enrichment) error {
	ctx, cancel := context.WithTimeout(context.Background(), localEnrichmentActivationDatabaseTimeout)
	defer cancel()
	return s.ConfigureLocalEnrichmentContext(ctx, cfg)
}

// ConfigureLocalEnrichmentContext carries the production lifecycle context into
// database activation. Snapshot reads and parsers are synchronous and bounded
// by the configured byte and entry limits; the context does not interrupt an
// individual local-filesystem read or parser call.
func (s *Store) ConfigureLocalEnrichmentContext(ctx context.Context, cfg config.Enrichment) error {
	s.localReloadMu.Lock()
	defer s.localReloadMu.Unlock()

	snapshot, err := captureLocalEnrichmentSnapshot(cfg)
	if err != nil {
		return err
	}
	fingerprint := snapshot.fingerprint
	s.localEnrichmentMu.RLock()
	unchanged := s.localFingerprint != "" && s.localFingerprint == fingerprint
	previousASNAvailable := s.asnAvailable
	previousOUIAvailable := s.ouiAvailable
	previousCloudAvailable := s.cloudAvailable
	previousSuffixAvailable := s.suffixAvailable
	s.localEnrichmentMu.RUnlock()
	if unchanged {
		activation, matches, syncErr := s.currentDatabaseLocalEnrichmentActivation(ctx, fingerprint)
		if syncErr != nil {
			return syncErr
		}
		if matches {
			s.localEnrichmentMu.Lock()
			s.localActivation = activation
			s.localEnrichmentMu.Unlock()
		}
		return nil
	}
	if s.localEnrichmentAfterSnapshot != nil {
		s.localEnrichmentAfterSnapshot()
	}
	if snapshot.missingConfigured("asn") && previousASNAvailable {
		return errors.New("configured ASN dataset disappeared; retaining last-known-good generation")
	}
	if snapshot.missingConfigured("oui") && previousOUIAvailable {
		return errors.New("configured OUI dataset disappeared; retaining last-known-good generation")
	}
	if snapshot.missingConfigured("cloud-ranges") && previousCloudAvailable {
		return errors.New("configured cloud-ranges dataset disappeared; retaining last-known-good generation")
	}
	if snapshot.missingConfigured("public-suffix") && previousSuffixAvailable {
		return errors.New("configured public-suffix dataset disappeared; retaining last-known-good generation")
	}

	asnInput := snapshot.datasets["asn"]
	asnAvailable := asnInput.entry.State == "active"
	asnResolver, err := enrichment.OpenASNResolverBytes(asnInput.raw, cfg.ASN.Source)
	if err != nil {
		return fmt.Errorf("parse ASN dataset snapshot: %w", err)
	}

	var ouiDatabase *enrichment.OUIDatabase
	ouiInput := snapshot.datasets["oui"]
	ouiAvailable := ouiInput.entry.State == "active"
	if ouiAvailable {
		ouiDatabase, err = enrichment.ParseOUI(bytes.NewReader(ouiInput.raw), enrichment.DefaultMaxOUIEntries)
		if err != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("parse OUI dataset snapshot: %w", err)
		}
	}

	var cloudMatcher *enrichment.CloudMatcher
	cloudVersion := ""
	cloudInput := snapshot.datasets["cloud-ranges"]
	cloudAvailable := cloudInput.entry.State == "active"
	if cloudAvailable {
		entries, version, parseErr := enrichment.ParseOverwatchCloudRanges(bytes.NewReader(cloudInput.raw), enrichment.DefaultMaxCloudPrefixes)
		if parseErr != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("parse cloud-ranges dataset snapshot: %w", parseErr)
		}
		cloudMatcher, err = enrichment.NewCloudMatcher(entries, enrichment.DefaultMaxCloudPrefixes)
		if err != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("index cloud-ranges dataset: %w", err)
		}
		cloudVersion = version
	}

	var suffixDatabase *enrichment.SuffixDatabase
	suffixInput := snapshot.datasets["public-suffix"]
	suffixAvailable := suffixInput.entry.State == "active"
	if suffixAvailable {
		suffixDatabase, err = enrichment.ParsePublicSuffixList(bytes.NewReader(suffixInput.raw), enrichment.DefaultMaxPublicSuffixRules)
		if err != nil {
			_ = asnResolver.Close()
			return fmt.Errorf("parse public-suffix dataset snapshot: %w", err)
		}
	}
	if s.localEnrichmentAfterParse != nil {
		s.localEnrichmentAfterParse()
	}
	activation, err := s.activateDatabaseLocalEnrichment(ctx, fingerprint)
	if err != nil {
		_ = asnResolver.Close()
		return err
	}

	s.localEnrichmentMu.Lock()
	oldASN := s.asn
	s.asn = asnResolver
	s.oui = ouiDatabase
	s.cloud = cloudMatcher
	s.cloudVersion = cloudVersion
	s.publicSuffix = suffixDatabase
	s.localFingerprint = fingerprint
	s.localDatasetDigest = fingerprint
	s.localActivation = activation
	s.localGeneration++
	s.asnAvailable = asnAvailable
	s.ouiAvailable = ouiAvailable
	s.cloudAvailable = cloudAvailable
	s.suffixAvailable = suffixAvailable
	if oldASN != nil {
		_ = oldASN.Close()
	}
	s.localEnrichmentMu.Unlock()
	return nil
}

func (s *Store) LocalEnrichmentGeneration() uint64 {
	s.localEnrichmentMu.RLock()
	defer s.localEnrichmentMu.RUnlock()
	return s.localGeneration
}

// LocalEnrichmentDigest is stable across processes for the same configured
// dataset contents. Historical maintenance cursors use it to reject a resume
// after any active input changes.
func (s *Store) LocalEnrichmentDigest() string {
	s.localEnrichmentMu.RLock()
	defer s.localEnrichmentMu.RUnlock()
	return s.localDatasetDigest
}

// LocalEnrichmentActivationOrder is the database-visible monotonic order for
// the active content digest. Identical digests converge on one order across
// processes; a different digest advances it.
func (s *Store) LocalEnrichmentActivationOrder() uint64 {
	s.localEnrichmentMu.RLock()
	defer s.localEnrichmentMu.RUnlock()
	return uint64(s.localActivation) // #nosec G115 -- migration 12 constrains the persisted and local order to non-negative bigint values.
}

func (s *Store) localEnrichmentIdentity() (int64, string) {
	s.localEnrichmentMu.RLock()
	defer s.localEnrichmentMu.RUnlock()
	return s.localActivation, s.localDatasetDigest
}

func (s *Store) activateDatabaseLocalEnrichment(ctx context.Context, digest string) (int64, error) {
	if s.pool == nil {
		s.localEnrichmentMu.RLock()
		next := s.localActivation + 1
		s.localEnrichmentMu.RUnlock()
		return next, nil
	}
	var activation int64
	err := s.pool.QueryRow(ctx, `UPDATE local_enrichment_activation_state SET
		activation_order=CASE WHEN dataset_digest=$1 THEN activation_order ELSE activation_order+1 END,
		dataset_digest=$1,
		activated_at=CASE WHEN dataset_digest=$1 THEN activated_at ELSE now() END
		WHERE singleton
		RETURNING activation_order`, digest).Scan(&activation)
	if err != nil {
		return 0, fmt.Errorf("activate database-visible local enrichment order: %w", err)
	}
	return activation, nil
}

func (s *Store) currentDatabaseLocalEnrichmentActivation(ctx context.Context, digest string) (int64, bool, error) {
	if s.pool == nil {
		s.localEnrichmentMu.RLock()
		defer s.localEnrichmentMu.RUnlock()
		return s.localActivation, s.localDatasetDigest == digest, nil
	}
	var activation int64
	var activeDigest string
	if err := s.pool.QueryRow(ctx, `SELECT activation_order,dataset_digest
		FROM local_enrichment_activation_state WHERE singleton`).Scan(&activation, &activeDigest); err != nil {
		return 0, false, fmt.Errorf("synchronize database-visible local enrichment order: %w", err)
	}
	return activation, activeDigest == digest, nil
}

type localEnrichmentFingerprintDocument struct {
	MaximumBytes int64                               `json:"maximum_bytes"`
	Datasets     []localEnrichmentFingerprintDataset `json:"datasets"`
}

type localEnrichmentFingerprintDataset struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	Source string `json:"source,omitempty"`
	State  string `json:"state"`
	Size   int64  `json:"size,omitempty"`
	Digest string `json:"sha256,omitempty"`
}

type localEnrichmentSnapshotDataset struct {
	entry localEnrichmentFingerprintDataset
	raw   []byte
}

type localEnrichmentSnapshot struct {
	fingerprint string
	datasets    map[string]localEnrichmentSnapshotDataset
}

func (snapshot localEnrichmentSnapshot) missingConfigured(name string) bool {
	item := snapshot.datasets[name]
	return item.entry.Path != "" && item.entry.State == "missing"
}

// captureLocalEnrichmentSnapshot opens every configured path once and copies a
// bounded immutable snapshot. Parsing and fingerprinting consume the same raw
// bytes, so rename, in-place rewrite, and A-to-B-to-A path replacement cannot
// activate content under another digest.
func captureLocalEnrichmentSnapshot(cfg config.Enrichment) (localEnrichmentSnapshot, error) {
	document := localEnrichmentFingerprintDocument{MaximumBytes: cfg.MaxDatasetBytes}
	snapshot := localEnrichmentSnapshot{datasets: make(map[string]localEnrichmentSnapshotDataset, 4)}
	items := []struct {
		name string
		file config.DatasetFile
	}{
		{name: "asn", file: cfg.ASN},
		{name: "oui", file: cfg.OUI},
		{name: "public-suffix", file: cfg.PublicSuffix},
		{name: "cloud-ranges", file: cfg.CloudRanges},
	}
	for _, item := range items {
		entry := localEnrichmentFingerprintDataset{Name: item.name, Source: strings.TrimSpace(item.file.Source)}
		path := strings.TrimSpace(item.file.Path)
		if path == "" {
			entry.State = "disabled"
			document.Datasets = append(document.Datasets, entry)
			snapshot.datasets[item.name] = localEnrichmentSnapshotDataset{entry: entry}
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return localEnrichmentSnapshot{}, fmt.Errorf("resolve dataset path %q: %w", path, err)
		}
		entry.Path = absolute
		file, err := os.Open(absolute) // #nosec G304 -- operator-owned, bounded local dataset path.
		if os.IsNotExist(err) {
			entry.State = "missing"
			document.Datasets = append(document.Datasets, entry)
			snapshot.datasets[item.name] = localEnrichmentSnapshotDataset{entry: entry}
			continue
		}
		if err != nil {
			return localEnrichmentSnapshot{}, fmt.Errorf("open dataset path %q: %w", path, err)
		}
		info, statErr := file.Stat()
		if statErr != nil {
			_ = file.Close()
			return localEnrichmentSnapshot{}, fmt.Errorf("inspect dataset path %q: %w", path, statErr)
		}
		if !info.Mode().IsRegular() {
			_ = file.Close()
			return localEnrichmentSnapshot{}, fmt.Errorf("dataset path %q is not a regular file", path)
		}
		if info.Size() <= 0 || info.Size() > cfg.MaxDatasetBytes {
			_ = file.Close()
			return localEnrichmentSnapshot{}, fmt.Errorf("dataset path %q is outside the configured 1..%d byte bound", path, cfg.MaxDatasetBytes)
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, cfg.MaxDatasetBytes+1))
		closeErr := file.Close()
		if readErr != nil {
			return localEnrichmentSnapshot{}, fmt.Errorf("snapshot dataset path %q: %w", path, readErr)
		}
		if closeErr != nil {
			return localEnrichmentSnapshot{}, fmt.Errorf("close dataset path %q after snapshot: %w", path, closeErr)
		}
		if len(raw) == 0 || int64(len(raw)) > cfg.MaxDatasetBytes {
			return localEnrichmentSnapshot{}, fmt.Errorf("dataset path %q is outside the configured 1..%d byte bound", path, cfg.MaxDatasetBytes)
		}
		digest := sha256.Sum256(raw)
		entry.State = "active"
		entry.Size = int64(len(raw))
		entry.Digest = hex.EncodeToString(digest[:])
		document.Datasets = append(document.Datasets, entry)
		snapshot.datasets[item.name] = localEnrichmentSnapshotDataset{entry: entry, raw: raw}
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return localEnrichmentSnapshot{}, fmt.Errorf("encode local enrichment fingerprint: %w", err)
	}
	digest := sha256.Sum256(encoded)
	snapshot.fingerprint = hex.EncodeToString(digest[:])
	return snapshot, nil
}

func (s *Store) ConfigureThreatIntelligence(cfg config.ThreatIntelligence) {
	s.watchedCountries = make(map[string]struct{}, len(cfg.WatchedCountryCodes))
	for _, rawCode := range cfg.WatchedCountryCodes {
		code := strings.ToUpper(strings.TrimSpace(rawCode))
		if len(code) == 2 {
			s.watchedCountries[code] = struct{}{}
		}
	}
}

func (s *Store) countryWatched(code string) bool {
	_, watched := s.watchedCountries[strings.ToUpper(strings.TrimSpace(code))]
	return watched
}

func (s *Store) detectionEnabled(ruleID string) bool {
	if s.detectionRules == nil {
		return true
	}
	return s.detectionRules[ruleID]
}

func (s *Store) Close() {
	if s.geo != nil {
		_ = s.geo.Close()
	}
	s.localEnrichmentMu.Lock()
	if s.asn != nil {
		_ = s.asn.Close()
		s.asn = nil
	}
	s.localEnrichmentMu.Unlock()
	if s.pool != nil {
		s.pool.Close()
	}
}
