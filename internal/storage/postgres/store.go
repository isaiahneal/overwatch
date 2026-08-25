package postgres

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool             *pgxpool.Pool
	detectionRules   map[string]bool
	geo              *enrichment.GeoResolver
	localSensorID    string
	localAddresses   map[string]struct{}
	watchedCountries map[string]struct{}
}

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
	return &Store{pool: pool}, nil
}

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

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
	s.pool.Close()
}
