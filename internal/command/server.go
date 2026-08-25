package command

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/internal/api"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/scanner"
	"github.com/isaiahneal/overwatch/internal/scheduler"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/internal/version"
)

func runServer(parent context.Context, cfg config.Config) error {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	generatedCertificate, err := ensureTLSCertificate(cfg.Server)
	if err != nil {
		return fmt.Errorf("prepare HTTPS certificate: %w", err)
	}
	if generatedCertificate {
		logger.Info("generated local HTTPS certificate", "certificate_file", cfg.Server.TLSCertificateFile)
	}
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	store.ConfigureLocalDevice(cfg.Sensor.ID)
	store.ConfigureDetections(cfg.Detections.Rules)
	store.ConfigureThreatIntelligence(cfg.ThreatIntelligence)
	if err := store.ConfigureGeoIP(cfg.Enrichment.GeoIP.DatabasePath, cfg.Enrichment.GeoIP.Source); err != nil {
		return err
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if err := store.ConfigureLocalEnrichmentContext(ctx, cfg.Enrichment); err != nil {
		return err
	}
	enrichmentReloadDone := make(chan struct{})
	go func() {
		defer close(enrichmentReloadDone)
		runLocalEnrichmentReloadLoop(ctx, store, cfg.Enrichment, logger)
	}()
	defer func() {
		stop()
		<-enrichmentReloadDone
	}()
	reconciledScans, err := scheduler.ReconcileInterruptedScans(ctx, store, time.Now().UTC())
	if err != nil {
		return err
	}
	if reconciledScans > 0 {
		logger.Warn("reconciled scans interrupted by prior control-plane process", "scans", reconciledScans)
	}
	if cfg.Authentication.OperatorEnabled {
		initialized, _, err := store.OperatorAuthStatus(ctx)
		if err != nil {
			return fmt.Errorf("inspect operator authentication: %w", err)
		}
		host, _, _ := net.SplitHostPort(cfg.Server.ListenAddress)
		ip := net.ParseIP(host)
		loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
		if !loopback && !initialized {
			return errors.New("operator authentication must be initialized with 'overwatch auth set-password' before binding beyond loopback")
		}
	}
	validator, err := discovery.NewScopeValidator(cfg.AuthorizedScopes, 4096)
	if err != nil {
		return err
	}
	bus := events.NewBus(32)
	metrics := &telemetry.Metrics{}
	go runRetentionLoop(ctx, store, cfg.Retention, metrics, logger)
	nmapBackend := scanner.Runner{Executable: "nmap", Scope: validator}
	scanBackend := scanner.Selector{ARP: scanner.ARPScan{Executable: "arp-scan", Scope: validator}, Nmap: nmapBackend}
	scanScheduler := scheduler.New(ctx, store, validator, scanBackend, cfg.ScanProfiles, cfg.Sensor.ID, bus, metrics)
	defer scanScheduler.Close()
	apiServer := api.New(cfg, store, scanScheduler, bus, metrics, logger)
	httpServer := &http.Server{
		Addr:              cfg.Server.ListenAddress,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.Server.ReadTimeout.Value(),
		WriteTimeout:      0, // SSE has its own heartbeat and request cancellation.
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	result := make(chan error, 1)
	go func() {
		logger.Info("Overwatch HTTPS control plane starting", "version", version.Version, "listen_address", cfg.Server.ListenAddress)
		result <- httpServer.ListenAndServeTLS(cfg.Server.TLSCertificateFile, cfg.Server.TLSPrivateKeyFile)
	}()
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve control plane: %w", err)
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownContext); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		logger.Info("Overwatch control plane stopped cleanly")
		return nil
	}
}

const localEnrichmentReloadInterval = 30 * time.Second

func runLocalEnrichmentReloadLoop(ctx context.Context, store *postgres.Store, cfg config.Enrichment, logger *slog.Logger) {
	ticker := time.NewTicker(localEnrichmentReloadInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			before := store.LocalEnrichmentGeneration()
			if err := store.ConfigureLocalEnrichmentContext(ctx, cfg); err != nil {
				logger.Error("local enrichment reload failed; retaining last-known-good generation", "generation", before, "error", err)
				continue
			}
			after := store.LocalEnrichmentGeneration()
			if after != before {
				logger.Info("activated local enrichment generation", "previous_generation", before, "generation", after)
			}
		}
	}
}

func runRetentionLoop(ctx context.Context, store *postgres.Store, policy config.Retention, metrics *telemetry.Metrics, logger *slog.Logger) {
	run := func() {
		result, err := store.RunRetention(ctx, policy, time.Now(), false)
		if err != nil {
			metrics.RetentionFailures.Add(1)
			logger.Error("retention job failed", "error", err)
			return
		}
		metrics.RetentionRuns.Add(1)
		var deleted uint64
		for _, count := range result.DeletedCounts {
			if count > 0 {
				deleted += uint64(count)
			}
		}
		metrics.RetentionDeleted.Add(deleted)
		logger.Info("retention job completed", "job_id", result.JobID, "deleted_rows", deleted)
	}
	run()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
