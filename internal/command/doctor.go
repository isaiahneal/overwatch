package command

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/internal/scanner"
	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func runDoctor(parent context.Context, environment Environment, cfg config.Config, jsonOutput bool) int {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	report := doctorReport{OK: true}
	add := func(name, status, detail string) {
		report.Checks = append(report.Checks, doctorCheck{Name: name, Status: status, Detail: detail})
		if status == "fail" {
			report.OK = false
		}
	}
	add("platform", "pass", runtime.GOOS+"/"+runtime.GOARCH)
	add("configuration", "pass", "version 1; secrets redacted")
	capability := capture.Capabilities()
	status := "warn"
	if capability.Available {
		status = "pass"
	}
	add("capture", status, fmt.Sprintf("backend=%s interfaces=%d; %s", capability.Backend, len(capability.Interfaces), capability.Diagnostic))
	interfaceDiagnostic := capture.DiagnoseInterface(cfg.Capture.Interface)
	interfaceStatus := "warn"
	switch interfaceDiagnostic.PermissionState {
	case "missing", "denied", "open-failed":
		interfaceStatus = "fail"
	case "verified":
		interfaceStatus = "pass"
	}
	add("capture_interface", interfaceStatus, interfaceDiagnostic.Diagnostic)
	coverageExpected, coverageBlindSpots := networkCoverageSemantics(cfg.Sensor.CoverageMode)
	add("sensor_coverage", "warn", fmt.Sprintf("mode=%s expected=%s blind_spots=%s", cfg.Sensor.CoverageMode, strings.Join(coverageExpected, "; "), strings.Join(coverageBlindSpots, "; ")))
	validator, _ := discovery.NewScopeValidator(cfg.AuthorizedScopes, 4096)
	nmapRunner := scanner.Runner{Executable: "nmap", Scope: validator}
	if nmapVersion, err := nmapRunner.Version(ctx); err != nil {
		add("nmap", "warn", err.Error())
	} else {
		add("nmap", "pass", nmapVersion)
	}
	if store, err := postgres.Open(ctx, cfg.Database); err != nil {
		add("database", "fail", err.Error())
	} else {
		var databaseVersion string
		var databaseTime time.Time
		if err := store.Pool().QueryRow(ctx, `SELECT current_setting('server_version'), now()`).Scan(&databaseVersion, &databaseTime); err != nil {
			add("database", "fail", err.Error())
		} else {
			add("database", "pass", "PostgreSQL "+databaseVersion+" connected")
			skew := time.Since(databaseTime).Abs()
			skewStatus := "pass"
			if skew > 2*time.Second {
				skewStatus = "warn"
			}
			add("clock_skew", skewStatus, fmt.Sprintf("database differs by %s", skew.Round(time.Millisecond)))
		}
		if migrationStatus, err := postgres.Status(ctx, store.Pool()); err != nil {
			add("migrations", "fail", err.Error())
		} else if len(migrationStatus.Pending) > 0 {
			add("migrations", "warn", fmt.Sprintf("%d pending", len(migrationStatus.Pending)))
		} else {
			add("migrations", "pass", fmt.Sprintf("current=%d", migrationStatus.Current))
		}
		store.Close()
	}
	transportCheck := doctorSensorTransport(ctx, cfg)
	add(transportCheck.Name, transportCheck.Status, transportCheck.Detail)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.ListenAddress)
	if err != nil {
		add("control_plane_port", "warn", "address is already in use; this is expected if Overwatch is running")
	} else {
		_ = listener.Close()
		add("control_plane_port", "pass", "available at "+cfg.Server.ListenAddress)
	}
	if stats, err := spool.Inspect(cfg.Sensor.SpoolDirectory, cfg.Sensor.SpoolMaxBytes); err != nil {
		add("spool", "fail", err.Error())
	} else {
		add("spool", "pass", fmt.Sprintf("events=%d bytes=%d/%d quarantined=%d", stats.Events, stats.Bytes, stats.MaxBytes, stats.Quarantined))
	}
	var filesystem syscall.Statfs_t
	if err := syscall.Statfs(".", &filesystem); err != nil {
		add("disk", "warn", err.Error())
	} else if available, ok := filesystemAvailableBytes(filesystem.Bavail, int64(filesystem.Bsize)); !ok {
		add("disk", "warn", "filesystem reported an invalid available byte capacity")
	} else {
		diskStatus := "pass"
		if cfg.Sensor.SpoolMaxBytes > 0 && available < uint64(cfg.Sensor.SpoolMaxBytes)*2 {
			diskStatus = "warn"
		}
		add("disk", diskStatus, fmt.Sprintf("%d MiB available", available>>20))
	}
	if hostname, err := os.Hostname(); err == nil {
		add("host", "pass", hostname)
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, report)
	} else {
		for _, check := range report.Checks {
			fmt.Fprintf(environment.Stdout, "%-7s %-20s %s\n", check.Status, check.Name, check.Detail)
		}
	}
	if !report.OK {
		return ExitUnavailable
	}
	return ExitOK
}

func filesystemAvailableBytes(blocks uint64, blockSize int64) (uint64, bool) {
	if blockSize <= 0 {
		return 0, false
	}
	unsignedBlockSize := uint64(blockSize)
	if blocks > ^uint64(0)/unsignedBlockSize {
		return 0, false
	}
	return blocks * unsignedBlockSize, true
}

func doctorSensorTransport(ctx context.Context, cfg config.Config) doctorCheck {
	healthContext, healthCancel := context.WithTimeout(ctx, time.Second)
	defer healthCancel()
	client, err := controlPlaneHTTPClient(cfg, time.Second)
	if err != nil {
		return doctorCheck{Name: "sensor_transport", Status: "warn", Detail: "configured TLS trust unavailable: " + err.Error()}
	}
	healthRequest, err := http.NewRequestWithContext(healthContext, http.MethodGet, strings.TrimRight(cfg.Sensor.ControlPlaneURL, "/")+"/healthz", nil)
	if err != nil {
		return doctorCheck{Name: "sensor_transport", Status: "warn", Detail: "invalid control-plane health URL: " + err.Error()}
	}
	response, err := client.Do(healthRequest)
	if err != nil {
		return doctorCheck{Name: "sensor_transport", Status: "warn", Detail: "control plane is not reachable with the configured TLS certificate; expected when it is stopped"}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusOK {
		return doctorCheck{Name: "sensor_transport", Status: "pass", Detail: "control plane health endpoint reachable with configured TLS trust"}
	}
	return doctorCheck{Name: "sensor_transport", Status: "warn", Detail: response.Status}
}
