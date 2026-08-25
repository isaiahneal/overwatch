package command

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func runAPICommand(ctx context.Context, environment Environment, cfg config.Config, command string, args []string, jsonOutput bool) int {
	client, err := controlPlaneHTTPClient(cfg, 20*time.Second)
	if err != nil {
		return printAPIError(environment, err)
	}
	ctx = context.WithValue(ctx, controlPlaneHTTPClientKey{}, client)
	baseURL := strings.TrimRight(cfg.Server.PublicBaseURL, "/")
	switch command {
	case "assets":
		if len(args) == 1 && args[0] == "list" {
			var page contracts.Page[contracts.Asset]
			if err := apiJSON(ctx, http.MethodGet, baseURL+"/api/v1/assets?limit=100", nil, &page); err != nil {
				return printAPIError(environment, err)
			}
			if jsonOutput {
				writePrettyJSON(environment.Stdout, page)
			} else {
				printAssets(environment.Stdout, page.Items)
			}
			return ExitOK
		}
		if len(args) == 2 && args[0] == "show" {
			var asset contracts.Asset
			if err := apiJSON(ctx, http.MethodGet, baseURL+"/api/v1/assets/"+url.PathEscape(args[1]), nil, &asset); err != nil {
				return printAPIError(environment, err)
			}
			writePrettyJSON(environment.Stdout, asset)
			return ExitOK
		}
		if len(args) >= 3 && args[0] == "merge" {
			flags := flag.NewFlagSet("assets merge", flag.ContinueOnError)
			flags.SetOutput(environment.Stderr)
			reason := flags.String("reason", "", "required operator reason recorded in the audit log")
			if err := flags.Parse(args[3:]); err != nil || *reason == "" {
				return usageError(environment, "usage: overwatch assets merge SOURCE_ID TARGET_ID --reason TEXT")
			}
			var action contracts.IdentityAction
			body := map[string]string{"target_id": args[2], "actor": "local-operator", "reason": *reason}
			if err := apiJSON(ctx, http.MethodPost, baseURL+"/api/v1/assets/"+url.PathEscape(args[1])+"/merge", body, &action); err != nil {
				return printAPIError(environment, err)
			}
			writePrettyJSON(environment.Stdout, action)
			return ExitOK
		}
		if len(args) >= 2 && args[0] == "split" {
			flags := flag.NewFlagSet("assets split", flag.ContinueOnError)
			flags.SetOutput(environment.Stderr)
			reason := flags.String("reason", "", "required operator reason recorded in the audit log")
			if err := flags.Parse(args[2:]); err != nil || *reason == "" {
				return usageError(environment, "usage: overwatch assets split SOURCE_ID --reason TEXT")
			}
			var action contracts.IdentityAction
			body := map[string]string{"actor": "local-operator", "reason": *reason}
			if err := apiJSON(ctx, http.MethodPost, baseURL+"/api/v1/assets/"+url.PathEscape(args[1])+"/split", body, &action); err != nil {
				return printAPIError(environment, err)
			}
			writePrettyJSON(environment.Stdout, action)
			return ExitOK
		}
		return usageError(environment, "usage: overwatch assets <list|show ID|merge SOURCE_ID TARGET_ID --reason TEXT|split SOURCE_ID --reason TEXT>")
	case "flows":
		if len(args) != 1 || args[0] != "list" {
			return usageError(environment, "usage: overwatch flows list")
		}
		var page contracts.Page[contracts.Flow]
		if err := apiJSON(ctx, http.MethodGet, baseURL+"/api/v1/flows?limit=100", nil, &page); err != nil {
			return printAPIError(environment, err)
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, page)
		} else {
			printFlows(environment.Stdout, page.Items)
		}
		return ExitOK
	case "alerts":
		return runAlertsAPI(ctx, environment, baseURL, args, jsonOutput)
	case "scan", "scans":
		return runScansAPI(ctx, environment, baseURL, args, jsonOutput)
	case "export":
		return runExport(ctx, environment, baseURL, args)
	default:
		return ExitUsage
	}
}

func runAlertsAPI(ctx context.Context, environment Environment, baseURL string, args []string, jsonOutput bool) int {
	if len(args) == 1 && args[0] == "list" {
		var page contracts.Page[contracts.Alert]
		if err := apiJSON(ctx, http.MethodGet, baseURL+"/api/v1/alerts?limit=100", nil, &page); err != nil {
			return printAPIError(environment, err)
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, page)
		} else {
			writer := tabwriter.NewWriter(environment.Stdout, 2, 4, 2, ' ', 0)
			fmt.Fprintln(writer, "SEVERITY\tSTATUS\tTITLE\tASSET\tLAST SEEN\tID")
			for _, alert := range page.Items {
				fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", alert.Severity, alert.Status, alert.Title, valueOrDash(alert.AssetID), alert.LastOccurrence.Local().Format("Jan 02 15:04"), alert.ID)
			}
			_ = writer.Flush()
		}
		return ExitOK
	}
	if len(args) == 1 && args[0] == "tail" {
		return tailEvents(ctx, environment, baseURL)
	}
	actions := map[string]string{"acknowledge": "acknowledge", "resolve": "resolve", "suppress": "suppress"}
	if len(args) == 2 && actions[args[0]] != "" {
		body := map[string]string{"actor": "local-operator", "reason": "Changed from Overwatch CLI"}
		var alert contracts.Alert
		if err := apiJSON(ctx, http.MethodPost, fmt.Sprintf("%s/api/v1/alerts/%s/%s", baseURL, url.PathEscape(args[1]), actions[args[0]]), body, &alert); err != nil {
			return printAPIError(environment, err)
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, alert)
		} else {
			fmt.Fprintf(environment.Stdout, "%s: %s is now %s.\n", alert.ID, alert.Title, alert.Status)
		}
		return ExitOK
	}
	return usageError(environment, "usage: overwatch alerts <list|tail|acknowledge ID|resolve ID|suppress ID>")
}

func runScansAPI(ctx context.Context, environment Environment, baseURL string, args []string, jsonOutput bool) int {
	if len(args) == 1 && args[0] == "list" {
		var page contracts.Page[contracts.ScanRun]
		if err := apiJSON(ctx, http.MethodGet, baseURL+"/api/v1/scans?limit=100", nil, &page); err != nil {
			return printAPIError(environment, err)
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, page)
		} else {
			writer := tabwriter.NewWriter(environment.Stdout, 2, 4, 2, ' ', 0)
			fmt.Fprintln(writer, "STATUS\tPROFILE\tSCOPE\tTARGETS\tFOUND\tSTARTED\tID")
			for _, scan := range page.Items {
				fmt.Fprintf(writer, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", scan.Status, scan.Profile, scan.AuthorizedScope, scan.TargetCount, scan.Discovered, scan.StartedAt.Local().Format("Jan 02 15:04"), scan.ID)
			}
			_ = writer.Flush()
		}
		return ExitOK
	}
	if len(args) == 2 && args[0] == "cancel" {
		var response map[string]string
		if err := apiJSON(ctx, http.MethodPost, baseURL+"/api/v1/scans/"+url.PathEscape(args[1])+"/cancel", map[string]any{}, &response); err != nil {
			return printAPIError(environment, err)
		}
		fmt.Fprintln(environment.Stdout, "Scan cancellation requested.")
		return ExitOK
	}
	if len(args) >= 2 && args[0] == "run" {
		flags := flag.NewFlagSet("scan run", flag.ContinueOnError)
		flags.SetOutput(environment.Stderr)
		profile := flags.String("profile", "routine", "safe configured scan profile")
		if err := flags.Parse(args[2:]); err != nil {
			return ExitUsage
		}
		request := map[string]string{"cidr": args[1], "profile": *profile}
		var scan contracts.ScanRun
		if err := apiJSON(ctx, http.MethodPost, baseURL+"/api/v1/scans", request, &scan); err != nil {
			return printAPIError(environment, err)
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, scan)
		} else {
			fmt.Fprintf(environment.Stdout, "Scan queued: %s (%d validated targets, %d bounded batches)\n", scan.ID, scan.TargetCount, scan.BatchCount)
		}
		return ExitOK
	}
	return usageError(environment, "usage: overwatch scan <run CIDR [--profile routine]|list|cancel ID>")
}

func runExport(ctx context.Context, environment Environment, baseURL string, args []string) int {
	if len(args) != 1 || (args[0] != "assets" && args[0] != "flows") {
		return usageError(environment, "usage: overwatch export <assets|flows>")
	}
	writer := csv.NewWriter(environment.Stdout)
	if args[0] == "assets" {
		_ = writer.Write([]string{"id", "name", "type", "vendor", "confidence", "first_seen", "last_seen", "macs", "ips", "hostnames", "tags"})
		cursor := ""
		for {
			var page contracts.Page[contracts.Asset]
			endpoint := baseURL + "/api/v1/assets?limit=200&cursor=" + url.QueryEscape(cursor)
			if err := apiJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
				return printAPIError(environment, err)
			}
			for _, asset := range page.Items {
				_ = writer.Write([]string{asset.ID, asset.DisplayName, asset.DeviceType, asset.Vendor, strconv.FormatFloat(asset.IdentityConfidence, 'f', 2, 64), asset.FirstSeen.Format(time.RFC3339), asset.LastSeen.Format(time.RFC3339), strings.Join(asset.MACs, ";"), strings.Join(asset.IPs, ";"), strings.Join(asset.Hostnames, ";"), strings.Join(asset.Tags, ";")})
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
	} else {
		_ = writer.Write([]string{"id", "sensor_id", "protocol", "source", "destination", "packets_forward", "packets_reverse", "bytes_forward", "bytes_reverse", "first_seen", "last_seen"})
		cursor := ""
		for {
			var page contracts.Page[contracts.Flow]
			endpoint := baseURL + "/api/v1/flows?limit=200&cursor=" + url.QueryEscape(cursor)
			if err := apiJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
				return printAPIError(environment, err)
			}
			for _, flow := range page.Items {
				_ = writer.Write([]string{flow.ID, flow.SensorID, flow.Protocol, fmt.Sprintf("%s:%d", flow.SourceIP, flow.SourcePort), fmt.Sprintf("%s:%d", flow.DestinationIP, flow.DestinationPort), strconv.FormatUint(flow.PacketsForward, 10), strconv.FormatUint(flow.PacketsReverse, 10), strconv.FormatUint(flow.BytesForward, 10), strconv.FormatUint(flow.BytesReverse, 10), flow.FirstSeen.Format(time.RFC3339), flow.LastSeen.Format(time.RFC3339)})
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	return ExitOK
}

type apiError struct {
	Status int
	Body   string
}

func (err apiError) Error() string {
	return fmt.Sprintf("API returned HTTP %d: %s", err.Status, err.Body)
}

func apiJSON(ctx context.Context, method, endpoint string, requestBody, responseBody any) error {
	var body io.Reader
	if requestBody != nil {
		encoded, err := json.Marshal(requestBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	if requestBody != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	client := httpClientFromContext(ctx)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return apiError{Status: response.StatusCode, Body: trimErrorBody(string(data))}
	}
	if responseBody != nil && len(data) > 0 {
		if err := json.Unmarshal(data, responseBody); err != nil {
			return fmt.Errorf("decode API response: %w", err)
		}
	}
	return nil
}

func printAPIError(environment Environment, err error) int {
	fmt.Fprintln(environment.Stderr, err)
	var responseError apiError
	if errors.As(err, &responseError) {
		switch responseError.Status {
		case http.StatusNotFound:
			return ExitNotFound
		case http.StatusUnauthorized, http.StatusForbidden:
			return ExitUnauthorized
		}
	}
	return ExitUnavailable
}

func printAssets(output io.Writer, assets []contracts.Asset) {
	writer := tabwriter.NewWriter(output, 2, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "NAME\tTYPE\tCONFIDENCE\tIP ADDRESSES\tLAST SEEN\tID")
	for _, asset := range assets {
		fmt.Fprintf(writer, "%s\t%s\t%.0f%%\t%s\t%s\t%s\n", asset.DisplayName, asset.DeviceType, asset.IdentityConfidence*100, strings.Join(asset.IPs, ", "), asset.LastSeen.Local().Format("Jan 02 15:04"), asset.ID)
	}
	_ = writer.Flush()
}

func printFlows(output io.Writer, flows []contracts.Flow) {
	writer := tabwriter.NewWriter(output, 2, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "PROTOCOL\tSOURCE\tDESTINATION\tPACKETS\tBYTES\tLAST SEEN")
	for _, flow := range flows {
		fmt.Fprintf(writer, "%s\t%s:%d\t%s:%d\t%d\t%d\t%s\n", flow.Protocol, flow.SourceIP, flow.SourcePort, flow.DestinationIP, flow.DestinationPort, flow.PacketsForward+flow.PacketsReverse, flow.BytesForward+flow.BytesReverse, flow.LastSeen.Local().Format("Jan 02 15:04"))
	}
	_ = writer.Flush()
}

func tailEvents(parent context.Context, environment Environment, baseURL string) int {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/events/stream", nil)
	client := *httpClientFromContext(ctx)
	client.Timeout = 0
	response, err := client.Do(request)
	if err != nil {
		return printAPIError(environment, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return printAPIError(environment, apiError{Status: response.StatusCode, Body: string(data)})
	}
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			fmt.Fprintln(environment.Stdout, strings.TrimPrefix(line, "data: "))
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	return ExitOK
}

func valueOrDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

type controlPlaneHTTPClientKey struct{}

func httpClientFromContext(ctx context.Context) *http.Client {
	if client, ok := ctx.Value(controlPlaneHTTPClientKey{}).(*http.Client); ok && client != nil {
		return client
	}
	return &http.Client{Timeout: 20 * time.Second}
}
