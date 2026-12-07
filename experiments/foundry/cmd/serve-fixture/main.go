package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/internal/export/foundrylab"
)

const (
	defaultFixturePath = "experiments/foundry/fixtures/synthetic-source-api.json"
	defaultListenAddr  = "127.0.0.1:0"
	syntheticHeader    = "X-Overwatch-Synthetic"
	syntheticWarning   = "SYNTHETIC FIXTURE ONLY; no live Overwatch data is served."
	maximumRequestURI  = 4096
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("serve-fixture", flag.ContinueOnError)
	flags.SetOutput(stderr)
	fixturePath := flags.String("fixture", defaultFixturePath, "explicit synthetic fixture file")
	listenAddress := flags.String("listen", defaultListenAddr, "numeric loopback listen address")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "serve-fixture does not accept positional arguments")
		return 2
	}
	if err := validateListenAddress(*listenAddress); err != nil {
		fmt.Fprintf(stderr, "listen address: %v\n", err)
		return 2
	}
	fixture, err := foundrylab.LoadSyntheticFixture(*fixturePath)
	if err != nil {
		fmt.Fprintf(stderr, "load synthetic fixture: %v\n", err)
		return 1
	}
	if err := serve(ctx, fixture, *listenAddress, stdout); err != nil {
		fmt.Fprintf(stderr, "serve synthetic fixture: %v\n", err)
		return 1
	}
	return 0
}

func validateListenAddress(address string) error {
	if address == "" || address != strings.TrimSpace(address) || strings.IndexByte(address, 0) >= 0 {
		return errors.New("a numeric loopback host and port are required")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("a numeric loopback host and port are required")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("only a numeric loopback address is permitted")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || strconv.FormatUint(portNumber, 10) != port {
		return errors.New("port must be a decimal number from 0 through 65535")
	}
	return nil
}

func serve(ctx context.Context, fixture *foundrylab.SyntheticFixture, listenAddress string, output io.Writer) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if fixture == nil {
		return errors.New("synthetic fixture is required")
	}
	if output == nil {
		return errors.New("output writer is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateListenAddress(listenAddress); err != nil {
		return err
	}
	listenConfig := net.ListenConfig{}
	listener, err := listenConfig.Listen(ctx, "tcp", listenAddress)
	if err != nil {
		return err
	}
	defer listener.Close()

	tcpAddress, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddress.IP == nil || !tcpAddress.IP.IsLoopback() {
		return errors.New("listener did not resolve to loopback")
	}
	baseURL := "http://" + listener.Addr().String()
	if _, err := fmt.Fprintf(output, "%s\n%s\n", baseURL, syntheticWarning); err != nil {
		return fmt.Errorf("print listener details: %w", err)
	}

	server := &http.Server{
		Handler:           newFixtureHandler(fixture),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	result := make(chan error, 1)
	go func() {
		result <- server.Serve(listener)
	}()

	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		shutdownErr := server.Shutdown(shutdownCtx)
		serveErr := <-result
		if shutdownErr != nil {
			_ = server.Close()
			return shutdownErr
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	}
}

func newFixtureHandler(fixture *foundrylab.SyntheticFixture) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		setDefensiveHeaders(response.Header())
		if !numericLoopbackRequestHost(request.Host) {
			writeError(response, request.Method, http.StatusMisdirectedRequest, "host is not permitted\n")
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			response.Header().Set("Allow", "GET, HEAD")
			writeError(response, request.Method, http.StatusMethodNotAllowed, "method not allowed\n")
			return
		}
		if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			writeError(response, request.Method, http.StatusBadRequest, "request bodies are not accepted\n")
			return
		}
		if len(request.URL.RequestURI()) > maximumRequestURI {
			writeError(response, request.Method, http.StatusRequestURITooLong, "request target is too long\n")
			return
		}

		contentType, body, found := fixtureResponse(fixture, request.URL)
		if !found {
			writeError(response, request.Method, http.StatusNotFound, "fixture route not found\n")
			return
		}
		response.Header().Set("Content-Type", contentType)
		response.Header().Set("Content-Length", strconv.Itoa(len(body)))
		response.WriteHeader(http.StatusOK)
		if request.Method == http.MethodGet {
			//nolint:gosec // The bounded loader accepts only valid JSON or declared YAML; nosniff and CSP prevent HTML interpretation.
			_, _ = response.Write(body)
		}
	})
}

func numericLoopbackRequestHost(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.IndexByte(value, 0) >= 0 {
		return false
	}
	host := value
	if parsedHost, port, err := net.SplitHostPort(value); err == nil {
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		if portErr != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != port {
			return false
		}
		host = parsedHost
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = value[1 : len(value)-1]
	} else if strings.Contains(value, ":") {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func fixtureResponse(fixture *foundrylab.SyntheticFixture, requestURL *url.URL) (string, []byte, bool) {
	if fixture == nil || requestURL == nil || requestURL.IsAbs() || requestURL.Host != "" || requestURL.User != nil || requestURL.Fragment != "" {
		return "", nil, false
	}
	if requestURL.RawQuery == "" {
		return fixture.Response(requestURL.RequestURI())
	}

	query, err := url.ParseQuery(requestURL.RawQuery)
	if err != nil || len(query) == 0 || len(query) > 2 {
		return "", nil, false
	}
	limits, ok := query["limit"]
	if !ok || len(limits) != 1 || (limits[0] != "100" && limits[0] != "200") {
		return "", nil, false
	}
	for key, values := range query {
		if (key != "limit" && key != "cursor") || len(values) != 1 || values[0] == "" {
			return "", nil, false
		}
	}
	query.Set("limit", "200")
	normalizedTarget := requestURL.EscapedPath() + "?" + query.Encode()
	return fixture.Response(normalizedTarget)
}

func setDefensiveHeaders(header http.Header) {
	header.Set(syntheticHeader, "true")
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func writeError(response http.ResponseWriter, method string, status int, message string) {
	response.Header().Set("Content-Type", "text/plain; charset=utf-8")
	response.Header().Set("Content-Length", strconv.Itoa(len(message)))
	response.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = io.WriteString(response, message)
	}
}
