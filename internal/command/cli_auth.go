package command

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"golang.org/x/term"
)

const maxAuthResponseBytes = int64(16 << 10)

func runCLIAuthLogin(ctx context.Context, environment Environment, cfg config.Config, jsonOutput bool) int {
	client, err := controlPlaneHTTPClient(cfg, 20*time.Second)
	if err != nil {
		return printAPIError(environment, err)
	}
	password, err := readSinglePassword(environment)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUsage
	}
	defer zeroBytes(password)
	instance, err := normalizedCLIInstance(cfg.Server.PublicBaseURL)
	if err != nil {
		return printAPIError(environment, err)
	}
	session, credential, err := establishCLISession(ctx, client, instance, password)
	if err != nil {
		return printAPIError(environment, err)
	}
	if !session.Enabled {
		if jsonOutput {
			writePrettyJSON(environment.Stdout, map[string]any{"enabled": false, "session_stored": false, "instance": instance})
		} else {
			fmt.Fprintln(environment.Stdout, "Operator authentication is disabled; no CLI session was stored.")
		}
		return ExitOK
	}
	path, err := cliSessionPath(instance)
	if err != nil {
		return printAPIError(environment, err)
	}
	if err := saveCLISessionCredential(path, credential); err != nil {
		_ = revokeCLISession(context.WithoutCancel(ctx), client, instance, credential)
		return printAPIError(environment, err)
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, map[string]any{"authenticated": true, "actor": session.Actor, "expires_at": credential.ExpiresAt, "instance": instance})
	} else {
		fmt.Fprintf(environment.Stdout, "CLI session established for %s until %s.\n", valueOrDash(session.Actor), credential.ExpiresAt.Local().Format(time.RFC3339))
	}
	return ExitOK
}

func runCLIAuthLogout(ctx context.Context, environment Environment, cfg config.Config, jsonOutput bool) int {
	instance, err := normalizedCLIInstance(cfg.Server.PublicBaseURL)
	if err != nil {
		return printAPIError(environment, err)
	}
	source, err := resolveCLISession(instance)
	if err != nil {
		return printAPIError(environment, err)
	}
	if source.Credential.SessionToken == "" {
		if jsonOutput {
			writePrettyJSON(environment.Stdout, map[string]any{"logged_out": true, "session_found": false, "instance": instance})
		} else {
			fmt.Fprintln(environment.Stdout, "No CLI session is stored for this Overwatch instance.")
		}
		return ExitOK
	}
	client, err := controlPlaneHTTPClient(cfg, 20*time.Second)
	if err != nil {
		return printAPIError(environment, err)
	}
	if err := revokeAndRemoveCLISession(ctx, client, instance, source); err != nil {
		// The credential remains on disk after every remote failure so the
		// operator can retry or inspect the control plane before discarding it.
		return printAPIError(environment, err)
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, map[string]any{"logged_out": true, "stored_session_removed": source.Stored, "instance": instance})
	} else if source.Stored {
		fmt.Fprintln(environment.Stdout, "CLI session revoked and removed.")
	} else {
		fmt.Fprintln(environment.Stdout, "Environment-provided CLI session revoked; clear the credential variables in the calling environment.")
	}
	return ExitOK
}

func revokeAndRemoveCLISession(ctx context.Context, client *http.Client, instance string, source cliSessionSource) error {
	if err := revokeCLISession(ctx, client, instance, source.Credential); err != nil {
		return err
	}
	if source.Stored {
		return removeCLISessionCredential(source.Path)
	}
	return nil
}

func establishCLISession(ctx context.Context, client *http.Client, instance string, password []byte) (contracts.AuthSession, cliSessionCredential, error) {
	payload, err := json.Marshal(map[string]string{"password": string(password)})
	if err != nil {
		return contracts.AuthSession{}, cliSessionCredential{}, errors.New("encode operator login")
	}
	defer zeroBytes(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(instance, "/")+"/api/v1/auth/login", bytes.NewReader(payload))
	if err != nil {
		return contracts.AuthSession{}, cliSessionCredential{}, fmt.Errorf("create operator login request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", cliSessionUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return contracts.AuthSession{}, cliSessionCredential{}, fmt.Errorf("operator login request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return contracts.AuthSession{}, cliSessionCredential{}, boundedAuthAPIError(response)
	}
	var session contracts.AuthSession
	if err := decodeBoundedAuthResponse(response.Body, &session); err != nil {
		return contracts.AuthSession{}, cliSessionCredential{}, err
	}
	if !session.Enabled {
		if !session.Authenticated {
			return contracts.AuthSession{}, cliSessionCredential{}, errors.New("operator login returned an inconsistent disabled session")
		}
		return session, cliSessionCredential{}, nil
	}
	if !session.Authenticated || session.ExpiresAt == nil || !time.Now().Before(*session.ExpiresAt) {
		return contracts.AuthSession{}, cliSessionCredential{}, errors.New("operator login did not establish a valid expiring session")
	}
	var sessionCookie *http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == auth.SessionCookieName {
			sessionCookie = cookie
			break
		}
	}
	if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != "/" {
		return contracts.AuthSession{}, cliSessionCredential{}, errors.New("operator login did not return the required protected session cookie")
	}
	credential := cliSessionCredential{Instance: instance, SessionToken: sessionCookie.Value, CSRFToken: session.CSRFToken, UserAgent: cliSessionUserAgent, ExpiresAt: session.ExpiresAt.UTC()}
	if err := validateCLISessionCredential(credential, instance); err != nil {
		return contracts.AuthSession{}, cliSessionCredential{}, err
	}
	return session, credential, nil
}

func revokeCLISession(ctx context.Context, client *http.Client, instance string, credential cliSessionCredential) error {
	ctx = context.WithValue(ctx, cliSessionContextKey{}, credential)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(instance, "/")+"/api/v1/auth/logout", strings.NewReader("{}"))
	if err != nil {
		return fmt.Errorf("create operator logout request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if err := applySessionCredential(request); err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("operator logout request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return boundedAuthAPIError(response)
	}
	limited := &io.LimitedReader{R: response.Body, N: maxAuthResponseBytes + 1}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("read operator logout response: %w", err)
	}
	if limited.N <= 0 {
		return errors.New("operator logout response exceeds its bounded limit")
	}
	return nil
}

func boundedAuthAPIError(response *http.Response) error {
	limited := &io.LimitedReader{R: response.Body, N: maxAPIErrorResponseBytes + 1}
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read authentication error response: %w", err)
	}
	if int64(len(data)) > maxAPIErrorResponseBytes {
		return apiError{Status: response.StatusCode, Body: "response error body exceeds bounded limit"}
	}
	return apiError{Status: response.StatusCode, Body: trimErrorBody(string(data))}
}

func decodeBoundedAuthResponse(reader io.Reader, destination any) error {
	limited := &io.LimitedReader{R: reader, N: maxAuthResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(destination); err != nil {
		return errors.New("operator authentication response is invalid")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || limited.N <= 0 {
		return errors.New("operator authentication response is invalid or exceeds its bounded limit")
	}
	return nil
}

func readSinglePassword(environment Environment) ([]byte, error) {
	if input, ok := environment.Stdin.(*os.File); ok && term.IsTerminal(int(input.Fd())) {
		fmt.Fprint(environment.Stderr, "Operator password: ")
		password, err := term.ReadPassword(int(input.Fd()))
		fmt.Fprintln(environment.Stderr)
		if err != nil {
			return nil, err
		}
		if len(password) == 0 || len(password) > 1024 {
			zeroBytes(password)
			return nil, errors.New("operator password must be between 1 and 1024 bytes")
		}
		return password, nil
	}
	reader := bufio.NewReader(io.LimitReader(environment.Stdin, 1026))
	password, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	password = strings.TrimRight(password, "\r\n")
	if password == "" || len(password) > 1024 {
		return nil, errors.New("secure stdin must contain one password line between 1 and 1024 bytes")
	}
	return []byte(password), nil
}
