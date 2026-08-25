package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
)

const (
	cliSessionUserAgent    = "Overwatch-CLI/1"
	maxCLISessionFileBytes = int64(4096)
)

type cliSessionCredential struct {
	Instance     string    `json:"instance"`
	SessionToken string    `json:"session_token"`
	CSRFToken    string    `json:"csrf_token"`
	UserAgent    string    `json:"user_agent"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type cliSessionContextKey struct{}

type cliSessionSource struct {
	Credential cliSessionCredential
	Path       string
	Stored     bool
}

func normalizedCLIInstance(raw string) (string, error) {
	parsed, err := config.ParseControlPlaneOrigin(raw)
	if err != nil {
		return "", fmt.Errorf("CLI session instance %w", err)
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = ""
	parsed.RawPath = ""
	return parsed.String(), nil
}

func cliSessionPath(instance string) (string, error) {
	normalized, err := normalizedCLIInstance(instance)
	if err != nil {
		return "", err
	}
	configurationDirectory, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user configuration directory: %w", err)
	}
	digest := sha256.Sum256([]byte(normalized))
	return filepath.Join(configurationDirectory, "Overwatch", "cli-sessions", hex.EncodeToString(digest[:])+".json"), nil
}

func validateCLISessionCredential(credential cliSessionCredential, expectedInstance string) error {
	normalized, err := normalizedCLIInstance(credential.Instance)
	if err != nil {
		return err
	}
	if expectedInstance != "" {
		expected, normalizeErr := normalizedCLIInstance(expectedInstance)
		if normalizeErr != nil {
			return normalizeErr
		}
		if normalized != expected {
			return errors.New("CLI session belongs to a different Overwatch instance")
		}
	}
	if _, err := auth.ParseOpaqueToken(credential.SessionToken); err != nil {
		return errors.New("CLI session token is malformed")
	}
	if _, err := auth.ParseOpaqueToken(credential.CSRFToken); err != nil {
		return errors.New("CLI session verification token is malformed")
	}
	if credential.UserAgent != cliSessionUserAgent {
		return errors.New("CLI session client identity is unsupported")
	}
	if credential.ExpiresAt.IsZero() {
		return errors.New("CLI session has no expiration")
	}
	return nil
}

func saveCLISessionCredential(path string, credential cliSessionCredential) error {
	if err := validateCLISessionCredential(credential, credential.Instance); err != nil {
		return err
	}
	// #nosec G117 -- the credential is intentionally serialized only into the
	// atomic, owner-only file protected below; it is never logged or returned.
	encoded, err := json.Marshal(credential)
	if err != nil {
		return fmt.Errorf("encode CLI session: %w", err)
	}
	if int64(len(encoded)) > maxCLISessionFileBytes {
		return errors.New("encoded CLI session exceeds its bounded file limit")
	}
	directory := filepath.Dir(filepath.Clean(path))
	managedParent := filepath.Dir(directory)
	if filepath.Base(managedParent) != "Overwatch" || filepath.Base(directory) != "cli-sessions" {
		return errors.New("CLI session file is outside the managed Overwatch credential directory")
	}
	managedDirectories := []string{managedParent, directory}
	for _, candidate := range managedDirectories {
		directoryInfo, statErr := os.Lstat(candidate)
		if statErr == nil && (!directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0) {
			return errors.New("CLI session directory or its managed parent is not a real directory")
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect CLI session directory: %w", statErr)
		}
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create CLI session directory: %w", err)
	}
	// The OS configuration directory is the trust anchor. Refuse symlinks in
	// both levels managed by Overwatch (Overwatch/cli-sessions) before any
	// credential bytes are written.
	for _, candidate := range managedDirectories {
		directoryInfo, statErr := os.Lstat(candidate)
		if statErr != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("CLI session directory or its managed parent is not a real directory")
		}
	}
	for _, candidate := range managedDirectories {
		// #nosec G302 -- directories require the owner execute bit; 0700 is the
		// directory equivalent of an owner-only 0600 credential file.
		if err := os.Chmod(candidate, 0o700); err != nil {
			return fmt.Errorf("protect CLI session directory: %w", err)
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return errors.New("refusing to replace an unsafe CLI session file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect existing CLI session: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".overwatch-cli-session-*")
	if err != nil {
		return fmt.Errorf("create temporary CLI session: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary CLI session: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary CLI session: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary CLI session: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary CLI session: %w", err)
	}
	if err := os.Rename(temporaryPath, filepath.Clean(path)); err != nil {
		return fmt.Errorf("install CLI session: %w", err)
	}
	if err := syncDirectory(directory); err != nil {
		return fmt.Errorf("sync CLI session directory: %w", err)
	}
	return nil
}

func loadCLISessionCredential(path, instance string) (cliSessionCredential, bool, error) {
	info, err := os.Lstat(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return cliSessionCredential{}, false, nil
	}
	if err != nil {
		return cliSessionCredential{}, false, fmt.Errorf("inspect CLI session: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxCLISessionFileBytes {
		return cliSessionCredential{}, false, errors.New("CLI session file is not a bounded owner-only regular file")
	}
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return cliSessionCredential{}, false, fmt.Errorf("open CLI session: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return cliSessionCredential{}, false, errors.New("CLI session file changed while it was being opened")
	}
	limited := &io.LimitedReader{R: file, N: maxCLISessionFileBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var credential cliSessionCredential
	if err := decoder.Decode(&credential); err != nil {
		return cliSessionCredential{}, false, errors.New("CLI session file is invalid")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || limited.N <= 0 {
		return cliSessionCredential{}, false, errors.New("CLI session file is invalid or exceeds its bounded limit")
	}
	if err := validateCLISessionCredential(credential, instance); err != nil {
		return cliSessionCredential{}, false, err
	}
	return credential, true, nil
}

func removeCLISessionCredential(path string) error {
	info, err := os.Lstat(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect CLI session before removal: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("refusing to remove an unsafe CLI session file")
	}
	if err := os.Remove(filepath.Clean(path)); err != nil {
		return fmt.Errorf("remove CLI session: %w", err)
	}
	if err := syncDirectory(filepath.Dir(filepath.Clean(path))); err != nil {
		return fmt.Errorf("sync CLI session removal: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func environmentCLISessionCredential() (cliSessionCredential, bool, error) {
	token, tokenSet := os.LookupEnv("OVERWATCH_SESSION_TOKEN")
	userAgent, userAgentSet := os.LookupEnv("OVERWATCH_SESSION_USER_AGENT")
	csrf, csrfSet := os.LookupEnv("OVERWATCH_CSRF_TOKEN")
	if !tokenSet || token == "" {
		if (userAgentSet && strings.TrimSpace(userAgent) != "") || (csrfSet && csrf != "") {
			return cliSessionCredential{}, false, errors.New("OVERWATCH_SESSION_TOKEN is required when overriding CLI session credentials")
		}
		return cliSessionCredential{}, false, nil
	}
	userAgent = strings.TrimSpace(userAgent)
	if userAgent == "" {
		return cliSessionCredential{}, false, errors.New("OVERWATCH_SESSION_USER_AGENT is required with OVERWATCH_SESSION_TOKEN because operator sessions are client-bound")
	}
	return cliSessionCredential{SessionToken: token, CSRFToken: csrf, UserAgent: userAgent}, true, nil
}

func resolveCLISession(instance string) (cliSessionSource, error) {
	if credential, ok, err := environmentCLISessionCredential(); err != nil || ok {
		return cliSessionSource{Credential: credential}, err
	}
	path, err := cliSessionPath(instance)
	if err != nil {
		return cliSessionSource{}, err
	}
	credential, ok, err := loadCLISessionCredential(path, instance)
	if err != nil {
		return cliSessionSource{}, err
	}
	if !ok {
		return cliSessionSource{}, nil
	}
	return cliSessionSource{Credential: credential, Path: path, Stored: true}, nil
}

func withCLISession(ctx context.Context, instance string) (context.Context, error) {
	source, err := resolveCLISession(instance)
	if err != nil {
		return nil, err
	}
	if !source.Credential.ExpiresAt.IsZero() && !time.Now().Before(source.Credential.ExpiresAt) {
		return nil, errors.New("CLI session expired; run 'overwatch auth login'")
	}
	return context.WithValue(ctx, cliSessionContextKey{}, source.Credential), nil
}

func applySessionCredential(request *http.Request) error {
	credential, _ := request.Context().Value(cliSessionContextKey{}).(cliSessionCredential)
	if credential.SessionToken == "" {
		var ok bool
		var err error
		credential, ok, err = environmentCLISessionCredential()
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}
	if strings.TrimSpace(credential.UserAgent) == "" {
		return errors.New("operator session has no bound client identity")
	}
	if credential.Instance != "" {
		instance, err := url.Parse(credential.Instance)
		if err != nil || !strings.EqualFold(instance.Scheme, request.URL.Scheme) || !strings.EqualFold(instance.Host, request.URL.Host) {
			return errors.New("refusing to send an operator session to a different control-plane origin")
		}
	}
	unsafeMethod := request.Method != http.MethodGet && request.Method != http.MethodHead && request.Method != http.MethodOptions
	if unsafeMethod && credential.CSRFToken == "" {
		return errors.New("operator mutation requires a CSRF credential; run 'overwatch auth login'")
	}
	// #nosec G124 -- this cookie object is an outbound request credential, not a Set-Cookie response.
	request.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: credential.SessionToken})
	request.Header.Set("User-Agent", credential.UserAgent)
	if unsafeMethod {
		request.Header.Set("X-CSRF-Token", credential.CSRFToken)
	}
	return nil
}
