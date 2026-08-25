package command

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"golang.org/x/term"
)

func runAuthCommand(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) != 1 {
		return usageError(environment, "usage: overwatch auth <login|logout|status|set-password|revoke-sessions>")
	}
	switch args[0] {
	case "login":
		return runCLIAuthLogin(ctx, environment, cfg, jsonOutput)
	case "logout":
		return runCLIAuthLogout(ctx, environment, cfg, jsonOutput)
	case "status", "set-password", "revoke-sessions":
	default:
		return usageError(environment, "usage: overwatch auth <login|logout|status|set-password|revoke-sessions>")
	}
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	defer store.Close()
	if err := requireCurrentSchema(ctx, store.Pool()); err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	switch args[0] {
	case "status":
		initialized, sessions, err := store.OperatorAuthStatus(ctx)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		result := map[string]any{"enabled": cfg.Authentication.OperatorEnabled, "initialized": initialized, "active_sessions": sessions, "safe_bind": cfg.Server.ListenAddress}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, result)
		} else {
			fmt.Fprintf(environment.Stdout, "Operator authentication: enabled=%v initialized=%v active_sessions=%d\nListen address: %s\n", cfg.Authentication.OperatorEnabled, initialized, sessions, cfg.Server.ListenAddress)
		}
		return ExitOK
	case "set-password":
		password, confirm, err := readPasswordPair(environment)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUsage
		}
		defer zeroBytes(password)
		defer zeroBytes(confirm)
		if !bytes.Equal(password, confirm) {
			fmt.Fprintln(environment.Stderr, "passwords do not match")
			return ExitUsage
		}
		hash, err := auth.HashPassword(password)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUsage
		}
		if err := store.SetOperatorCredential(ctx, hash, "operator"); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintln(environment.Stdout, "Operator password updated. Existing sessions were revoked.")
		return ExitOK
	case "revoke-sessions":
		count, err := store.RevokeAllOperatorSessions(ctx, "operator")
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, map[string]any{"revoked_sessions": count})
		} else {
			fmt.Fprintf(environment.Stdout, "Revoked %d operator session(s).\n", count)
		}
		return ExitOK
	}
	return ExitUsage
}

func readPasswordPair(environment Environment) ([]byte, []byte, error) {
	if input, ok := environment.Stdin.(*os.File); ok && term.IsTerminal(int(input.Fd())) {
		fmt.Fprint(environment.Stderr, "New operator password: ")
		password, err := term.ReadPassword(int(input.Fd()))
		fmt.Fprintln(environment.Stderr)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprint(environment.Stderr, "Confirm operator password: ")
		confirm, err := term.ReadPassword(int(input.Fd()))
		fmt.Fprintln(environment.Stderr)
		return password, confirm, err
	}
	reader := bufio.NewReader(io.LimitReader(environment.Stdin, 4098))
	password, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	confirm, confirmErr := reader.ReadString('\n')
	if confirmErr != nil && !errors.Is(confirmErr, io.EOF) {
		return nil, nil, confirmErr
	}
	password = strings.TrimRight(password, "\r\n")
	confirm = strings.TrimRight(confirm, "\r\n")
	if password == "" || confirm == "" {
		return nil, nil, errors.New("secure stdin must contain the password and confirmation on separate lines")
	}
	return []byte(password), []byte(confirm), nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
