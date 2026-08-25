//go:build e2e

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/isaiahneal/overwatch/internal/command"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/testconsole"
)

func main() {
	configPath := os.Getenv("OVERWATCH_CONFIG")
	if configPath == "" {
		if _, err := os.Stat("overwatch.yaml"); err == nil {
			configPath = "overwatch.yaml"
		}
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration:", err)
		os.Exit(command.ExitUsage)
	}
	if err := testconsole.Prepare(context.Background(), cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(command.ExitUnavailable)
	}
	args := make([]string, 0, 4)
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	args = append(args, "server", "run")
	os.Exit(command.Execute(args, command.Environment{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin}))
}
