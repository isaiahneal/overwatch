package main

import (
	"os"

	"github.com/isaiahneal/overwatch/internal/command"
)

func main() {
	args := command.WrapExecutableArgs(os.Args[1:], "sensor", "run")
	os.Exit(command.Execute(args, command.Environment{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin}))
}
