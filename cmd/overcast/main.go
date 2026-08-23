package main

import (
	"os"

	"github.com/isaiahneal/overcast/internal/command"
)

func main() {
	os.Exit(command.Execute(os.Args[1:], command.Environment{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin}))
}
