//go:build !darwin && !linux

package scanner

import (
	"os/exec"
	"time"
)

func prepareCommand(command *exec.Cmd) {
	command.WaitDelay = 2 * time.Second
}
