package command

import (
	"bytes"
	"strings"
	"testing"
)

func TestProductionCLIExcludesFixtureLoader(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	environment := Environment{Stdout: &stdout, Stderr: &stderr}
	if status := Execute([]string{"help"}, environment); status != ExitOK {
		t.Fatalf("help status=%d", status)
	}
	for _, forbidden := range []string{"demo", "fake", "dummy"} {
		if strings.Contains(strings.ToLower(stdout.String()), forbidden) {
			t.Fatalf("production help contains forbidden term %q", forbidden)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if status := Execute([]string{"demo"}, environment); status != ExitUsage {
		t.Fatalf("removed fixture command status=%d want=%d", status, ExitUsage)
	}
}
