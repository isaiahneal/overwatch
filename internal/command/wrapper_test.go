package command

import (
	"reflect"
	"testing"
)

func TestWrapExecutableArgs(t *testing.T) {
	got := WrapExecutableArgs([]string{"--interface", "en0", "--config", "/tmp/overwatch.yaml", "--json"}, "sensor", "run")
	want := []string{"--config", "/tmp/overwatch.yaml", "--json", "sensor", "run", "--interface", "en0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v want=%v", got, want)
	}
}
