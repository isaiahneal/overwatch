package command

import "strings"

// WrapExecutableArgs moves the CLI's global flags before a fixed subcommand so
// dedicated server/sensor binaries preserve the same configuration semantics.
func WrapExecutableArgs(raw []string, fixed ...string) []string {
	global := make([]string, 0, 3)
	child := make([]string, 0, len(raw))
	for index := 0; index < len(raw); index++ {
		argument := raw[index]
		switch {
		case argument == "--json" || argument == "-json":
			global = append(global, argument)
		case argument == "--config" || argument == "-config":
			global = append(global, argument)
			if index+1 < len(raw) {
				index++
				global = append(global, raw[index])
			}
		case strings.HasPrefix(argument, "--config=") || strings.HasPrefix(argument, "-config="):
			global = append(global, argument)
		default:
			child = append(child, argument)
		}
	}
	result := append([]string{}, global...)
	result = append(result, fixed...)
	return append(result, child...)
}
