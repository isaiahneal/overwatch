package command

import "fmt"

func runCompletion(environment Environment, args []string) int {
	if len(args) != 1 {
		return usageError(environment, "usage: overwatch completion <bash|zsh|fish>")
	}
	var script string
	switch args[0] {
	case "bash":
		script = `# bash completion for Overwatch
_overwatch_complete() {
	  local commands="version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth completion help"
  COMPREPLY=($(compgen -W "$commands" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _overwatch_complete overwatch`
	case "zsh":
		script = `#compdef overwatch
	_arguments '1:command:(version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth completion help)' '*::argument:->args'`
	case "fish":
		script = `complete -c overwatch -f -n '__fish_use_subcommand' -a 'version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth completion help'`
	default:
		return usageError(environment, "usage: overwatch completion <bash|zsh|fish>")
	}
	fmt.Fprintln(environment.Stdout, script)
	return ExitOK
}
