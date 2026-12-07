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
	local words="version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth experimental completion help"
	if [[ ${COMP_CWORD} -eq 2 && "${COMP_WORDS[1]}" == "experimental" ]]; then
		words="foundry"
	elif [[ ${COMP_CWORD} -eq 3 && "${COMP_WORDS[1]}" == "experimental" && "${COMP_WORDS[2]}" == "foundry" ]]; then
		words="keygen export export-fixture"
	elif [[ ${COMP_CWORD} -ge 4 && "${COMP_WORDS[1]}" == "experimental" && "${COMP_WORDS[2]}" == "foundry" ]]; then
		case "${COMP_WORDS[3]}" in
			keygen) words="--output" ;;
			export) words="--output --from --to --pseudonym-key-file --allow-partial --force --max-records --max-bytes" ;;
			export-fixture) words="--fixture --output --pseudonym-key-file --force --max-records --max-bytes" ;;
		esac
	fi
  COMPREPLY=($(compgen -W "$words" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _overwatch_complete overwatch`
	case "zsh":
		script = `#compdef overwatch
	if [[ "$words[2]" == "experimental" ]]; then
		if (( CURRENT == 3 )); then
			_values 'experimental command' foundry
		elif [[ "$words[3]" == "foundry" && CURRENT == 4 ]]; then
			_values 'Foundry Lab command' keygen export export-fixture
		elif [[ "$words[3]" == "foundry" && "$words[4]" == "keygen" ]]; then
			_arguments '--output[owner-only pseudonym key file]:key file:_files'
		elif [[ "$words[3]" == "foundry" && "$words[4]" == "export" ]]; then
			_arguments '--output[destination bundle directory]:directory:_files' '--from[required RFC3339 lower bound]:timestamp:' '--to[optional RFC3339 upper bound]:timestamp:' '--pseudonym-key-file[owner-only local key]:key file:_files' '--allow-partial[permit an explicitly partial bundle]' '--force[replace a non-empty destination]' '--max-records[hard record cap]:count:' '--max-bytes[hard byte cap]:bytes:'
		elif [[ "$words[3]" == "foundry" && "$words[4]" == "export-fixture" ]]; then
			_arguments '--fixture[explicit synthetic fixture]:fixture:_files' '--output[destination bundle directory]:directory:_files' '--pseudonym-key-file[owner-only local key]:key file:_files' '--force[replace a non-empty destination]' '--max-records[hard record cap]:count:' '--max-bytes[hard byte cap]:bytes:'
		fi
	else
		_arguments '1:command:(version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth experimental completion help)' '*::argument:->args'
	fi`
	case "fish":
		script = `complete -c overwatch -f -n '__fish_use_subcommand' -a 'version doctor config server sensor scan scans asset assets flows alerts investigation investigations suppressions dataset export migrate retention auth experimental completion help'
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and not __fish_seen_subcommand_from foundry' -a foundry
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and not __fish_seen_subcommand_from keygen export export-fixture' -a 'keygen export export-fixture'
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from keygen' -l output -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l output -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l from -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l to -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l pseudonym-key-file -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l allow-partial
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l force
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l max-records -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export' -l max-bytes -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l fixture -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l output -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l pseudonym-key-file -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l force
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l max-records -r
complete -c overwatch -f -n '__fish_seen_subcommand_from experimental; and __fish_seen_subcommand_from foundry; and __fish_seen_subcommand_from export-fixture' -l max-bytes -r`
	default:
		return usageError(environment, "usage: overwatch completion <bash|zsh|fish>")
	}
	fmt.Fprintln(environment.Stdout, script)
	return ExitOK
}
