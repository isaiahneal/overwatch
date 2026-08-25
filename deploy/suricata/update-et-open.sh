#!/bin/sh
set -eu

# This is an explicit operator action. Overwatch never invokes rule downloads
# from server or sensor startup.
overwatch_suricata_script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
overwatch_suricata_update=${SURICATA_UPDATE_BIN:-suricata-update}
overwatch_suricata_data_dir=${SURICATA_UPDATE_DATA_DIR:-/var/lib/suricata}
overwatch_suricata_output_dir=${SURICATA_RULE_OUTPUT_DIR:-/var/lib/suricata/rules}
overwatch_suricata_disable_conf=${SURICATA_DISABLE_CONF:-${overwatch_suricata_script_dir}/et-open-disable.conf}

case "$overwatch_suricata_data_dir" in
    /*) ;;
    *) echo "SURICATA_UPDATE_DATA_DIR must be an absolute path" >&2; exit 2 ;;
esac
case "$overwatch_suricata_output_dir" in
    /*) ;;
    *) echo "SURICATA_RULE_OUTPUT_DIR must be an absolute path" >&2; exit 2 ;;
esac

command -v "$overwatch_suricata_update" >/dev/null 2>&1 || {
    echo "suricata-update is required" >&2
    exit 127
}
test -r "$overwatch_suricata_disable_conf" || {
    echo "ET Open disable profile is not readable: $overwatch_suricata_disable_conf" >&2
    exit 2
}

install -d -m 0750 "$overwatch_suricata_data_dir" "$overwatch_suricata_output_dir"
"$overwatch_suricata_update" --data-dir "$overwatch_suricata_data_dir" update-sources
"$overwatch_suricata_update" --data-dir "$overwatch_suricata_data_dir" enable-source et/open
"$overwatch_suricata_update" \
    --data-dir "$overwatch_suricata_data_dir" \
    --output "$overwatch_suricata_output_dir" \
    --disable-conf "$overwatch_suricata_disable_conf" \
    --no-reload

echo "ET Open profile updated in $overwatch_suricata_output_dir"
echo "Review the generated rules, run Suricata configuration validation, then reload rules explicitly."
