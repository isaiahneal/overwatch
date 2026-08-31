#!/bin/zsh
set -eu

script_dir="${0:A:h}"
repository_root="${script_dir:h}"
token_file="${OVERWATCH_SENSOR_TOKEN_FILE:-${repository_root}/data/runtime/sensor-token}"
sensor_binary="${OVERWATCH_SENSOR_BINARY:-${repository_root}/bin/overwatch-sensor-live}"

if [[ ! -r "$token_file" ]]; then
  print -u2 "managed sensor token is missing or unreadable: $token_file"
  exit 1
fi
if [[ ! -x "$sensor_binary" ]]; then
  print -u2 "live sensor binary is missing or not executable: $sensor_binary"
  exit 1
fi

export OVERWATCH_SENSOR_TOKEN="$(/usr/bin/xxd -p -c 256 "$token_file" | /usr/bin/tr -d '\n')"
cd "$repository_root"

typeset -a sensor_args
sensor_args=()
if [[ -n "${OVERWATCH_CAPTURE_INTERFACE:-}" ]]; then
  sensor_args+=(--interface "$OVERWATCH_CAPTURE_INTERFACE")
fi

# Without an environment override, the binary uses capture.interface from the
# selected Overwatch configuration. Keeping the interface out of this script
# avoids baking one machine's device name into the repository.
exec "$sensor_binary" "${sensor_args[@]}"
