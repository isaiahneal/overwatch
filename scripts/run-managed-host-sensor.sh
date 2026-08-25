#!/bin/zsh
set -eu

token_file="${HOME}/overwatch/data/runtime/sensor-token"
if [[ ! -r "$token_file" ]]; then
  print -u2 "managed sensor token is missing"
  exit 1
fi

export OVERWATCH_SENSOR_TOKEN="$(/usr/bin/xxd -p -c 256 "$token_file" | /usr/bin/tr -d '\n')"
exec ${HOME}/overwatch/bin/overwatch-sensor-live --interface "${OVERWATCH_CAPTURE_INTERFACE:-en8}"
