#!/bin/sh

set -eu

repository_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
temporary_dir=$(mktemp -d "${TMPDIR:-/tmp}/overwatch-generated.XXXXXX")
trap 'rm -rf "$temporary_dir"' EXIT HUP INT TERM

sqlc_output="$repository_dir/internal/storage/postgres/sqlcgen"
openapi_output="$repository_dir/web/src/lib/api.generated.ts"
web_embed_output="$repository_dir/internal/api/webdist"

if [ ! -d "$sqlc_output" ] || [ ! -f "$openapi_output" ] || [ ! -f "$web_embed_output/index.html" ]; then
	echo "generated outputs are missing; run 'make generate' and 'make build-web'" >&2
	exit 1
fi

cp -R "$sqlc_output" "$temporary_dir/sqlcgen.before"
cp "$openapi_output" "$temporary_dir/api.generated.before.ts"

(
	cd "$repository_dir"
	"${GO:-go}" run "github.com/sqlc-dev/sqlc/cmd/sqlc@${SQLC_VERSION:-v1.31.1}" generate
	cd web
	"${NPM:-npm}" run generate:api
	"${NPM:-npm}" run build
)

status=0
if ! diff -ru "$temporary_dir/sqlcgen.before" "$sqlc_output"; then
	status=1
fi
if ! diff -u "$temporary_dir/api.generated.before.ts" "$openapi_output"; then
	status=1
fi
if ! diff -ru "$repository_dir/web/dist" "$web_embed_output"; then
	status=1
fi

if [ "$status" -ne 0 ]; then
	echo "generated contracts or embedded console were stale; review and commit the regenerated output" >&2
	exit "$status"
fi

echo "sqlc, OpenAPI, and embedded web outputs are current"
