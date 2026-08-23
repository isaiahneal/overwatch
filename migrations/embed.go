package migrations

import "embed"

// Files contains the immutable Phoenix SQL migration ledger.
//
//go:embed *.sql
var Files embed.FS
