package migrations

import "embed"

// Files contains the immutable Overwatch SQL migration ledger.
//
//go:embed *.sql
var Files embed.FS
