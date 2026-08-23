package migrations

import "embed"

// Files contains the immutable Overcast SQL migration ledger.
//
//go:embed *.sql
var Files embed.FS
