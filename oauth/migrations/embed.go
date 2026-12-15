// Package migrations embeds the oauth slice's goose-formatted SQL.
package migrations

import "embed"

// FS holds the oauth slice's forward-only migrations.
//
//go:embed *.sql
var FS embed.FS
