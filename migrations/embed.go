// Package migrations embeds the forward-only SQL migrations so they ship inside the migrate binary.
package migrations

import "embed"

// FS contains every NNNN_name.sql file, applied in lexical order.
//
//go:embed *.sql
var FS embed.FS
