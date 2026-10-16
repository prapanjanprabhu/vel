// Package dbmigrate applies forward-only SQL migrations.
//
// Each file runs in its own transaction under a cluster-wide advisory lock so concurrent
// deploys cannot interleave. Applied files are checksummed; if an applied file is later
// edited, Apply refuses to continue (history must be changed with a new migration).
package dbmigrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// advisoryKey is an arbitrary constant identifying "the migration lock".
const advisoryKey int64 = 0x76656c6d69677261 // "velmigra"

// Migration is one SQL file.
type Migration struct {
	Version  string // file name without ".sql", e.g. "0001_foundation"
	SQL      string
	Checksum string // hex SHA-256 of SQL
}

// Load reads every *.sql file in the root of fsys, sorted by name.
func Load(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		b, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(b)
		out = append(out, Migration{
			Version:  strings.TrimSuffix(e.Name(), ".sql"),
			SQL:      string(b),
			Checksum: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// Apply runs pending migrations and returns the versions it applied.
// conn must be a dedicated connection authenticated as the schema owner.
func Apply(ctx context.Context, conn *pgx.Conn, migrations []Migration, log *slog.Logger) ([]string, error) {
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryKey); err != nil {
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		// Best effort; the lock also dies with the session.
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", advisoryKey)
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    text PRIMARY KEY,
		checksum   text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}

	applied := map[string]string{}
	rows, err := conn.Query(ctx, "SELECT version, checksum FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	for rows.Next() {
		var v, c string
		if err := rows.Scan(&v, &c); err != nil {
			rows.Close()
			return nil, err
		}
		applied[v] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	known := map[string]bool{}
	for _, m := range migrations {
		known[m.Version] = true
		if c, ok := applied[m.Version]; ok && c != m.Checksum {
			return nil, fmt.Errorf("migration %s was modified after being applied (checksum mismatch)", m.Version)
		}
	}
	for v := range applied {
		if !known[v] {
			return nil, fmt.Errorf("database has migration %s that this binary does not know about", v)
		}
	}

	var done []string
	for _, m := range migrations {
		if _, ok := applied[m.Version]; ok {
			continue
		}
		if err := applyOne(ctx, conn, m); err != nil {
			return done, fmt.Errorf("apply %s: %w", m.Version, err)
		}
		log.Info("migration applied", "version", m.Version)
		done = append(done, m.Version)
	}
	return done, nil
}

func applyOne(ctx context.Context, conn *pgx.Conn, m Migration) (err error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.Rollback(context.WithoutCancel(ctx)))
		}
	}()
	// The raw protocol connection allows multi-statement scripts (the extended protocol does not).
	if _, err = tx.Conn().PgConn().Exec(ctx, m.SQL).ReadAll(); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)", m.Version, m.Checksum); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
