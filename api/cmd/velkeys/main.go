// Command velkeys helps with rotating the key-encryption keys (the keyring, VEL_KEYRING).
//
//	velkeys status           how many wrapped keys and TOTP secrets are protected by each keyring key
//	velkeys rewrap [-n]      re-wrap everything under the active key (-n: only count)
//
// Rotation procedure (docs/runbooks/key-rotation.md): add the new key to VEL_KEYRING, make it active
// (VEL_KEYRING_ACTIVE), deploy, run `velkeys rewrap`, check `velkeys status` shows nothing under the old key, and only
// then remove the old key. Nothing is ever decrypted to disk; a row changes only if the stored bytes were not modified
// by anyone else in the meantime.
//
// It connects with VEL_MIGRATE_DSN (the owner role, which can see every team; never a flag, so it stays out of process
// listings; or VEL_MIGRATE_DSN_FILE) and reads VEL_KEYRING / VEL_KEYRING_ACTIVE, each also as <NAME>_FILE.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/envelope"
)

// Stats counts what a run saw and did.
type Stats struct {
	// Before is the number of protected values per key id before the run.
	Before map[string]int
	// Rewrapped counts values moved to the active key; Failed counts values that could not be opened with the keyring.
	Rewrapped, Failed int
}

func say(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }

func sayf(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

func value(name string) (string, error) {
	if p := os.Getenv(name + "_FILE"); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- the operator names the secret file
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv(name)), nil
}

func keyring() (*envelope.Keyring, error) {
	spec, err := value("VEL_KEYRING")
	if err != nil {
		return nil, err
	}
	active, err := value("VEL_KEYRING_ACTIVE")
	if err != nil {
		return nil, err
	}
	if spec == "" || active == "" {
		return nil, errors.New("VEL_KEYRING and VEL_KEYRING_ACTIVE are required")
	}
	return envelope.ParseKeyring(active, spec)
}

// Run counts (and, unless dryRun, re-wraps) every value that the keyring protects.
func Run(ctx context.Context, pool *pgxpool.Pool, ring *envelope.Keyring, dryRun bool, log *slog.Logger) (*Stats, error) {
	st := &Stats{Before: map[string]int{}}
	active := ring.ActiveKeyID()

	// Wrapped per-team data keys.
	rows, err := pool.Query(ctx, `SELECT id, dek_wrapped FROM tenants WHERE dek_wrapped IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	type dek struct {
		id      uuid.UUID
		wrapped []byte
	}
	var deks []dek
	for rows.Next() {
		var d dek
		if err := rows.Scan(&d.id, &d.wrapped); err != nil {
			rows.Close()
			return nil, err
		}
		deks = append(deks, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range deks {
		id, err := envelope.KeyIDOf(d.wrapped)
		if err != nil {
			st.Failed++
			log.Error("a wrapped data key is malformed", "tenant", d.id)
			continue
		}
		st.Before[id]++
		if id == active || dryRun {
			continue
		}
		nw, err := ring.RewrapDEK(d.id.String(), d.wrapped)
		if err != nil {
			st.Failed++
			log.Error("cannot re-wrap a data key (is the old key still in VEL_KEYRING?)", "tenant", d.id, "key", id)
			continue
		}
		tag, err := pool.Exec(ctx, `UPDATE tenants SET dek_wrapped = $3 WHERE id = $1 AND dek_wrapped = $2`, d.id, d.wrapped, nw)
		if err != nil {
			return st, err
		}
		if tag.RowsAffected() == 1 {
			st.Rewrapped++
		}
	}

	// TOTP secrets.
	trows, err := pool.Query(ctx, `SELECT user_id, secret_enc, key_id FROM totp_credentials`)
	if err != nil {
		return st, err
	}
	type totp struct {
		user   uuid.UUID
		secret []byte
		key    string
	}
	var totps []totp
	for trows.Next() {
		var t totp
		if err := trows.Scan(&t.user, &t.secret, &t.key); err != nil {
			trows.Close()
			return st, err
		}
		totps = append(totps, t)
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return st, err
	}
	for _, t := range totps {
		id, err := envelope.KeyIDOf(t.secret)
		if err != nil {
			st.Failed++
			continue
		}
		st.Before[id]++
		if id == active || dryRun {
			continue
		}
		nw, err := ring.Rewrap(t.secret, auth.TOTPAAD(t.user))
		if err != nil {
			st.Failed++
			log.Error("cannot re-wrap a TOTP secret", "user", t.user, "key", id)
			continue
		}
		err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var cur []byte
			if err := tx.QueryRow(ctx, `SELECT secret_enc FROM totp_credentials WHERE user_id = $1 FOR UPDATE`, t.user).Scan(&cur); err != nil {
				return err
			}
			if !bytes.Equal(cur, t.secret) {
				return nil // changed in the meantime (re-enrolled): the next run will look at it again
			}
			if _, err := tx.Exec(ctx, `UPDATE totp_credentials SET secret_enc = $2, key_id = $3 WHERE user_id = $1`, t.user, nw, active); err != nil {
				return err
			}
			st.Rewrapped++
			return nil
		})
		if err != nil {
			return st, err
		}
	}
	return st, nil
}

func report(w io.Writer, st *Stats, active string, dry bool) {
	ids := make([]string, 0, len(st.Before))
	for id := range st.Before {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	say(w, "protected values by key (before this run):")
	for _, id := range ids {
		mark := ""
		if id == active {
			mark = "  (active)"
		}
		sayf(w, "  %-20s %d%s\n", id, st.Before[id], mark)
	}
	if !dry {
		sayf(w, "re-wrapped: %d, failed: %d\n", st.Rewrapped, st.Failed)
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 || (args[0] != "status" && args[0] != "rewrap") {
		say(errw, "usage: velkeys status | velkeys rewrap [-n]")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	dry := fs.Bool("n", args[0] == "status", "only count, change nothing")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(errw, nil))
	ring, err := keyring()
	if err != nil {
		say(errw, "error:", err)
		return 2
	}
	dsn, err := value("VEL_MIGRATE_DSN")
	if err != nil {
		say(errw, "error:", err)
		return 2
	}
	if dsn == "" {
		say(errw, "error: VEL_MIGRATE_DSN is required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		say(errw, "error: cannot connect to the database")
		return 1
	}
	defer pool.Close()
	st, err := Run(ctx, pool, ring, *dry, log)
	if err != nil {
		say(errw, "error:", err)
		return 1
	}
	report(out, st, ring.ActiveKeyID(), *dry)
	if st.Failed > 0 {
		return 1
	}
	return 0
}
