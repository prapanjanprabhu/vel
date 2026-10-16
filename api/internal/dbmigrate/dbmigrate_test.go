package dbmigrate_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/dbmigrate"
	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/migrations"
)

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestLoadSortsAndChecksums(t *testing.T) {
	fsys := fstest.MapFS{
		"0002_b.sql": {Data: []byte("SELECT 2;")},
		"0001_a.sql": {Data: []byte("SELECT 1;")},
		"README.md":  {Data: []byte("ignored")},
	}
	ms, err := dbmigrate.Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].Version != "0001_a" || ms[1].Version != "0002_b" {
		t.Fatalf("unexpected order: %+v", ms)
	}
	if len(ms[0].Checksum) != 64 {
		t.Fatalf("checksum %q", ms[0].Checksum)
	}
}

func TestEmbeddedMigrationsAreNumberedAndContiguous(t *testing.T) {
	ms, err := dbmigrate.Load(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("no embedded migrations")
	}
	for i, m := range ms {
		want := fmt.Sprintf("%04d_", i+1)
		if !strings.HasPrefix(m.Version, want) {
			t.Fatalf("migration %d is %q, want prefix %q", i, m.Version, want)
		}
	}
}

func TestApplyIsIdempotentAndDetectsTampering(t *testing.T) {
	env := dbtest.New(t) // already applied everything once
	ctx := context.Background()

	conn, err := env.Admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	raw := conn.Conn()

	ms, err := dbmigrate.Load(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}

	applied, err := dbmigrate.Apply(ctx, raw, ms, discard())
	if err != nil || len(applied) != 0 {
		t.Fatalf("second run: applied=%v err=%v", applied, err)
	}

	tampered := append([]dbmigrate.Migration(nil), ms...)
	tampered[0].Checksum = strings.Repeat("0", 64)
	if _, err := dbmigrate.Apply(ctx, raw, tampered, discard()); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want checksum mismatch, got %v", err)
	}

	// A database ahead of the binary must not be silently accepted.
	if _, err := dbmigrate.Apply(ctx, raw, ms[:len(ms)-1], discard()); err == nil || !strings.Contains(err.Error(), "does not know about") {
		t.Fatalf("want unknown-migration error, got %v", err)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	env := dbtest.New(t)
	ctx := context.Background()
	conn, err := env.Admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()

	ms, _ := dbmigrate.Load(migrations.FS)
	bad := append(ms, dbmigrate.Migration{
		Version:  "9999_bad",
		SQL:      "CREATE TABLE half_done (id int); SELECT 1/0;",
		Checksum: strings.Repeat("a", 64),
	})
	if _, err := dbmigrate.Apply(ctx, conn.Conn(), bad, discard()); err == nil {
		t.Fatal("expected failure")
	}
	var exists bool
	if err := conn.Conn().QueryRow(ctx, "SELECT to_regclass('public.half_done') IS NOT NULL").Scan(&exists); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("partial migration was not rolled back")
	}
}
