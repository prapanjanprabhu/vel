// Package dbtest builds a throwaway, fully migrated PostgreSQL database for tests and hands out
// pools that run as the real application roles.
//
// Configuration: VEL_TEST_ADMIN_DSN must point at a server where the user can create databases
// and roles (the dev Compose Postgres or a CI service container). If it is unset the test is
// skipped, unless VEL_REQUIRE_DB=1 (set in CI) in which case it fails.
//
// Application pools connect as the admin user and then `SET ROLE vel_api|vel_system|vel_statuspage`.
// RLS evaluates against the effective role, so policies are exercised exactly as in production;
// TestAppRolesCannotBypassRLS additionally asserts the roles' attributes.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/dbmigrate"
	"github.com/vel-app/vel/migrations"
)

// clusterLockKey serializes role creation across concurrently running test processes.
const clusterLockKey int64 = 0x76656c7465737431

// Env is one isolated database.
type Env struct {
	Admin      *pgxpool.Pool // superuser/owner: seeding and assertions only
	API        *pgxpool.Pool // SET ROLE vel_api
	System     *pgxpool.Pool // SET ROLE vel_system
	StatusPage *pgxpool.Pool // SET ROLE vel_statuspage
	DBName     string
}

// New creates the database, applies all migrations and registers cleanup.
func New(t testing.TB) *Env {
	t.Helper()
	adminDSN := os.Getenv("VEL_TEST_ADMIN_DSN")
	if adminDSN == "" {
		if os.Getenv("VEL_REQUIRE_DB") == "1" {
			t.Fatal("VEL_TEST_ADMIN_DSN is required (VEL_REQUIRE_DB=1)")
		}
		t.Skip("VEL_TEST_ADMIN_DSN not set; run scripts/test-db.sh")
	}
	ctx := context.Background()

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	dbName := "vel_test_" + hex.EncodeToString(suffix[:])

	maint, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	defer func() { _ = maint.Close(ctx) }()

	if _, err := maint.Exec(ctx, "SELECT pg_advisory_lock($1)", clusterLockKey); err != nil {
		t.Fatalf("cluster lock: %v", err)
	}
	if _, err := maint.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s", pgx.Identifier{dbName}.Sanitize())); err != nil {
		t.Fatalf("create database: %v", err)
	}

	testDSN := withDatabase(t, adminDSN, dbName)
	conn, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	ms, err := dbmigrate.Load(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	_, applyErr := dbmigrate.Apply(ctx, conn, ms, slog.New(slog.DiscardHandler))
	_ = conn.Close(ctx)
	_, _ = maint.Exec(ctx, "SELECT pg_advisory_unlock($1)", clusterLockKey)
	if applyErr != nil {
		t.Fatalf("migrate: %v", applyErr)
	}

	env := &Env{DBName: dbName}
	env.Admin = pool(t, testDSN, "")
	env.API = pool(t, testDSN, "vel_api")
	env.System = pool(t, testDSN, "vel_system")
	env.StatusPage = pool(t, testDSN, "vel_statuspage")

	t.Cleanup(func() {
		for _, p := range []*pgxpool.Pool{env.API, env.System, env.StatusPage, env.Admin} {
			p.Close()
		}
		c, err := pgx.Connect(context.Background(), adminDSN)
		if err != nil {
			t.Logf("cleanup connect: %v", err)
			return
		}
		defer func() { _ = c.Close(context.Background()) }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := c.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", pgx.Identifier{dbName}.Sanitize())); err != nil {
			t.Logf("drop database %s: %v", dbName, err)
		}
	})
	return env
}

func withDatabase(t testing.TB, dsn, db string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	u.Path = "/" + db
	return u.String()
}

func pool(t testing.TB, dsn, role string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("pool config: %v", err)
	}
	cfg.MaxConns = 8
	if role != "" {
		cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			_, err := c.Exec(ctx, "SET ROLE "+pgx.Identifier{role}.Sanitize())
			return err
		}
	}
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("pool %q: %v", role, err)
	}
	return p
}
