// Command migrate applies SQL migrations as the schema-owner role.
// The DSN comes from VEL_MIGRATE_DSN, or from the file named by VEL_MIGRATE_DSN_FILE (never from flags, so it stays
// out of process listings; the file form keeps the password out of the container environment too).
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/migrations"
	"github.com/vel-app/vel/migrations/dbmigrate"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dsn := strings.TrimSpace(os.Getenv("VEL_MIGRATE_DSN"))
	if p := os.Getenv("VEL_MIGRATE_DSN_FILE"); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- operator-supplied secret file path
		if err != nil {
			log.Error("VEL_MIGRATE_DSN_FILE is not readable")
			os.Exit(2)
		}
		dsn = strings.TrimSpace(string(b))
	}
	if dsn == "" {
		log.Error("VEL_MIGRATE_DSN is required")
		os.Exit(2)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		log.Error("connect failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()

	ms, err := dbmigrate.Load(migrations.FS)
	if err != nil {
		log.Error("load failed", "err", err)
		os.Exit(1)
	}
	applied, err := dbmigrate.Apply(ctx, conn, ms, log)
	if err != nil {
		log.Error("migration failed", "err", err)
		os.Exit(1)
	}
	log.Info("migrations complete", "applied", len(applied))
}
