// Command migrate applies SQL migrations as the schema-owner role.
// The DSN comes from VEL_MIGRATE_DSN (never from flags, so it stays out of process listings).
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/dbmigrate"
	"github.com/vel-app/vel/migrations"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dsn := os.Getenv("VEL_MIGRATE_DSN")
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
