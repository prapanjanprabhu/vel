// Package tenant is the only way application code obtains a database transaction.
//
// Every transaction is bound to a Scope via transaction-local settings that the RLS policies
// read (ADR-0002). Settings are transaction-local (set_config(..., true)), so pooled
// connections never leak a previous request's tenant.
package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Scope selects which rows a transaction may see. A zero (uuid.Nil) field means "unset",
// which RLS treats as "no rows".
type Scope struct {
	TenantID uuid.UUID
	UserID   uuid.UUID
}

// ErrNoScope is returned when a tenant-scoped operation is attempted with an empty scope.
var ErrNoScope = errors.New("tenant: scope has neither tenant nor user")

func setting(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

// WithTx runs fn in a transaction bound to scope and commits if fn returns nil.
// The pool must authenticate as vel_api (tenant-scoped work) or vel_system (background work).
func WithTx(ctx context.Context, pool *pgxpool.Pool, scope Scope, fn func(pgx.Tx) error) (err error) {
	if scope.TenantID == uuid.Nil && scope.UserID == uuid.Nil {
		return ErrNoScope
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if _, err = tx.Exec(ctx,
		"SELECT set_config('app.tenant_id', $1, true), set_config('app.user_id', $2, true)",
		setting(scope.TenantID), setting(scope.UserID)); err != nil {
		return fmt.Errorf("set scope: %w", err)
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ForTenant is shorthand for a tenant-only scope.
func ForTenant(ctx context.Context, pool *pgxpool.Pool, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	return WithTx(ctx, pool, Scope{TenantID: tenantID}, fn)
}

// ForUser is shorthand for a user-only scope (sign-in, tenant switcher).
func ForUser(ctx context.Context, pool *pgxpool.Pool, userID uuid.UUID, fn func(pgx.Tx) error) error {
	return WithTx(ctx, pool, Scope{UserID: userID}, fn)
}
