package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// FreePlan is the plan everyone starts on and falls back to.
const FreePlan = "free"

// PastDueGrace is how long a team keeps its paid plan after a payment fails, while the provider retries.
const PastDueGrace = 7 * 24 * time.Hour

// Provider name stored with subscriptions and events.
const Provider = "stripe"

// SubState is what the entitlement decision needs.
type SubState struct {
	Status       string
	PaidPlan     string
	PastDueSince *time.Time
}

// Entitled returns the plan a team may use right now. Only an active or trialing subscription, or one that
// failed to pay less than PastDueGrace ago, grants the paid plan; everything else is the free plan.
func Entitled(s SubState, now time.Time) string {
	if s.PaidPlan == "" {
		return FreePlan
	}
	switch s.Status {
	case "active", "trialing":
		return s.PaidPlan
	case "past_due":
		if s.PastDueSince != nil && now.Sub(*s.PastDueSince) < PastDueGrace {
			return s.PaidPlan
		}
	}
	return FreePlan
}

// Outcome of handling one webhook.
type Outcome string

// Outcomes reported to the HTTP layer and stored with the event.
const (
	Applied   Outcome = "applied"
	Duplicate Outcome = "duplicate"
	Ignored   Outcome = "ignored"
	Stale     Outcome = "stale"
)

// ErrRejected marks events refused for a reason the provider need not retry (bad signature, malformed body).
var ErrRejected = errors.New("webhook rejected")

// Processor applies verified webhooks with the system role.
type Processor struct {
	pool    *pgxpool.Pool
	secrets []string
	prices  map[string]string // plan -> provider price id
	log     *slog.Logger
	now     func() time.Time
}

// NewProcessor creates a Processor. pool must connect as the system role.
func NewProcessor(pool *pgxpool.Pool, webhookSecrets []string, prices map[string]string, log *slog.Logger) *Processor {
	return &Processor{pool: pool, secrets: webhookSecrets, prices: prices, log: log, now: time.Now}
}

// SetClock replaces the time source (tests).
func (p *Processor) SetClock(now func() time.Time) { p.now = now }

func (p *Processor) planFor(price string) string {
	for plan, id := range p.prices {
		if id == price {
			return plan
		}
	}
	return ""
}

// Handle verifies and applies one webhook delivery.
func (p *Processor) Handle(ctx context.Context, signature string, body []byte) (Outcome, error) {
	if err := VerifySignature(p.secrets, signature, body, p.now()); err != nil {
		return "", fmt.Errorf("%w: %w", ErrRejected, err)
	}
	ev, err := ParseEvent(body)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRejected, err)
	}
	var out Outcome
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var id uuid.UUID
		var processed *time.Time
		_, err := tx.Exec(ctx, `INSERT INTO billing_events (provider, provider_event_id, payload, event_type, event_created)
			VALUES ($1, $2, '{}'::jsonb, $3, $4) ON CONFLICT (provider, provider_event_id) DO NOTHING`, Provider, ev.ID, ev.Type, ev.Created)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT id, processed_at FROM billing_events WHERE provider = $1 AND provider_event_id = $2 FOR UPDATE`, Provider, ev.ID).Scan(&id, &processed); err != nil {
			return err
		}
		if processed != nil {
			out = Duplicate
			return nil
		}
		outcome, note, tenantID, err := p.apply(ctx, tx, ev)
		if err != nil {
			return err
		}
		summary, _ := json.Marshal(map[string]any{"type": ev.Type, "subscription": ev.Object.ID, "status": ev.Object.Status, "price": ev.Object.PriceID})
		var tid any
		if tenantID != uuid.Nil {
			tid = tenantID
		}
		if _, err := tx.Exec(ctx, `UPDATE billing_events SET processed_at = $2, payload = $3, tenant_id = $4, outcome = $5 WHERE id = $1`, id, p.now(), summary, tid, trim(string(outcome)+": "+note, 200)); err != nil {
			return err
		}
		out = outcome
		return nil
	})
	return out, err
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// apply changes subscription state for one event. It returns the outcome, a short note, and the team involved.
func (p *Processor) apply(ctx context.Context, tx pgx.Tx, ev *Event) (Outcome, string, uuid.UUID, error) {
	o := ev.Object
	switch ev.Type {
	case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted", "invoice.payment_failed":
	default:
		return Ignored, "event type not used", uuid.Nil, nil
	}
	subID := o.ID
	if strings.HasPrefix(ev.Type, "invoice.") {
		subID = o.Subscription
	}
	if subID == "" || o.Customer == "" {
		return Ignored, "no subscription or customer", uuid.Nil, nil
	}

	// Which team? The tenant id we put in the checkout session's metadata, confirmed against what we already know.
	var known uuid.UUID
	_ = tx.QueryRow(ctx, `SELECT tenant_id FROM subscriptions WHERE provider = $1 AND (provider_subscription_id = $2 OR provider_customer_id = $3) LIMIT 1`, Provider, subID, o.Customer).Scan(&known)
	tenantID := known
	if o.TenantID != "" {
		claimed, err := uuid.Parse(o.TenantID)
		if err != nil {
			// An unreadable team tag means the event is not ours: acknowledge it, do not make the provider retry.
			return Ignored, "malformed tenant metadata", uuid.Nil, nil //nolint:nilerr
		}
		if known != uuid.Nil && known != claimed {
			p.log.Warn("billing event names a different team than the one that owns the subscription", "event", ev.ID)
			return Ignored, "subscription belongs to another team", known, nil
		}
		tenantID = claimed
	}
	if tenantID == uuid.Nil {
		return Ignored, "unknown team", uuid.Nil, nil
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id = $1 AND status = 'active' FOR UPDATE`, tenantID).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
		return Ignored, "team not found or not active", uuid.Nil, nil
	} else if err != nil {
		return "", "", uuid.Nil, err
	}

	var cur struct {
		sub, customer *string
		status        string
		lastEvent     *time.Time
		pastDueSince  *time.Time
		exists        bool
	}
	err := tx.QueryRow(ctx, `SELECT provider_subscription_id, provider_customer_id, status, last_event_at, past_due_since FROM subscriptions WHERE tenant_id = $1 FOR UPDATE`, tenantID).
		Scan(&cur.sub, &cur.customer, &cur.status, &cur.lastEvent, &cur.pastDueSince)
	switch {
	case err == nil:
		cur.exists = true
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return "", "", uuid.Nil, err
	}

	// Ordering: an event older than the newest one already applied must not undo it.
	if cur.exists && cur.lastEvent != nil && ev.Created.Before(*cur.lastEvent) {
		return Stale, "older than the newest applied event", tenantID, nil
	}
	// A team has one live subscription. Events about another one are ignored unless the current one has ended.
	if cur.exists && cur.sub != nil && *cur.sub != subID && cur.status != "canceled" {
		return Ignored, "another subscription is current", tenantID, nil
	}

	status := o.Status
	switch ev.Type {
	case "customer.subscription.deleted":
		status = "canceled"
	case "invoice.payment_failed":
		if !cur.exists || cur.sub == nil || *cur.sub != subID {
			return Ignored, "payment failure for an unknown subscription", tenantID, nil
		}
		status = "past_due"
	}
	switch status {
	case "incomplete", "trialing", "active", "past_due", "unpaid", "canceled":
	case "incomplete_expired", "paused":
		status = "canceled"
	default:
		return Ignored, "unknown subscription status", tenantID, nil
	}

	paid, priceID := "", o.PriceID
	cancelAtEnd, periodEnd := o.CancelAtPeriodEnd, o.CurrentPeriodEnd
	if strings.HasPrefix(ev.Type, "invoice.") { // an invoice says nothing about price or period: keep what we have
		_ = tx.QueryRow(ctx, `SELECT COALESCE(paid_plan_id, ''), COALESCE(provider_price_id, ''), cancel_at_period_end, COALESCE(current_period_end, 'epoch') FROM subscriptions WHERE tenant_id = $1`, tenantID).Scan(&paid, &priceID, &cancelAtEnd, &periodEnd)
	} else if priceID != "" {
		paid = p.planFor(priceID)
		if paid == "" {
			p.log.Warn("subscription uses a price that is not mapped to a plan", "price", priceID)
		}
	} else if cur.exists {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(paid_plan_id, ''), COALESCE(provider_price_id, '') FROM subscriptions WHERE tenant_id = $1`, tenantID).Scan(&paid, &priceID)
	}

	pastDue := cur.pastDueSince
	if status == "past_due" {
		if pastDue == nil {
			t := ev.Created
			pastDue = &t
		}
	} else {
		pastDue = nil
	}
	var period any
	if !periodEnd.IsZero() && periodEnd.Unix() > 0 {
		period = periodEnd
	}
	// A savepoint keeps a unique-violation (customer already owned by another team) from aborting the whole event.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return "", "", uuid.Nil, err
	}
	if _, err := sp.Exec(ctx, `INSERT INTO subscriptions (tenant_id, provider, provider_customer_id, provider_subscription_id, status, plan_id, paid_plan_id, provider_price_id, current_period_end, cancel_at_period_end, past_due_since, last_event_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''), $9, $10, $11, $12, $13)
		ON CONFLICT (tenant_id) DO UPDATE SET provider_customer_id = EXCLUDED.provider_customer_id, provider_subscription_id = EXCLUDED.provider_subscription_id,
		  status = EXCLUDED.status, plan_id = EXCLUDED.plan_id, paid_plan_id = EXCLUDED.paid_plan_id, provider_price_id = EXCLUDED.provider_price_id,
		  current_period_end = EXCLUDED.current_period_end, cancel_at_period_end = EXCLUDED.cancel_at_period_end, past_due_since = EXCLUDED.past_due_since,
		  last_event_at = EXCLUDED.last_event_at, updated_at = EXCLUDED.updated_at`,
		tenantID, Provider, o.Customer, subID, status, FreePlan, paid, priceID, period, cancelAtEnd, pastDue, ev.Created, p.now()); err != nil {
		_ = sp.Rollback(ctx)
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "23505" {
			return Ignored, "customer or subscription already belongs to another team", tenantID, nil
		}
		return "", "", uuid.Nil, err
	}
	if err := sp.Commit(ctx); err != nil {
		return "", "", uuid.Nil, err
	}
	changed, err := p.setPlan(ctx, tx, tenantID, SubState{Status: status, PaidPlan: paid, PastDueSince: pastDue}, ev.Type)
	if err != nil {
		return "", "", uuid.Nil, err
	}
	note := "plan unchanged"
	if changed != "" {
		note = "plan now " + changed
	}
	return Applied, note, tenantID, nil
}

// setPlan makes tenants.plan_id (and subscriptions.plan_id) match the entitlement. It returns the new plan when
// it changed, and records the change in the audit log.
func (p *Processor) setPlan(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, s SubState, reason string) (string, error) {
	want := Entitled(s, p.now())
	var have string
	if err := tx.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, tenantID).Scan(&have); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE subscriptions SET plan_id = $2 WHERE tenant_id = $1`, tenantID, want); err != nil {
		return "", err
	}
	if have == want {
		return "", nil
	}
	if _, err := tx.Exec(ctx, `UPDATE tenants SET plan_id = $2 WHERE id = $1`, tenantID, want); err != nil {
		return "", err
	}
	// audit_append insists the transaction is scoped to the team it writes for (transaction-local setting).
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID.String()); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `SELECT audit_append($1, 'system', 'billing', 'billing.plan.change', $2, NULL)`, tenantID, "plan/"+have+"->"+want+" ("+reason+")"); err != nil {
		return "", err
	}
	return want, nil
}

// Reconcile re-applies entitlement for every team with a subscription: it ends grace periods that have run out and
// repairs any drift between the subscription and the team's plan. It returns how many teams changed plan.
func (p *Processor) Reconcile(ctx context.Context) (int, error) {
	rows, err := p.pool.Query(ctx, `SELECT tenant_id, status, paid_plan_id, past_due_since FROM subscriptions`)
	if err != nil {
		return 0, err
	}
	type row struct {
		tenant uuid.UUID
		s      SubState
	}
	var list []row
	for rows.Next() {
		var r row
		var paid *string
		if err := rows.Scan(&r.tenant, &r.s.Status, &paid, &r.s.PastDueSince); err != nil {
			rows.Close()
			return 0, err
		}
		if paid != nil {
			r.s.PaidPlan = *paid
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range list {
		err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM subscriptions WHERE tenant_id = $1 FOR UPDATE`, r.tenant); err != nil {
				return err
			}
			changed, err := p.setPlan(ctx, tx, r.tenant, r.s, "reconcile")
			if changed != "" {
				n++
			}
			return err
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// Prune deletes processed events older than 400 days.
func (p *Processor) Prune(ctx context.Context) (int64, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM billing_events WHERE processed_at < $1`, p.now().Add(-400*24*time.Hour))
	return tag.RowsAffected(), err
}
