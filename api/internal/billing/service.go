package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors mapped to HTTP statuses.
var (
	ErrNotConfigured = errors.New("billing is not configured")
	ErrInvalid       = errors.New("invalid request")
	ErrNoCustomer    = errors.New("no billing account yet")
	ErrProvider      = errors.New("the payment provider is unavailable")
)

// CheckoutParams describes a subscription checkout session.
type CheckoutParams struct {
	TenantID   uuid.UUID
	PriceID    string
	CustomerID string // reuse the provider customer when the team already has one
	SuccessURL string
	CancelURL  string
}

// Sessions creates hosted provider pages. *StripeClient implements it; tests use a fake.
type Sessions interface {
	Checkout(ctx context.Context, p CheckoutParams) (string, error)
	Portal(ctx context.Context, customerID, returnURL string) (string, error)
}

// StripeClient talks to Stripe's REST API with a restricted secret key. It follows the documented
// "Create a Checkout Session" and "Create a portal session" calls (form-encoded POST, bearer key). It was exercised
// against a local fake only; try it in Stripe test mode before launch.
type StripeClient struct {
	Base string
	Key  string
	HTTP *http.Client
}

// NewStripeClient builds a client that never follows redirects and times out.
func NewStripeClient(base, key string) *StripeClient {
	return &StripeClient{Base: strings.TrimRight(base, "/"), Key: key, HTTP: &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *StripeClient) post(ctx context.Context, path string, form url.Values, idem string) (string, error) {
	// #nosec G704 -- the base URL is operator configuration validated as https at startup, never user input
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := c.HTTP.Do(req) // #nosec G704 -- see above
	if err != nil {
		return "", ErrProvider // never wrap: transport errors can carry request details
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", ErrProvider
	}
	var out struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(body, &out) != nil || !strings.HasPrefix(out.URL, "https://") {
		return "", ErrProvider
	}
	return out.URL, nil
}

// Checkout implements Sessions.
func (c *StripeClient) Checkout(ctx context.Context, p CheckoutParams) (string, error) {
	f := url.Values{}
	f.Set("mode", "subscription")
	f.Set("line_items[0][price]", p.PriceID)
	f.Set("line_items[0][quantity]", "1")
	f.Set("client_reference_id", p.TenantID.String())
	f.Set("subscription_data[metadata][tenant_id]", p.TenantID.String())
	f.Set("success_url", p.SuccessURL)
	f.Set("cancel_url", p.CancelURL)
	if p.CustomerID != "" {
		f.Set("customer", p.CustomerID)
	}
	return c.post(ctx, "/v1/checkout/sessions", f, "")
}

// Portal implements Sessions.
func (c *StripeClient) Portal(ctx context.Context, customerID, returnURL string) (string, error) {
	f := url.Values{}
	f.Set("customer", customerID)
	f.Set("return_url", returnURL)
	return c.post(ctx, "/v1/billing_portal/sessions", f, "")
}

// Service is the owner-facing API (tenant-scoped API role).
type Service struct {
	pool     *pgxpool.Pool
	sessions Sessions // nil when billing is not configured
	prices   map[string]string
	origin   string
	now      func() time.Time
}

// NewService creates a Service. sessions may be nil: the summary still works, checkout and portal do not.
func NewService(pool *pgxpool.Pool, sessions Sessions, prices map[string]string, origin string) *Service {
	return &Service{pool: pool, sessions: sessions, prices: prices, origin: strings.TrimRight(origin, "/"), now: time.Now}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Limits mirrors plans.limits.
type Limits struct {
	Monitors        int `json:"monitors"`
	MinIntervalS    int `json:"min_interval_s"`
	StatusPages     int `json:"status_pages"`
	Members         int `json:"members"`
	SyntheticChecks int `json:"synthetic_checks"`
	SecurityDomains int `json:"security_domains"`
}

// Usage is what the team currently uses.
type Usage struct {
	Monitors        int `json:"monitors"`
	StatusPages     int `json:"status_pages"`
	Members         int `json:"members"`
	SyntheticChecks int `json:"synthetic_checks"`
	SecurityDomains int `json:"security_domains"`
}

// PlanInfo describes a plan the team could choose.
type PlanInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Limits    Limits `json:"limits"`
	Available bool   `json:"available"` // can be bought here (a price is configured)
	Current   bool   `json:"current"`
}

// Summary is the billing page.
type Summary struct {
	Plan              string     `json:"plan"`
	PlanName          string     `json:"plan_name"`
	Limits            Limits     `json:"limits"`
	Usage             Usage      `json:"usage"`
	OverLimit         []string   `json:"over_limit"`
	Status            string     `json:"status"` // none when the team has never subscribed
	CurrentPeriodEnd  *time.Time `json:"current_period_end"`
	CancelAtPeriodEnd bool       `json:"cancel_at_period_end"`
	PastDueSince      *time.Time `json:"past_due_since"`
	GraceEndsAt       *time.Time `json:"grace_ends_at"`
	Plans             []PlanInfo `json:"plans"`
	Configured        bool       `json:"billing_configured"`
	HasCustomer       bool       `json:"has_customer"`
}

// Summary returns the team's plan, subscription state, limits and usage. Owner only.
func (s *Service) Summary(ctx context.Context, p *auth.Principal) (*Summary, error) {
	if !p.Can(rbac.BillingManage) {
		return nil, auth.ErrForbidden
	}
	out := &Summary{Status: "none", Configured: s.sessions != nil, OverLimit: []string{}}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT p.id, p.name, p.limits FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1`, p.TenantID).Scan(&out.Plan, &out.PlanName, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &out.Limits); err != nil {
			return err
		}
		var status, customer *string
		if err := tx.QueryRow(ctx, `SELECT status, provider_customer_id, current_period_end, cancel_at_period_end, past_due_since FROM subscriptions`).
			Scan(&status, &customer, &out.CurrentPeriodEnd, &out.CancelAtPeriodEnd, &out.PastDueSince); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if status != nil {
			out.Status = *status
		}
		out.HasCustomer = customer != nil && *customer != ""
		if out.PastDueSince != nil {
			g := out.PastDueSince.Add(PastDueGrace)
			out.GraceEndsAt = &g
		}
		for _, c := range []struct {
			dst *int
			q   string
		}{
			{&out.Usage.Monitors, `SELECT count(*) FROM monitors`}, {&out.Usage.StatusPages, `SELECT count(*) FROM status_pages`},
			{&out.Usage.Members, `SELECT count(*) FROM memberships`}, {&out.Usage.SyntheticChecks, `SELECT count(*) FROM synthetic_checks`},
			{&out.Usage.SecurityDomains, `SELECT count(*) FROM watched_domains`},
		} {
			if err := tx.QueryRow(ctx, c.q).Scan(c.dst); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT id, name, limits FROM plans ORDER BY (limits->>'monitors')::int`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pi PlanInfo
			var l []byte
			if err := rows.Scan(&pi.ID, &pi.Name, &l); err != nil {
				return err
			}
			if err := json.Unmarshal(l, &pi.Limits); err != nil {
				return err
			}
			pi.Current = pi.ID == out.Plan
			_, priced := s.prices[pi.ID]
			pi.Available = priced && s.sessions != nil
			out.Plans = append(out.Plans, pi)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	for _, c := range []struct {
		name       string
		use, limit int
	}{{"monitors", out.Usage.Monitors, out.Limits.Monitors}, {"status_pages", out.Usage.StatusPages, out.Limits.StatusPages},
		{"synthetic_checks", out.Usage.SyntheticChecks, out.Limits.SyntheticChecks}, {"security_domains", out.Usage.SecurityDomains, out.Limits.SecurityDomains}} {
		if c.use > c.limit {
			out.OverLimit = append(out.OverLimit, c.name)
		}
	}
	sort.Strings(out.OverLimit)
	return out, nil
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, resource string) error {
	kind, actor := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, actor = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, actor, action, resource)
	return err
}

// Checkout starts a subscription checkout for plan and returns the provider's hosted page URL. The browser is only
// redirected there; the plan changes later, when the provider's signed webhook arrives.
func (s *Service) Checkout(ctx context.Context, p *auth.Principal, plan string) (string, error) {
	if !p.Can(rbac.BillingManage) {
		return "", auth.ErrForbidden
	}
	if s.sessions == nil {
		return "", ErrNotConfigured
	}
	price, ok := s.prices[plan]
	if !ok {
		return "", fmt.Errorf("%w: that plan cannot be bought here", ErrInvalid)
	}
	var current, status, customer string
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT plan_id FROM tenants WHERE id = $1`, p.TenantID).Scan(&current); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT status, COALESCE(provider_customer_id, '') FROM subscriptions`).Scan(&status, &customer); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if (status == "active" || status == "trialing" || status == "past_due") && customer != "" {
			return fmt.Errorf("%w: this team already has a subscription; change it from the billing portal", ErrInvalid)
		}
		return s.audit(ctx, tx, p, "billing.checkout.start", "plan/"+plan)
	})
	if err != nil {
		return "", err
	}
	return s.sessions.Checkout(ctx, CheckoutParams{TenantID: p.TenantID, PriceID: price, CustomerID: customer, SuccessURL: s.origin + "/billing?checkout=success", CancelURL: s.origin + "/billing?checkout=cancelled"})
}

// Portal returns the provider's customer portal URL (change plan, payment method, invoices, cancel).
func (s *Service) Portal(ctx context.Context, p *auth.Principal) (string, error) {
	if !p.Can(rbac.BillingManage) {
		return "", auth.ErrForbidden
	}
	if s.sessions == nil {
		return "", ErrNotConfigured
	}
	var customer string
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(provider_customer_id, '') FROM subscriptions`).Scan(&customer); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if customer == "" {
			return ErrNoCustomer
		}
		return s.audit(ctx, tx, p, "billing.portal.open", "billing")
	})
	if err != nil {
		return "", err
	}
	return s.sessions.Portal(ctx, customer, s.origin+"/billing")
}
