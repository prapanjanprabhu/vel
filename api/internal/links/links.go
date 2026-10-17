// Package links implements signed, single-use, expiring acknowledge/resolve links that are embedded in alert
// messages (e-mail, Telegram, Slack, webhooks) so on-call staff can act from their phone without logging in.
//
// Design (abuse case A8):
//   - A link is "<id>.<expiry>.<signature>". The signature is HMAC-SHA256 over the link id, the tenant, the
//     incident, the action and the expiry, using a server key that is separate from every other key, so a link
//     cannot be forged, retargeted at another incident, or have its expiry extended.
//   - The id refers to a row in signed_links that records tenant, incident, action and single-use state; the row
//     is claimed atomically (UPDATE ... WHERE used_at IS NULL AND expires_at > now), so a link works once even
//     under parallel requests.
//   - A GET only shows a confirmation page. Only a POST performs the action. Mail scanners, link previewers and
//     browsers prefetch GETs; they must never acknowledge an incident.
//   - Pages are served with no-store, no-referrer (the token is in the URL), a nonce-based CSP and no scripts.
package links

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/incidents"
)

// Actions a link can perform.
const (
	Acknowledge = "acknowledge"
	Resolve     = "resolve"
)

// TTL is how long a link stays valid.
const TTL = 12 * time.Hour

// Errors. The HTTP layer deliberately shows the same page for ErrInvalid and ErrExpired-style failures where
// distinguishing them would help an attacker; ErrUsed is shown separately because the legitimate recipient needs it.
var (
	ErrInvalid = errors.New("invalid or expired link")
	ErrUsed    = errors.New("link already used")
)

var linkNamespace = uuid.MustParse("6c1d3d1e-8b0a-4a39-9d40-2f7c5a3a9e11")

// Signer creates and verifies link signatures. Keys[0] signs; every key verifies (rotation overlap).
type Signer struct{ keys [][]byte }

// NewSigner requires 32-byte-or-longer keys.
func NewSigner(current []byte, previous ...[]byte) (*Signer, error) {
	all := append([][]byte{current}, previous...)
	for _, k := range all {
		if len(k) < 32 {
			return nil, errors.New("links: signing keys must be at least 32 bytes")
		}
	}
	return &Signer{keys: all}, nil
}

func mac(key []byte, id, tenant, incident uuid.UUID, action string, expiry int64) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(m, "vel-link|v1|%s|%s|%s|%s|%d", id, tenant, incident, action, expiry) // hash.Hash writes never fail
	return m.Sum(nil)
}

// Token renders a link token for a stored link.
func (s *Signer) Token(id, tenant, incident uuid.UUID, action string, expires time.Time) string {
	exp := expires.Unix()
	sig := mac(s.keys[0], id, tenant, incident, action, exp)
	return id.String() + "." + strconv.FormatInt(exp, 10) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// split parses the token structure without trusting it.
func split(token string) (id uuid.UUID, expiry int64, sig []byte, err error) {
	if len(token) > 200 {
		return uuid.Nil, 0, nil, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return uuid.Nil, 0, nil, ErrInvalid
	}
	if id, err = uuid.Parse(parts[0]); err != nil || id.String() != parts[0] {
		return uuid.Nil, 0, nil, ErrInvalid
	}
	if expiry, err = strconv.ParseInt(parts[1], 10, 64); err != nil || expiry <= 0 {
		return uuid.Nil, 0, nil, ErrInvalid
	}
	if sig, err = base64.RawURLEncoding.DecodeString(parts[2]); err != nil || len(sig) != sha256.Size {
		return uuid.Nil, 0, nil, ErrInvalid
	}
	return id, expiry, sig, nil
}

// valid reports whether sig matches the row's fields under any known key (constant-time).
func (s *Signer) valid(id, tenant, incident uuid.UUID, action string, expiry int64, sig []byte) bool {
	ok := false
	for _, k := range s.keys {
		if hmac.Equal(mac(k, id, tenant, incident, action, expiry), sig) {
			ok = true // keep looping so timing does not reveal which key matched
		}
	}
	return ok
}

// Service stores and redeems links as the system role.
type Service struct {
	pool      *pgxpool.Pool
	signer    *Signer
	incidents *incidents.Service // must run on the system pool
	now       func() time.Time
}

// NewService creates a Service. inc must be an incidents.Service backed by the system pool.
func NewService(pool *pgxpool.Pool, signer *Signer, inc *incidents.Service) *Service {
	return &Service{pool: pool, signer: signer, incidents: inc, now: time.Now}
}

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Issue creates (idempotently, keyed by delivery and action) a link and returns its token. It is called while a
// delivery is being rendered, so retries of the same delivery reuse the same link.
func (s *Service) Issue(ctx context.Context, tx pgx.Tx, tenantID, incidentID, deliveryID uuid.UUID, action, recipient string, issuedAt time.Time) (string, error) {
	if action != Acknowledge && action != Resolve {
		return "", errors.New("links: unknown action")
	}
	id := uuid.NewSHA1(linkNamespace, []byte(deliveryID.String()+"|"+action))
	expires := issuedAt.Add(TTL).Truncate(time.Second)
	if _, err := tx.Exec(ctx, `INSERT INTO signed_links (id, tenant_id, incident_id, action, recipient_ref, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO NOTHING`, id, tenantID, incidentID, action, recipient, expires, issuedAt); err != nil {
		return "", err
	}
	var stored time.Time
	if err := tx.QueryRow(ctx, `SELECT expires_at FROM signed_links WHERE id = $1`, id).Scan(&stored); err != nil {
		return "", err
	}
	return s.signer.Token(id, tenantID, incidentID, action, stored), nil
}

// Preview is what the confirmation page shows.
type Preview struct {
	Action        string
	IncidentTitle string
	IncidentState string
	ExpiresAt     time.Time
	Used          bool
}

type row struct {
	id, tenant, incident uuid.UUID
	action               string
	expires              time.Time
	used                 *time.Time
}

// load verifies the signature against the stored row. Unknown ids and bad signatures both yield ErrInvalid.
func (s *Service) load(ctx context.Context, token string) (*row, error) {
	id, expiry, sig, err := split(token)
	if err != nil {
		return nil, err
	}
	var r row
	err = s.pool.QueryRow(ctx, `SELECT id, tenant_id, incident_id, action, expires_at, used_at FROM signed_links WHERE id = $1`, id).
		Scan(&r.id, &r.tenant, &r.incident, &r.action, &r.expires, &r.used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if r.expires.Unix() != expiry || !s.signer.valid(r.id, r.tenant, r.incident, r.action, expiry, sig) {
		return nil, ErrInvalid
	}
	return &r, nil
}

// Preview describes a link without changing anything.
func (s *Service) Preview(ctx context.Context, token string) (*Preview, error) {
	r, err := s.load(ctx, token)
	if err != nil {
		return nil, err
	}
	if !r.expires.After(s.now()) {
		return nil, ErrInvalid
	}
	p := &Preview{Action: r.action, ExpiresAt: r.expires, Used: r.used != nil}
	if err := s.pool.QueryRow(ctx, `SELECT title, state FROM incidents WHERE id = $1`, r.incident).Scan(&p.IncidentTitle, &p.IncidentState); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrInvalid
		}
		return nil, err
	}
	return p, nil
}

// Result is the outcome of redeeming a link.
type Result struct {
	Action  string
	State   string // incident state after the action
	Applied bool   // false if the incident was already past this action
}

// Redeem performs the link's action once. The row is claimed first; if the incident has meanwhile moved on (for
// example somebody acknowledged it already) the link is still consumed and the result says so.
func (s *Service) Redeem(ctx context.Context, token string) (*Result, error) {
	r, err := s.load(ctx, token)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var tenantID, incidentID uuid.UUID
	var action string
	err = s.pool.QueryRow(ctx, `UPDATE signed_links SET used_at = $2 WHERE id = $1 AND used_at IS NULL AND expires_at > $2 RETURNING tenant_id, incident_id, action`, r.id, now).
		Scan(&tenantID, &incidentID, &action)
	if errors.Is(err, pgx.ErrNoRows) {
		// The signature is valid, so the claim failed for one of two reasons: the link expired, or another
		// request used it between our check and our claim.
		if !r.expires.After(now) {
			return nil, ErrInvalid
		}
		return nil, ErrUsed
	}
	if err != nil {
		return nil, err
	}
	to := incidents.StateAcknowledged
	if action == Resolve {
		to = incidents.StateResolved
	}
	inc, err := s.incidents.Transition(ctx, tenantID, incidentID, to, incidents.Actor{Kind: "link", ID: r.id}, "Via signed link from an alert message.")
	switch {
	case err == nil:
		return &Result{Action: action, State: inc.State, Applied: true}, nil
	case errors.Is(err, incidents.ErrInvalidTransition), errors.Is(err, incidents.ErrNotFound):
		var state string
		if e := s.pool.QueryRow(ctx, `SELECT state FROM incidents WHERE id = $1`, incidentID).Scan(&state); e != nil {
			state = "unknown"
		}
		return &Result{Action: action, State: state, Applied: false}, nil
	}
	return nil, err
}
