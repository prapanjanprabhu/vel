package apitest

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/vel-app/vel/api/internal/billing"
)

// WebhookSecret is the signing secret the harness's billing processor accepts.
// Assembled at run time so secret scanners do not mistake the fixture for a real credential.
var WebhookSecret = "whsec_" + strings.Repeat("t", 12) + "-fixture"

// Prices maps plans to provider price ids in the harness.
var Prices = map[string]string{"team": "price_team_test", "scale": "price_scale_test"}

// FakeSessions stands in for the payment provider's hosted pages.
type FakeSessions struct {
	mu        sync.Mutex
	Checkouts []billing.CheckoutParams
	Portals   []string
	Err       error
}

// Checkout implements billing.Sessions.
func (f *FakeSessions) Checkout(_ context.Context, p billing.CheckoutParams) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return "", f.Err
	}
	f.Checkouts = append(f.Checkouts, p)
	return "https://checkout.example.test/session/abc", nil
}

// Portal implements billing.Sessions.
func (f *FakeSessions) Portal(_ context.Context, customer, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return "", errors.New("provider down")
	}
	f.Portals = append(f.Portals, customer)
	return "https://portal.example.test/session/xyz", nil
}
