// Package billing keeps a team's plan in step with its payment provider (ADR-0027). The provider's signed webhooks
// are the only thing that can change a subscription; nothing the browser sends is believed. Checkout and customer
// portal sessions are created server-side and only redirect the user to the provider.
//
// The wire formats below follow Stripe's documented webhook signature scheme and the subscription/invoice event
// objects. They are tested against fixtures written from that documentation, not against a live Stripe account;
// verify with Stripe's test mode and `stripe listen` before going live (see docs/billing.md).
package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Signature tolerance: events older than this are refused, which bounds replay of a captured webhook.
const SignatureTolerance = 5 * time.Minute

// Errors from signature verification. The HTTP layer never reveals which one occurred.
var (
	ErrNoSecret         = errors.New("no webhook secret configured")
	ErrBadSignature     = errors.New("signature does not match")
	ErrSignatureMissing = errors.New("signature header missing or malformed")
	ErrSignatureStale   = errors.New("signature timestamp outside the tolerance")
)

// Sign computes the Stripe-style header value for a payload: "t=<unix>,v1=<hex hmac-sha256(secret, t.payload)>".
// It exists for tests and the local webhook simulator.
func Sign(secret string, at time.Time, payload []byte) string {
	t := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t))
	mac.Write([]byte("."))
	mac.Write(payload)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature checks a Stripe-Signature header against every configured secret (several during rotation).
// The payload must be the exact bytes received. All comparisons are constant-time.
func VerifySignature(secrets []string, header string, payload []byte, now time.Time) error {
	if len(secrets) == 0 {
		return ErrNoSecret
	}
	var ts int64
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return ErrSignatureMissing
			}
			ts = n
		case "v1":
			if b, err := hex.DecodeString(v); err == nil && len(b) == sha256.Size {
				sigs = append(sigs, b)
			}
		}
	}
	if ts == 0 || len(sigs) == 0 {
		return ErrSignatureMissing
	}
	age := now.Sub(time.Unix(ts, 0))
	if age > SignatureTolerance || age < -SignatureTolerance {
		return ErrSignatureStale
	}
	signed := []byte(strconv.FormatInt(ts, 10) + "." + string(payload))
	matched := false
	for _, secret := range secrets {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(signed)
		want := mac.Sum(nil)
		for _, got := range sigs {
			if hmac.Equal(want, got) {
				matched = true // keep looping: the work done must not depend on which secret matched
			}
		}
	}
	if !matched {
		return ErrBadSignature
	}
	return nil
}

// Event is the part of a provider event Vel uses. Everything else in the payload is discarded.
type Event struct {
	ID      string    `json:"id"`
	Type    string    `json:"type"`
	Created time.Time `json:"-"`
	Object  Object    `json:"-"`
}

// Object is the relevant subset of a subscription or invoice object.
type Object struct {
	ID                string
	Customer          string
	Subscription      string // for invoices: the subscription they belong to
	Status            string
	PriceID           string
	CurrentPeriodEnd  time.Time
	CancelAtPeriodEnd bool
	TenantID          string // metadata.tenant_id, set when the checkout session is created
}

type rawEvent struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Created int64  `json:"created"`
	Data    struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

type rawObject struct {
	ID                string            `json:"id"`
	Customer          string            `json:"customer"`
	Subscription      string            `json:"subscription"`
	Status            string            `json:"status"`
	CurrentPeriodEnd  int64             `json:"current_period_end"`
	CancelAtPeriodEnd bool              `json:"cancel_at_period_end"`
	Metadata          map[string]string `json:"metadata"`
	Items             struct {
		Data []struct {
			CurrentPeriodEnd int64 `json:"current_period_end"` // newer API versions keep the period on the item
			Price            struct {
				ID string `json:"id"`
			} `json:"price"`
		} `json:"data"`
	} `json:"items"`
	Parent struct {
		SubscriptionDetails struct {
			Subscription string `json:"subscription"`
		} `json:"subscription_details"`
	} `json:"parent"`
}

// ParseEvent extracts the fields Vel needs. Unknown event types parse fine (they are ignored later).
func ParseEvent(payload []byte) (*Event, error) {
	var re rawEvent
	if err := json.Unmarshal(payload, &re); err != nil {
		return nil, errors.New("event is not valid JSON")
	}
	if re.ID == "" || len(re.ID) > 100 || re.Type == "" || len(re.Type) > 100 || re.Created <= 0 {
		return nil, errors.New("event lacks an id, type or timestamp")
	}
	ev := &Event{ID: re.ID, Type: re.Type, Created: time.Unix(re.Created, 0).UTC()}
	if len(re.Data.Object) == 0 {
		return ev, nil
	}
	var ro rawObject
	if err := json.Unmarshal(re.Data.Object, &ro); err != nil {
		return nil, errors.New("event object is not valid")
	}
	o := Object{ID: ro.ID, Customer: ro.Customer, Subscription: ro.Subscription, Status: ro.Status, CancelAtPeriodEnd: ro.CancelAtPeriodEnd, TenantID: ro.Metadata["tenant_id"]}
	if o.Subscription == "" {
		o.Subscription = ro.Parent.SubscriptionDetails.Subscription
	}
	end := ro.CurrentPeriodEnd
	if len(ro.Items.Data) > 0 {
		o.PriceID = ro.Items.Data[0].Price.ID
		if end == 0 {
			end = ro.Items.Data[0].CurrentPeriodEnd
		}
	}
	if end > 0 {
		o.CurrentPeriodEnd = time.Unix(end, 0).UTC()
	}
	for _, f := range []string{o.ID, o.Customer, o.Subscription, o.PriceID, o.TenantID} {
		if len(f) > 120 {
			return nil, fmt.Errorf("event field too long")
		}
	}
	ev.Object = o
	return ev, nil
}
