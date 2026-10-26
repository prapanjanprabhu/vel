package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/envelope"
)

func TestRewrapMovesEverythingToTheNewKeyAndOnlyThen(t *testing.T) {
	h := apitest.New(t)
	ctx := context.Background()
	a := h.User("a@example.test", "Team A")
	h.User("b@example.test", "Team B")
	// A confirmed TOTP credential gives us a KEK-encrypted secret besides the wrapped data keys.
	if r := a.Do("POST", "/v1/auth/totp/enroll", nil); r.Code != 200 {
		t.Fatalf("enroll: %d %s", r.Code, r.Body)
	}

	k2 := bytes.Repeat([]byte{7}, 32)
	both, err := envelope.NewKeyring("k2", map[string][]byte{"k1": h.Keys["k1"], "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)

	dry, err := Run(ctx, h.Env.Admin, both, true, log)
	if err != nil || dry.Rewrapped != 0 || dry.Before["k1"] < 3 || dry.Before["k2"] != 0 {
		t.Fatalf("dry run must only count: %+v %v", dry, err)
	}
	var stillK1 int
	_ = h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM totp_credentials WHERE key_id = 'k1'`).Scan(&stillK1)
	if stillK1 != 1 {
		t.Fatalf("the dry run changed data: %d", stillK1)
	}

	st, err := Run(ctx, h.Env.Admin, both, false, log)
	if err != nil || st.Failed != 0 || st.Rewrapped != dry.Before["k1"] {
		t.Fatalf("rewrap: %+v %v (wanted %d)", st, err, dry.Before["k1"])
	}
	again, err := Run(ctx, h.Env.Admin, both, false, log)
	if err != nil || again.Rewrapped != 0 || again.Before["k1"] != 0 || again.Before["k2"] != dry.Before["k1"] {
		t.Fatalf("second run must find nothing to do: %+v %v", again, err)
	}

	// With only the new key, everything still opens: the old key can now be retired safely.
	only2, _ := envelope.NewKeyring("k2", map[string][]byte{"k2": k2})
	rows, err := h.Env.Admin.Query(ctx, `SELECT id, dek_wrapped FROM tenants WHERE dek_wrapped IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var id uuid.UUID
		var w []byte
		_ = rows.Scan(&id, &w)
		if _, err := only2.UnwrapDEK(id.String(), w); err != nil {
			t.Errorf("tenant %s: data key unreadable with the new key alone: %v", id, err)
		}
		n++
	}
	rows.Close()
	if n < 2 {
		t.Fatalf("only %d data keys checked", n)
	}
	var user uuid.UUID
	var secret []byte
	if err := h.Env.Admin.QueryRow(ctx, `SELECT user_id, secret_enc FROM totp_credentials`).Scan(&user, &secret); err != nil {
		t.Fatal(err)
	}
	if _, err := only2.Open(secret, []byte("totp|"+user.String())); err != nil {
		t.Fatalf("TOTP secret unreadable with the new key alone: %v", err)
	}
	// The sign-in still works end to end after the rotation, with the old key gone from the server's point of view.
	if r := a.Do("GET", "/v1/me", nil); r.Code != 200 {
		t.Fatalf("session after rotation: %d", r.Code)
	}

	// A keyring that no longer contains the old key cannot re-wrap what is still under it: it reports, never guesses.
	h2 := apitest.New(t)
	h2.User("c@example.test", "Team C")
	orphan, _ := envelope.NewKeyring("k2", map[string][]byte{"k2": k2})
	bad, err := Run(ctx, h2.Env.Admin, orphan, false, log)
	if err != nil || bad.Failed == 0 || bad.Rewrapped != 0 {
		t.Fatalf("an unknown old key must be reported as a failure: %+v %v", bad, err)
	}
}

func TestUsageAndMissingConfiguration(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run(nil, &out, &errw); code != 2 || !strings.Contains(errw.String(), "usage") {
		t.Fatalf("no arguments: %d %s", code, errw.String())
	}
	t.Setenv("VEL_KEYRING", "")
	t.Setenv("VEL_KEYRING_ACTIVE", "")
	errw.Reset()
	if code := run([]string{"status"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "VEL_KEYRING") {
		t.Fatalf("missing keyring: %d %s", code, errw.String())
	}
	t.Setenv("VEL_KEYRING", "k1:"+strings.Repeat("ab", 32))
	t.Setenv("VEL_KEYRING_ACTIVE", "k1")
	t.Setenv("VEL_MIGRATE_DSN", "")
	errw.Reset()
	if code := run([]string{"rewrap"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "VEL_MIGRATE_DSN") {
		t.Fatalf("missing dsn: %d %s", code, errw.String())
	}
	if code := run([]string{"explode"}, &out, &errw); code != 2 {
		t.Fatalf("unknown command: %d", code)
	}
}
