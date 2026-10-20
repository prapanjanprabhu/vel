package config_test

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/vel-app/vel/api/internal/config"
)

func env(vars map[string]string, files map[string]string) config.Env {
	return config.Env{
		Getenv: func(k string) string { return vars[k] },
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v + "\n"), nil
			}
			return nil, errors.New("no such file")
		},
	}
}

func good() map[string]string {
	return map[string]string{
		"VEL_API_DSN":        "postgres://vel_api@db/vel",
		"VEL_BASE_ORIGIN":    "https://app.example.com",
		"VEL_KEYRING":        "k1:" + strings.Repeat("ab", 32),
		"VEL_KEYRING_ACTIVE": "k1",
		"VEL_CSRF_KEY":       hex.EncodeToString(make([]byte, 32)),
	}
}

func TestLoadValid(t *testing.T) {
	v := good()
	v["VEL_TRUSTED_PROXIES"] = "10.0.0.0/8, 172.16.0.0/12"
	cfg, err := config.LoadAPI(env(v, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.BaseOrigin != "https://app.example.com" || cfg.Auth.RPID != "app.example.com" || cfg.Auth.InsecureCookies {
		t.Fatalf("auth config: %+v", cfg.Auth)
	}
	if len(cfg.Auth.TrustedProxies) != 2 || cfg.Addr != "127.0.0.1:8080" {
		t.Fatalf("proxies/addr: %+v %s", cfg.Auth.TrustedProxies, cfg.Addr)
	}
}

func TestSecretsMayComeFromFiles(t *testing.T) {
	v := good()
	delete(v, "VEL_API_DSN")
	v["VEL_API_DSN_FILE"] = "/run/secrets/dsn"
	cfg, err := config.LoadAPI(env(v, map[string]string{"/run/secrets/dsn": "postgres://vel_api:pw@db/vel"}))
	if err != nil || cfg.DSN != "postgres://vel_api:pw@db/vel" {
		t.Fatalf("file secret: %v %q", err, cfg.DSN)
	}
	v["VEL_API_DSN_FILE"] = "/missing"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("missing secret file accepted")
	}
}

func TestRejectsBadConfiguration(t *testing.T) {
	cases := map[string]func(map[string]string){
		"missing dsn":          func(v map[string]string) { delete(v, "VEL_API_DSN") },
		"missing keyring":      func(v map[string]string) { delete(v, "VEL_KEYRING") },
		"short csrf key":       func(v map[string]string) { v["VEL_CSRF_KEY"] = "abcd" },
		"non-hex csrf key":     func(v map[string]string) { v["VEL_CSRF_KEY"] = strings.Repeat("zz", 32) },
		"http origin":          func(v map[string]string) { v["VEL_BASE_ORIGIN"] = "http://app.example.com" },
		"origin with path":     func(v map[string]string) { v["VEL_BASE_ORIGIN"] = "https://app.example.com/app" },
		"origin with userinfo": func(v map[string]string) { v["VEL_BASE_ORIGIN"] = "https://u:p@app.example.com" },
		"bad active key":       func(v map[string]string) { v["VEL_KEYRING_ACTIVE"] = "k9" },
		"bad proxy cidr":       func(v map[string]string) { v["VEL_TRUSTED_PROXIES"] = "not-a-cidr" },
		"insecure on a public host": func(v map[string]string) {
			v["VEL_INSECURE_COOKIES"] = "1"
		},
	}
	for name, mutate := range cases {
		v := good()
		mutate(v)
		if _, err := config.LoadAPI(env(v, nil)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInsecureCookiesOnlyForLocalhost(t *testing.T) {
	v := good()
	v["VEL_BASE_ORIGIN"] = "http://localhost:3000"
	v["VEL_INSECURE_COOKIES"] = "1"
	cfg, err := config.LoadAPI(env(v, nil))
	if err != nil || !cfg.Auth.InsecureCookies || cfg.Auth.RPID != "localhost" {
		t.Fatalf("localhost dev config: %v %+v", err, cfg)
	}
}

func TestSchedulerAndGatewayConfig(t *testing.T) {
	cfg, err := config.LoadAPI(env(good(), nil))
	if err != nil || cfg.SchedulerEnabled() {
		t.Fatalf("scheduler must be off without VEL_SYSTEM_DSN: %v", err)
	}

	v := good()
	v["VEL_SYSTEM_DSN"] = "postgres://vel_system@db/vel"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("system DSN without gateway certificates accepted")
	}
	v["VEL_GATEWAY_CERT"], v["VEL_GATEWAY_KEY"], v["VEL_GATEWAY_CLIENT_CA"] = "/c/server.crt", "/c/server.key", "/c/ca.crt"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("scheduler without a link signing key accepted")
	}
	v["VEL_LINK_KEY"] = "abcd"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("short link key accepted")
	}
	v["VEL_LINK_KEY"] = strings.Repeat("cd", 32)
	v["VEL_LINK_KEY_PREVIOUS"] = strings.Repeat("ef", 32)
	cfg, err = config.LoadAPI(env(v, nil))
	if err != nil || !cfg.SchedulerEnabled() || cfg.GatewayAddr != "127.0.0.1:8443" || cfg.GatewayClientCA != "/c/ca.crt" || len(cfg.LinkKey) != 32 || len(cfg.LinkKeyPrevious) != 1 {
		t.Fatalf("gateway config: %v %+v", err, cfg)
	}
	v["VEL_GATEWAY_ADDR"] = "127.0.0.1:8080"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("gateway on the same address as the public API accepted")
	}
	delete(v, "VEL_GATEWAY_KEY")
	v["VEL_GATEWAY_ADDR"] = "10.8.0.1:8443"
	if _, err := config.LoadAPI(env(v, nil)); err == nil {
		t.Fatal("missing gateway key accepted")
	}
}

func TestSMTPConfig(t *testing.T) {
	cfg, err := config.LoadAPI(env(good(), nil))
	if err != nil || cfg.SMTP != nil {
		t.Fatalf("SMTP must be optional: %v", err)
	}
	v := good()
	v["VEL_SMTP_ADDR"], v["VEL_SMTP_FROM"] = "smtp.example.com:587", "Vel <alerts@example.com>"
	v["VEL_SMTP_USERNAME"], v["VEL_SMTP_PASSWORD_FILE"] = "apikey", "/run/secrets/smtp"
	cfg, err = config.LoadAPI(env(v, map[string]string{"/run/secrets/smtp": "s3cret"}))
	if err != nil || cfg.SMTP == nil || cfg.SMTP.Password != "s3cret" || cfg.SMTP.TLS != "starttls" || cfg.SMTP.Domain != "example.com" {
		t.Fatalf("smtp: %v %+v", err, cfg.SMTP)
	}
	for name, mutate := range map[string]func(map[string]string){
		"missing from":        func(m map[string]string) { delete(m, "VEL_SMTP_FROM") },
		"plaintext to remote": func(m map[string]string) { m["VEL_SMTP_TLS"] = "none" },
		"bad address":         func(m map[string]string) { m["VEL_SMTP_ADDR"] = "smtp.example.com" },
		"unreadable password": func(m map[string]string) { m["VEL_SMTP_PASSWORD_FILE"] = "/missing" },
	} {
		w := map[string]string{}
		for k, val := range v {
			w[k] = val
		}
		mutate(w)
		if _, err := config.LoadAPI(env(w, map[string]string{"/run/secrets/smtp": "s3cret"})); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAuditAnchoringConfig(t *testing.T) {
	v := good()
	cfg, err := config.LoadAPI(env(v, nil))
	if err != nil || len(cfg.AuditCalendars) != 0 || cfg.AuditBitcoinAPI != "https://blockstream.info" {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	v["VEL_AUDIT_CALENDARS"] = "https://alice.btc.calendar.opentimestamps.org/, https://bob.btc.calendar.opentimestamps.org"
	v["VEL_AUDIT_BITCOIN_API"] = "off"
	cfg, err = config.LoadAPI(env(v, nil))
	if err != nil || len(cfg.AuditCalendars) != 2 || cfg.AuditCalendars[0] != "https://alice.btc.calendar.opentimestamps.org" || cfg.AuditBitcoinAPI != "off" {
		t.Fatalf("configured: %+v %v", cfg, err)
	}
	for _, bad := range []map[string]string{
		{"VEL_AUDIT_CALENDARS": "http://insecure.example"},
		{"VEL_AUDIT_CALENDARS": "https://user:pw@cal.example"},
		{"VEL_AUDIT_CALENDARS": "https://cal.example?x=1"},
		{"VEL_AUDIT_CALENDARS": "ftp://cal.example"},
		{"VEL_AUDIT_BITCOIN_API": "http://insecure.example"},
		{"VEL_AUDIT_BITCOIN_API": "nonsense"},
	} {
		v := good()
		for k, val := range bad {
			v[k] = val
		}
		if _, err := config.LoadAPI(env(v, nil)); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}

func TestSecurityWatchConfig(t *testing.T) {
	v := good()
	cfg, err := config.LoadAPI(env(v, nil))
	if err != nil || cfg.SecurityCTAPI != "https://crt.sh" || cfg.SecurityRDAPBootstrap != "https://data.iana.org/rdap/dns.json" {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	v["VEL_CT_API"] = "https://ct.example.test"
	if cfg, err = config.LoadAPI(env(v, nil)); err != nil || cfg.SecurityCTAPI != "https://ct.example.test" {
		t.Fatalf("configured: %+v %v", cfg, err)
	}
	for _, bad := range []map[string]string{
		{"VEL_CT_API": "http://crt.sh"}, {"VEL_CT_API": "https://u:p@crt.sh"}, {"VEL_RDAP_BOOTSTRAP": "ftp://x"}, {"VEL_RDAP_BOOTSTRAP": "nonsense"},
	} {
		v := good()
		for k, val := range bad {
			v[k] = val
		}
		if _, err := config.LoadAPI(env(v, nil)); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}

func TestBillingConfig(t *testing.T) {
	cfg, err := config.LoadAPI(env(good(), nil))
	if err != nil || len(cfg.BillingWebhookSecrets) != 0 || len(cfg.BillingPrices) != 0 || cfg.BillingAPI != "https://api.stripe.com" {
		t.Fatalf("billing must be off by default: %+v %v", cfg, err)
	}
	v := good()
	v["VEL_STRIPE_WEBHOOK_SECRETS"] = "whsec_aaaaaaaaaaaaaaaa, whsec_bbbbbbbbbbbbbbbb"
	v["VEL_STRIPE_PRICES"] = "team=price_1, scale=price_2"
	v["VEL_STRIPE_SECRET_KEY"] = "restricted-key-for-tests"
	cfg, err = config.LoadAPI(env(v, nil))
	if err != nil || len(cfg.BillingWebhookSecrets) != 2 || cfg.BillingPrices["scale"] != "price_2" || cfg.BillingSecretKey == "" {
		t.Fatalf("configured: %+v %v", cfg, err)
	}
	for _, bad := range []map[string]string{
		{"VEL_STRIPE_WEBHOOK_SECRETS": "short"}, {"VEL_STRIPE_PRICES": "team"}, {"VEL_STRIPE_PRICES": "free=price_x"}, {"VEL_STRIPE_PRICES": "=price_x"},
		{"VEL_STRIPE_API": "http://api.stripe.test"}, {"VEL_STRIPE_API": "https://u:p@api.stripe.test"},
	} {
		v := good()
		for k, val := range bad {
			v[k] = val
		}
		if _, err := config.LoadAPI(env(v, nil)); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}
