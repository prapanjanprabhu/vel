// Package config loads the API's settings from the environment. Every secret can be supplied either
// directly (VEL_X) or as a file path (VEL_X_FILE), which is how Docker/Compose secrets and sops-decrypted
// files are delivered; values are never logged.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/vel-app/vel/api/internal/alerting/send"
	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/envelope"
)

// Env abstracts the process environment for testing.
type Env struct {
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
}

// OSEnv reads the real environment.
func OSEnv() Env { return Env{Getenv: os.Getenv, ReadFile: os.ReadFile} }

// API is the validated configuration of the API process.
type API struct {
	Addr        string
	MetricsAddr string // optional private address for /metrics (VEL_METRICS_ADDR); empty = off
	DSN         string
	Auth        auth.Config
	Keyring     *envelope.Keyring

	// Scheduler and worker gateway (enabled when VEL_SYSTEM_DSN is set).
	SystemDSN       string // role vel_system
	GatewayAddr     string // private address, reachable only over WireGuard
	GatewayCert     string // server certificate (PEM file)
	GatewayKey      string // server private key (PEM file)
	GatewayClientCA string // CA that signs worker certificates (PEM file)

	// SMTP is the outgoing mail server for e-mail alerts; nil disables e-mail channels.
	SMTP *send.SMTPConfig

	// LinkKey signs acknowledge/resolve links (required with the scheduler); LinkKeyPrevious still verifies
	// links issued before a rotation.
	LinkKey         []byte
	LinkKeyPrevious [][]byte

	// StatusPageHost is the shared public status host (VEL_STATUSPAGE_HOST). It and the app host can never be
	// claimed as customer custom domains.
	StatusPageHost string

	// AuditCalendars are the OpenTimestamps calendar servers that hourly audit batches are stamped with
	// (VEL_AUDIT_CALENDARS, comma separated https URLs). Empty disables stamping; batches are still built.
	AuditCalendars []string
	// AuditBitcoinAPI is an Esplora-compatible API used to check Bitcoin attestations against block headers
	// (VEL_AUDIT_BITCOIN_API, default https://blockstream.info, "off" to trust the calendars' word).
	AuditBitcoinAPI string
	// SecurityCTAPI is the crt.sh-compatible Certificate Transparency search used by the security watch
	// (VEL_CT_API, default https://crt.sh). SecurityRDAPBootstrap is the IANA RDAP bootstrap file
	// (VEL_RDAP_BOOTSTRAP, default https://data.iana.org/rdap/dns.json). Both are passive third-party services.
	SecurityCTAPI, SecurityRDAPBootstrap string
	// Billing (optional; ADR-0027). Empty webhook secrets disable the webhook; without a secret key and prices the
	// checkout and portal calls are unavailable and plans are managed by the operator.
	//   VEL_STRIPE_WEBHOOK_SECRETS  comma-separated signing secrets (several during rotation)
	//   VEL_STRIPE_SECRET_KEY       API key used to create checkout and portal sessions
	//   VEL_STRIPE_PRICES           plan=price pairs, e.g. team=price_abc,scale=price_def
	//   VEL_STRIPE_API              API base (default https://api.stripe.com)
	BillingWebhookSecrets []string
	BillingSecretKey      string
	BillingPrices         map[string]string
	BillingAPI            string
}

// SchedulerEnabled reports whether this process should run the scheduler and worker gateway.
func (c *API) SchedulerEnabled() bool { return c.SystemDSN != "" }

func (e Env) value(name string) (string, error) {
	if path := e.Getenv(name + "_FILE"); path != "" {
		b, err := e.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(e.Getenv(name)), nil
}

func (e Env) required(name string) (string, error) {
	v, err := e.value(name)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("%s (or %s_FILE) is required", name, name)
	}
	return v, nil
}

// LoadAPI builds and validates the API configuration.
func LoadAPI(e Env) (*API, error) {
	var errs []error
	req := func(name string) string {
		v, err := e.required(name)
		if err != nil {
			errs = append(errs, err)
		}
		return v
	}

	cfg := &API{Addr: "127.0.0.1:8080", Auth: auth.DefaultConfig()}
	if v := e.Getenv("VEL_API_ADDR"); v != "" {
		cfg.Addr = v
	}
	cfg.MetricsAddr = strings.TrimSpace(e.Getenv("VEL_METRICS_ADDR"))
	if cfg.MetricsAddr != "" && cfg.MetricsAddr == cfg.Addr {
		errs = append(errs, errors.New("VEL_METRICS_ADDR must differ from VEL_API_ADDR: metrics are never served on the public listener"))
	}
	cfg.DSN = req("VEL_API_DSN")
	origin := req("VEL_BASE_ORIGIN")
	keyring, active := req("VEL_KEYRING"), req("VEL_KEYRING_ACTIVE")
	csrf := req("VEL_CSRF_KEY")
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("VEL_BASE_ORIGIN must be a bare origin such as https://app.example.com")
	}
	cfg.Auth.BaseOrigin = u.Scheme + "://" + u.Host
	cfg.Auth.RPID = u.Hostname()
	if v := e.Getenv("VEL_RP_ID"); v != "" {
		cfg.Auth.RPID = v
	}
	cfg.StatusPageHost = strings.ToLower(strings.TrimSpace(e.Getenv("VEL_STATUSPAGE_HOST")))
	for _, u := range strings.Split(e.Getenv("VEL_AUDIT_CALENDARS"), ",") {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" || pu.User != nil || pu.RawQuery != "" {
			return nil, errors.New("VEL_AUDIT_CALENDARS entries must be plain https URLs")
		}
		cfg.AuditCalendars = append(cfg.AuditCalendars, strings.TrimRight(u, "/"))
	}
	cfg.AuditBitcoinAPI = strings.TrimSpace(e.Getenv("VEL_AUDIT_BITCOIN_API"))
	if cfg.AuditBitcoinAPI == "" {
		cfg.AuditBitcoinAPI = "https://blockstream.info"
	}
	if pu, err := url.Parse(cfg.AuditBitcoinAPI); cfg.AuditBitcoinAPI != "off" && (err != nil || pu.Scheme != "https" || pu.Host == "") {
		return nil, errors.New("VEL_AUDIT_BITCOIN_API must be an https URL or \"off\"")
	}
	for _, v := range []struct {
		env, def string
		dst      *string
	}{{"VEL_CT_API", "https://crt.sh", &cfg.SecurityCTAPI}, {"VEL_RDAP_BOOTSTRAP", "https://data.iana.org/rdap/dns.json", &cfg.SecurityRDAPBootstrap}} {
		*v.dst = strings.TrimSpace(e.Getenv(v.env))
		if *v.dst == "" {
			*v.dst = v.def
		}
		if pu, err := url.Parse(*v.dst); err != nil || pu.Scheme != "https" || pu.Host == "" || pu.User != nil {
			return nil, errors.New(v.env + " must be an https URL")
		}
	}
	if ws, err := e.value("VEL_STRIPE_WEBHOOK_SECRETS"); err != nil {
		return nil, err
	} else {
		for _, sec := range strings.Split(ws, ",") {
			if sec = strings.TrimSpace(sec); sec != "" {
				if len(sec) < 16 {
					return nil, errors.New("VEL_STRIPE_WEBHOOK_SECRETS entries must be at least 16 characters")
				}
				cfg.BillingWebhookSecrets = append(cfg.BillingWebhookSecrets, sec)
			}
		}
	}
	if cfg.BillingSecretKey, err = e.value("VEL_STRIPE_SECRET_KEY"); err != nil {
		return nil, err
	}
	cfg.BillingPrices = map[string]string{}
	if pr, err := e.value("VEL_STRIPE_PRICES"); err != nil {
		return nil, err
	} else if pr != "" {
		for _, pair := range strings.Split(pr, ",") {
			plan, price, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || plan == "" || price == "" || plan == "free" {
				return nil, errors.New("VEL_STRIPE_PRICES must look like team=price_x,scale=price_y (the free plan has no price)")
			}
			cfg.BillingPrices[plan] = price
		}
	}
	cfg.BillingAPI = strings.TrimSpace(e.Getenv("VEL_STRIPE_API"))
	if cfg.BillingAPI == "" {
		cfg.BillingAPI = "https://api.stripe.com"
	}
	if pu, err := url.Parse(cfg.BillingAPI); err != nil || pu.Scheme != "https" || pu.Host == "" || pu.User != nil {
		return nil, errors.New("VEL_STRIPE_API must be an https URL")
	}
	cfg.Auth.InsecureCookies = e.Getenv("VEL_INSECURE_COOKIES") == "1"
	if !cfg.Auth.InsecureCookies && u.Scheme != "https" {
		return nil, errors.New("VEL_BASE_ORIGIN must use https")
	}
	if cfg.Auth.InsecureCookies && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return nil, errors.New("VEL_INSECURE_COOKIES=1 is only allowed for localhost origins")
	}

	key, err := hex.DecodeString(csrf)
	if err != nil || len(key) < 32 {
		return nil, errors.New("VEL_CSRF_KEY must be at least 32 bytes of hex")
	}
	cfg.Auth.CSRFKey = key

	cfg.Keyring, err = envelope.ParseKeyring(active, keyring)
	if err != nil {
		return nil, fmt.Errorf("VEL_KEYRING: %w", err)
	}

	sys, err := e.value("VEL_SYSTEM_DSN")
	if err != nil {
		return nil, err
	}
	if sys != "" {
		cfg.SystemDSN = sys
		cfg.GatewayAddr = "127.0.0.1:8443"
		if v := e.Getenv("VEL_GATEWAY_ADDR"); v != "" {
			cfg.GatewayAddr = v
		}
		for name, dst := range map[string]*string{
			"VEL_GATEWAY_CERT": &cfg.GatewayCert, "VEL_GATEWAY_KEY": &cfg.GatewayKey, "VEL_GATEWAY_CLIENT_CA": &cfg.GatewayClientCA,
		} {
			v := strings.TrimSpace(e.Getenv(name))
			if v == "" {
				return nil, fmt.Errorf("%s is required when VEL_SYSTEM_DSN is set", name)
			}
			*dst = v
		}
		if cfg.GatewayAddr == cfg.Addr {
			return nil, errors.New("VEL_GATEWAY_ADDR must differ from VEL_API_ADDR")
		}
		linkKey, err := e.required("VEL_LINK_KEY")
		if err != nil {
			return nil, err
		}
		if cfg.LinkKey, err = decodeKey("VEL_LINK_KEY", linkKey); err != nil {
			return nil, err
		}
		if prev, err := e.value("VEL_LINK_KEY_PREVIOUS"); err != nil {
			return nil, err
		} else if prev != "" {
			k, err := decodeKey("VEL_LINK_KEY_PREVIOUS", prev)
			if err != nil {
				return nil, err
			}
			cfg.LinkKeyPrevious = append(cfg.LinkKeyPrevious, k)
		}
	}

	if addr := strings.TrimSpace(e.Getenv("VEL_SMTP_ADDR")); addr != "" {
		pass, err := e.value("VEL_SMTP_PASSWORD")
		if err != nil {
			return nil, err
		}
		smtp := &send.SMTPConfig{
			Addr: addr, From: strings.TrimSpace(e.Getenv("VEL_SMTP_FROM")), Username: strings.TrimSpace(e.Getenv("VEL_SMTP_USERNAME")),
			Password: pass, TLS: strings.TrimSpace(e.Getenv("VEL_SMTP_TLS")),
		}
		if err := smtp.Validate(); err != nil {
			return nil, fmt.Errorf("VEL_SMTP_*: %w", err)
		}
		cfg.SMTP = smtp
	}

	if v := e.Getenv("VEL_TRUSTED_PROXIES"); v != "" {
		for _, part := range strings.Split(v, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(part))
			if err != nil {
				return nil, fmt.Errorf("VEL_TRUSTED_PROXIES: %w", err)
			}
			cfg.Auth.TrustedProxies = append(cfg.Auth.TrustedProxies, p)
		}
	}
	return cfg, nil
}

func decodeKey(name, v string) ([]byte, error) {
	k, err := hex.DecodeString(v)
	if err != nil || len(k) < 32 {
		return nil, fmt.Errorf("%s must be at least 32 bytes of hex", name)
	}
	return k, nil
}
