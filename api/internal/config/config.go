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
	Addr    string
	DSN     string
	Auth    auth.Config
	Keyring *envelope.Keyring
}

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
