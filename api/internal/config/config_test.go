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
	cfg, err = config.LoadAPI(env(v, nil))
	if err != nil || !cfg.SchedulerEnabled() || cfg.GatewayAddr != "127.0.0.1:8443" || cfg.GatewayClientCA != "/c/ca.crt" {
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
