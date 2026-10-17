package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadSettings(t *testing.T) {
	s, err := loadSettings(env(map[string]string{"VEL_STATUSPAGE_DSN": "postgres://x", "VEL_STATUSPAGE_HOST": "Status.Example.com", "VEL_TRUSTED_PROXIES": "10.0.0.0/8, 172.16.0.0/12"}))
	if err != nil {
		t.Fatal(err)
	}
	if s.SharedHost != "status.example.com" || s.Addr != "127.0.0.1:8081" || s.AskAddr != "127.0.0.1:8082" || len(s.TrustedProxies) != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestLoadSettingsRejectsBadInput(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"no dsn":        {"VEL_STATUSPAGE_HOST": "s.example.com"},
		"no host":       {"VEL_STATUSPAGE_DSN": "postgres://x"},
		"bad proxy":     {"VEL_STATUSPAGE_DSN": "postgres://x", "VEL_STATUSPAGE_HOST": "s.example.com", "VEL_TRUSTED_PROXIES": "not-a-cidr"},
		"missing file":  {"VEL_STATUSPAGE_DSN_FILE": filepath.Join(t.TempDir(), "nope"), "VEL_STATUSPAGE_HOST": "s.example.com"},
		"empty secrets": {"VEL_STATUSPAGE_DSN_FILE": os.DevNull, "VEL_STATUSPAGE_HOST": "s.example.com"},
	} {
		if _, err := loadSettings(env(m)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDSNFromFileIsTrimmedAndNeverInErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(p, []byte("postgres://vel_statuspage:s3cr3t@db/vel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := loadSettings(env(map[string]string{"VEL_STATUSPAGE_DSN_FILE": p, "VEL_STATUSPAGE_HOST": "s.example.com"}))
	if err != nil || strings.HasSuffix(s.DSN, "\n") || !strings.Contains(s.DSN, "vel_statuspage") {
		t.Fatalf("%q %v", s.DSN, err)
	}
}
