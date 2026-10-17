// Package checks runs monitor checks (HTTP, keyword, SSL expiry, TCP port) from a worker. Every network
// operation goes through pkg/safenet; targets and configuration are re-validated here even though the API
// validated them at creation (defence in depth: workers do not trust the API's database).
package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/vel-app/vel/pkg/safenet"
)

// Type identifies a check kind.
type Type string

const (
	HTTP    Type = "http"
	Keyword Type = "keyword"
	SSL     Type = "ssl"
	TCP     Type = "tcp"
	// Heartbeat monitors are passive: the monitored job pings Vel; workers never run them.
	Heartbeat Type = "heartbeat"
)

// Config is the per-type configuration stored (normalised, defaults filled) with the monitor.
type Config struct {
	Method         string `json:"method,omitempty"`
	StatusMin      int    `json:"status_min,omitempty"`
	StatusMax      int    `json:"status_max,omitempty"`
	MaxRedirects   *int   `json:"max_redirects,omitempty"`
	Keyword        string `json:"keyword,omitempty"`
	KeywordAbsent  bool   `json:"keyword_absent,omitempty"`
	CaseSensitive  bool   `json:"case_sensitive,omitempty"`
	MaxBodyBytes   int64  `json:"max_body_bytes,omitempty"`
	WarnDays       int    `json:"warn_days,omitempty"`
	ExpectedEveryS int    `json:"expected_every_s,omitempty"`
	GraceS         *int   `json:"grace_s,omitempty"`
}

// Limits.
const (
	DefaultMaxBody  int64 = 1 << 20
	MaxBodyLimit    int64 = 5 << 20
	MaxRedirectsCap       = 10
	MaxKeywordLen         = 256
	MinTimeout            = time.Second
	MaxTimeout            = 60 * time.Second
)

// ErrInvalidConfig marks validation failures that are safe to show to users.
var ErrInvalidConfig = errors.New("invalid monitor configuration")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, a...))
}

// allowedFields lists which JSON keys each type accepts.
var allowedFields = map[Type][]string{
	HTTP:      {"method", "status_min", "status_max", "max_redirects"},
	Keyword:   {"status_min", "status_max", "max_redirects", "keyword", "keyword_absent", "case_sensitive", "max_body_bytes"},
	SSL:       {"warn_days"},
	TCP:       {},
	Heartbeat: {"expected_every_s", "grace_s"},
}

// Normalize validates target and configuration for typ and returns the canonical target string and the
// canonical config JSON (defaults filled in). Unknown or inapplicable fields are rejected.
func Normalize(typ Type, target string, raw json.RawMessage) (string, Config, json.RawMessage, error) {
	allowed, ok := allowedFields[typ]
	if !ok {
		return "", Config{}, nil, invalid("unsupported monitor type %q", typ)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if len(raw) > 4096 {
		return "", Config{}, nil, invalid("configuration is too large")
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(raw, &generic); err != nil || generic == nil {
		return "", Config{}, nil, invalid("configuration must be a JSON object")
	}
	for k := range generic {
		found := false
		for _, a := range allowed {
			if a == k {
				found = true
			}
		}
		if !found {
			return "", Config{}, nil, invalid("field %q is not valid for %s monitors", k, typ)
		}
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return "", Config{}, nil, invalid("configuration has invalid values")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", Config{}, nil, invalid("configuration has trailing data")
	}

	var norm string
	switch typ {
	case HTTP, Keyword:
		t, err := safenet.ParseHTTPTarget(target)
		if err != nil {
			return "", Config{}, nil, wrapTarget(err)
		}
		norm = t.URL.String()
		if cfg.StatusMin == 0 {
			cfg.StatusMin = 200
		}
		if cfg.StatusMax == 0 {
			cfg.StatusMax = 399
		}
		if cfg.StatusMin < 100 || cfg.StatusMax > 599 || cfg.StatusMin > cfg.StatusMax {
			return "", Config{}, nil, invalid("status range must satisfy 100 <= status_min <= status_max <= 599")
		}
		if cfg.MaxRedirects == nil {
			five := 5
			cfg.MaxRedirects = &five
		}
		if *cfg.MaxRedirects < 0 || *cfg.MaxRedirects > MaxRedirectsCap {
			return "", Config{}, nil, invalid("max_redirects must be between 0 and %d", MaxRedirectsCap)
		}
		if typ == HTTP {
			switch strings.ToUpper(cfg.Method) {
			case "":
				cfg.Method = "GET"
			case "GET", "HEAD":
				cfg.Method = strings.ToUpper(cfg.Method)
			default:
				return "", Config{}, nil, invalid("method must be GET or HEAD")
			}
		} else {
			cfg.Method = "" // keyword checks always GET
			kw := cfg.Keyword
			if n := len([]rune(kw)); n < 1 || n > MaxKeywordLen {
				return "", Config{}, nil, invalid("keyword must be 1-%d characters", MaxKeywordLen)
			}
			if strings.TrimSpace(kw) == "" || strings.IndexFunc(kw, unicode.IsControl) >= 0 {
				return "", Config{}, nil, invalid("keyword must be printable text")
			}
			if cfg.MaxBodyBytes == 0 {
				cfg.MaxBodyBytes = DefaultMaxBody
			}
			if cfg.MaxBodyBytes < 1024 || cfg.MaxBodyBytes > MaxBodyLimit {
				return "", Config{}, nil, invalid("max_body_bytes must be between 1024 and %d", MaxBodyLimit)
			}
		}
	case SSL:
		t, err := safenet.ParseHostPort(target, 443)
		if err != nil {
			return "", Config{}, nil, wrapTarget(err)
		}
		norm = t.HostPort()
		if cfg.WarnDays == 0 {
			cfg.WarnDays = 14
		}
		if cfg.WarnDays < 1 || cfg.WarnDays > 90 {
			return "", Config{}, nil, invalid("warn_days must be between 1 and 90")
		}
	case Heartbeat:
		if target != "" && target != "heartbeat" {
			return "", Config{}, nil, invalid("heartbeat monitors have no target")
		}
		norm = "heartbeat"
		if cfg.ExpectedEveryS < 60 || cfg.ExpectedEveryS > 604800 {
			return "", Config{}, nil, invalid("expected_every_s must be between 60 and 604800 (one week)")
		}
		if cfg.GraceS == nil {
			g := 60
			cfg.GraceS = &g
		}
		if *cfg.GraceS < 0 || *cfg.GraceS > 86400 {
			return "", Config{}, nil, invalid("grace_s must be between 0 and 86400")
		}
	case TCP:
		t, err := safenet.ParseHostPort(target, 0)
		if err != nil {
			return "", Config{}, nil, wrapTarget(err)
		}
		norm = t.HostPort()
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", Config{}, nil, err
	}
	return norm, cfg, out, nil
}

// wrapTarget turns safenet errors into user-facing configuration errors.
func wrapTarget(err error) error {
	var be *safenet.BlockedError
	if errors.As(err, &be) {
		return fmt.Errorf("%w: target is not allowed (%s)", ErrInvalidConfig, be.Reason)
	}
	return fmt.Errorf("%w: %s", ErrInvalidConfig, strings.TrimPrefix(err.Error(), safenet.ErrInvalidTarget.Error()+": "))
}

// ClampTimeout bounds a requested timeout.
func ClampTimeout(d time.Duration) time.Duration {
	return min(max(d, MinTimeout), MaxTimeout)
}

func mustJSON(c Config) json.RawMessage {
	b, err := json.Marshal(c)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
