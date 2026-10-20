// Package synthetic defines the declarative format of browser checks, the rules every step must satisfy, the
// host policy that keeps a run on the customer's verified domain, and secret redaction. The API validates with
// this package before storing a check; the runner enforces the same limits again before executing it.
//
// There is deliberately no step that evaluates JavaScript, runs a command, uploads or downloads a file, or
// navigates to an arbitrary URL: a check can only visit paths on its own verified host.
package synthetic

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Limits shared by the API and the runner.
const (
	MaxSteps         = 20
	MaxSelectorLen   = 200
	MaxTextLen       = 200
	MaxValueLen      = 500
	MaxPathLen       = 200
	MaxWaitMS        = 5000
	MaxSpecBytes     = 32 << 10
	MaxVariables     = 10
	MaxVariableBytes = 2048
	MaxScreenshot    = 600 << 10
	MaxErrorLen      = 500
)

// Actions a step may perform.
const (
	Goto          = "goto"
	Click         = "click"
	Fill          = "fill"
	Press         = "press"
	ExpectText    = "expect_text"
	ExpectURL     = "expect_url"
	ExpectVisible = "expect_visible"
	WaitMS        = "wait_ms"
)

// Step is one instruction. Which fields are used depends on Action.
type Step struct {
	Action   string `json:"action"`
	Path     string `json:"path,omitempty"`     // goto
	Selector string `json:"selector,omitempty"` // click, fill, expect_visible
	Value    string `json:"value,omitempty"`    // fill: literal text or a {{VARIABLE}}
	Key      string `json:"key,omitempty"`      // press
	Text     string `json:"text,omitempty"`     // expect_text
	Contains string `json:"contains,omitempty"` // expect_url
	MS       int    `json:"ms,omitempty"`       // wait_ms
}

// Spec is a whole check definition.
type Spec struct {
	Steps []Step `json:"steps"`
}

var (
	varRe  = regexp.MustCompile(`^\{\{([A-Z][A-Z0-9_]{0,63})\}\}$`)
	nameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	pathRe = regexp.MustCompile(`^/[A-Za-z0-9\-._~/%?&=+,:@!$'()*;]*$`)
)

// allowedKeys are the only keys press may send.
var allowedKeys = map[string]bool{"Enter": true, "Tab": true, "Escape": true, "ArrowDown": true, "ArrowUp": true, "Space": true}

// ValidVariableName reports whether name may be used for a variable.
func ValidVariableName(name string) bool { return nameRe.MatchString(name) }

// ErrInvalid wraps every validation failure; messages are safe to show to users.
var ErrInvalid = errors.New("invalid check")

func bad(i int, format string, a ...any) error {
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	return fmt.Errorf("%w: step %d: %s", ErrInvalid, i+1, fmt.Sprintf(format, a...))
}

func clean(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validSelector accepts CSS selectors and Playwright's text= engine only. Chained engines (>>), XPath, JS and
// internal engines are refused so a selector can never become code.
func validSelector(s string) bool {
	if !clean(s, MaxSelectorLen) {
		return false
	}
	l := strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(l, ">>") || strings.HasPrefix(l, "xpath") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, "..") ||
		strings.HasPrefix(l, "js=") || strings.HasPrefix(l, "internal:") || strings.HasPrefix(l, "role=") || strings.HasPrefix(l, "id=") ||
		strings.HasPrefix(l, "data-testid") || strings.Contains(l, "javascript:") {
		return false
	}
	return true
}

// ValidPath reports whether p is an acceptable goto path (absolute, no scheme, no host, no fragment, no dot segments).
func ValidPath(p string) bool {
	if len(p) < 1 || len(p) > MaxPathLen || strings.Contains(p, "//") || !pathRe.MatchString(p) {
		return false
	}
	path := p
	if i := strings.IndexByte(p, '?'); i >= 0 {
		path = p[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." || seg == "." {
			return false
		}
		if l := strings.ToLower(seg); strings.Contains(l, "%2e") || strings.Contains(l, "%2f") || strings.Contains(l, "%5c") {
			return false
		}
	}
	return true
}

// Parse decodes and validates a spec. Unknown fields are rejected.
func Parse(raw []byte) (*Spec, error) {
	if len(raw) == 0 || len(raw) > MaxSpecBytes {
		return nil, bad(-1, "the definition must be between 1 byte and %d KiB", MaxSpecBytes>>10)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, bad(-1, "the definition is not valid JSON for a check")
	}
	if dec.More() {
		return nil, bad(-1, "unexpected data after the definition")
	}
	return &s, s.Validate()
}

// Validate checks every step.
func (s *Spec) Validate() error {
	if len(s.Steps) == 0 {
		return bad(-1, "add at least one step")
	}
	if len(s.Steps) > MaxSteps {
		return bad(-1, "at most %d steps", MaxSteps)
	}
	if s.Steps[0].Action != Goto {
		return bad(0, "the first step must be goto")
	}
	for i, st := range s.Steps {
		used := map[string]bool{}
		for k, v := range map[string]bool{"path": st.Path != "", "selector": st.Selector != "", "value": st.Value != "", "key": st.Key != "", "text": st.Text != "", "contains": st.Contains != "", "ms": st.MS != 0} {
			used[k] = v
		}
		only := func(allowed ...string) error {
			ok := map[string]bool{}
			for _, a := range allowed {
				ok[a] = true
			}
			for k, v := range used {
				if v && !ok[k] {
					return bad(i, "%s does not take %q", st.Action, k)
				}
			}
			return nil
		}
		switch st.Action {
		case Goto:
			if err := only("path"); err != nil {
				return err
			}
			if !ValidPath(st.Path) {
				return bad(i, "goto needs a path that starts with / (no host, no ..)")
			}
		case Click, ExpectVisible:
			if err := only("selector"); err != nil {
				return err
			}
			if !validSelector(st.Selector) {
				return bad(i, "%s needs a CSS selector (no xpath, js or chained engines)", st.Action)
			}
		case Fill:
			if err := only("selector", "value"); err != nil {
				return err
			}
			if !validSelector(st.Selector) {
				return bad(i, "fill needs a CSS selector")
			}
			if !clean(st.Value, MaxValueLen) {
				return bad(i, "fill needs a value (or a {{VARIABLE}}) of up to %d characters", MaxValueLen)
			}
			if strings.Contains(st.Value, "{{") && !varRe.MatchString(st.Value) {
				return bad(i, "a variable must be the whole value, like {{TEST_PASSWORD}}")
			}
		case Press:
			if err := only("key"); err != nil {
				return err
			}
			if !allowedKeys[st.Key] {
				return bad(i, "press supports Enter, Tab, Escape, ArrowDown, ArrowUp and Space")
			}
		case ExpectText:
			if err := only("text"); err != nil {
				return err
			}
			if !clean(st.Text, MaxTextLen) {
				return bad(i, "expect_text needs text of up to %d characters", MaxTextLen)
			}
		case ExpectURL:
			if err := only("contains"); err != nil {
				return err
			}
			if !clean(st.Contains, MaxTextLen) {
				return bad(i, "expect_url needs a fragment of up to %d characters", MaxTextLen)
			}
		case WaitMS:
			if err := only("ms"); err != nil {
				return err
			}
			if st.MS < 1 || st.MS > MaxWaitMS {
				return bad(i, "wait_ms must be 1 to %d", MaxWaitMS)
			}
		default:
			return bad(i, "unknown action %q", st.Action)
		}
	}
	return nil
}

// Variables lists the variable names the spec uses, in first-use order.
func (s *Spec) Variables() []string {
	var out []string
	seen := map[string]bool{}
	for _, st := range s.Steps {
		if m := varRe.FindStringSubmatch(st.Value); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// HostAllowed reports whether a request to host may be made during a check of site: the verified host itself or
// one of its subdomains. Ports other than 443 are refused by the caller; this function only compares names.
func HostAllowed(host, site string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	site = strings.ToLower(strings.TrimSuffix(site, "."))
	if host == "" || site == "" {
		return false
	}
	return host == site || strings.HasSuffix(host, "."+site)
}

// Redact replaces every secret in s, and common encodings of it, with a marker. Secrets shorter than 3
// characters are not redacted (they would destroy the text) but are never allowed by the API either.
func Redact(s string, secrets []string) string {
	for _, sec := range secrets {
		if len(sec) < 3 {
			continue
		}
		for _, form := range []string{sec, strings.ReplaceAll(sec, " ", "+"), strings.ReplaceAll(sec, " ", "%20")} {
			s = strings.ReplaceAll(s, form, "[redacted]")
		}
	}
	return s
}

// StepResult is the outcome of one step.
type StepResult struct {
	Index  int    `json:"index"`
	Action string `json:"action"`
	OK     bool   `json:"ok"`
	MS     int    `json:"ms"`
	Error  string `json:"error,omitempty"`
}

// Result is what a runner reports for one run.
type Result struct {
	OK         bool         `json:"ok"`
	DurationMS int          `json:"duration_ms"`
	TTFBMS     *int         `json:"ttfb_ms,omitempty"`
	LCPMS      *int         `json:"lcp_ms,omitempty"`
	CLS        *float64     `json:"cls,omitempty"`
	FailedStep *int         `json:"failed_step,omitempty"` // 1-based
	Error      string       `json:"error,omitempty"`
	Steps      []StepResult `json:"steps"`
	Screenshot []byte       `json:"screenshot,omitempty"` // PNG, failures only
}

// Sanitize bounds and redacts a runner's report before it is stored. A compromised runner can therefore not
// store unbounded data, and a secret that slipped into an error message is removed.
func (r *Result) Sanitize(secrets []string, stepCount int) error {
	if len(r.Steps) > stepCount {
		return errors.New("more step results than steps")
	}
	if r.DurationMS < 0 || r.DurationMS > 10*60*1000 {
		return errors.New("implausible duration")
	}
	for _, p := range []*int{r.TTFBMS, r.LCPMS} {
		if p != nil && (*p < 0 || *p > 10*60*1000) {
			return errors.New("implausible timing")
		}
	}
	if r.CLS != nil && (*r.CLS < 0 || *r.CLS > 100) {
		return errors.New("implausible layout shift")
	}
	if r.FailedStep != nil && (*r.FailedStep < 1 || *r.FailedStep > stepCount) {
		return errors.New("failed step out of range")
	}
	if r.OK && (r.FailedStep != nil || r.Error != "" || len(r.Screenshot) > 0) {
		return errors.New("a passing run cannot carry a failure")
	}
	if !r.OK && r.FailedStep == nil {
		return errors.New("a failing run must name the failed step")
	}
	if len(r.Screenshot) > MaxScreenshot {
		return errors.New("screenshot too large")
	}
	if len(r.Screenshot) > 0 && (len(r.Screenshot) <= 8 || string(r.Screenshot[1:4]) != "PNG") {
		return errors.New("screenshot is not a PNG")
	}
	r.Error = limit(Redact(r.Error, secrets), MaxErrorLen)
	for i := range r.Steps {
		s := &r.Steps[i]
		if s.Index < 0 || s.Index >= stepCount || s.MS < 0 {
			return errors.New("invalid step result")
		}
		s.Action = limit(s.Action, 20)
		s.Error = limit(Redact(s.Error, secrets), MaxErrorLen)
	}
	return nil
}

func limit(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
