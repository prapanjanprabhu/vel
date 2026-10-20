package synthetic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestParseAcceptsAFullFlow(t *testing.T) {
	s, err := Parse([]byte(`{"steps":[
	 {"action":"goto","path":"/login"},
	 {"action":"fill","selector":"#email","value":"{{TEST_EMAIL}}"},
	 {"action":"fill","selector":"input[name=password]","value":"{{TEST_PASSWORD}}"},
	 {"action":"press","key":"Enter"},
	 {"action":"expect_url","contains":"/dashboard"},
	 {"action":"expect_text","text":"Welcome back"},
	 {"action":"expect_visible","selector":"text=Sign out"},
	 {"action":"click","selector":"button.menu"},
	 {"action":"wait_ms","ms":500}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if v := s.Variables(); len(v) != 2 || v[0] != "TEST_EMAIL" || v[1] != "TEST_PASSWORD" {
		t.Fatalf("variables: %v", v)
	}
}

func TestParseRejectsEverythingDangerous(t *testing.T) {
	long := strings.Repeat("a", 300)
	steps := func(s string) string { return `{"steps":[{"action":"goto","path":"/"},` + s + `]}` }
	cases := map[string]string{
		"empty":               ``,
		"not json":            `nope`,
		"no steps":            `{"steps":[]}`,
		"unknown field":       `{"steps":[{"action":"goto","path":"/","evil":1}]}`,
		"top-level extra":     `{"steps":[{"action":"goto","path":"/"}],"headers":{}}`,
		"trailing data":       `{"steps":[{"action":"goto","path":"/"}]} {}`,
		"first not goto":      `{"steps":[{"action":"click","selector":"a"}]}`,
		"unknown action":      steps(`{"action":"evaluate","value":"alert(1)"}`),
		"eval via fill":       steps(`{"action":"eval","value":"1"}`),
		"goto absolute url":   `{"steps":[{"action":"goto","path":"https://evil.example/"}]}`,
		"goto scheme":         `{"steps":[{"action":"goto","path":"javascript:alert(1)"}]}`,
		"goto protocol-rel":   `{"steps":[{"action":"goto","path":"//evil.example/x"}]}`,
		"goto dotdot":         `{"steps":[{"action":"goto","path":"/a/../b"}]}`,
		"goto encoded dotdot": `{"steps":[{"action":"goto","path":"/a/%2e%2e/b"}]}`,
		"goto encoded slash":  `{"steps":[{"action":"goto","path":"/a%2Fb"}]}`,
		"goto fragment":       `{"steps":[{"action":"goto","path":"/a#x"}]}`,
		"goto space":          `{"steps":[{"action":"goto","path":"/a b"}]}`,
		"goto backslash":      `{"steps":[{"action":"goto","path":"/a\\b"}]}`,
		"goto no slash":       `{"steps":[{"action":"goto","path":"login"}]}`,
		"goto too long":       `{"steps":[{"action":"goto","path":"/` + long + `"}]}`,
		"goto with selector":  `{"steps":[{"action":"goto","path":"/","selector":"a"}]}`,
		"xpath":               steps(`{"action":"click","selector":"xpath=//a"}`),
		"xpath slash":         steps(`{"action":"click","selector":"//a"}`),
		"chained":             steps(`{"action":"click","selector":"a >> nth=0"}`),
		"js engine":           steps(`{"action":"click","selector":"js=document.body"}`),
		"internal":            steps(`{"action":"click","selector":"internal:text=x"}`),
		"selector control":    steps(`{"action":"click","selector":"a\u0000b"}`),
		"selector long":       steps(`{"action":"click","selector":"` + long + `"}`),
		"selector empty":      steps(`{"action":"click","selector":""}`),
		"click with value":    steps(`{"action":"click","selector":"a","value":"x"}`),
		"fill no value":       steps(`{"action":"fill","selector":"a"}`),
		"fill partial var":    steps(`{"action":"fill","selector":"a","value":"pre{{X}}"}`),
		"fill lowercase var":  steps(`{"action":"fill","selector":"a","value":"{{lower}}"}`),
		"press unknown":       steps(`{"action":"press","key":"Control+Shift+I"}`),
		"press F12":           steps(`{"action":"press","key":"F12"}`),
		"expect empty":        steps(`{"action":"expect_text","text":""}`),
		"wait zero":           steps(`{"action":"wait_ms","ms":0}`),
		"wait huge":           steps(`{"action":"wait_ms","ms":60000}`),
		"wait negative":       steps(`{"action":"wait_ms","ms":-5}`),
	}
	many := `{"steps":[{"action":"goto","path":"/"}` + strings.Repeat(`,{"action":"wait_ms","ms":1}`, MaxSteps) + `]}`
	cases["too many steps"] = many
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted or wrong error: %v", name, err)
		}
	}
	if _, err := Parse([]byte(`{"steps":[{"action":"goto","path":"/"}` + strings.Repeat(`,{"action":"wait_ms","ms":1}`, MaxSteps-1) + `]}`)); err != nil {
		t.Errorf("exactly %d steps must be allowed: %v", MaxSteps, err)
	}
	if _, err := Parse([]byte(`{"steps":[{"action":"goto","path":"/"}],"x":"` + strings.Repeat("a", MaxSpecBytes) + `"}`)); err == nil {
		t.Error("oversized definition accepted")
	}
}

func TestValidPath(t *testing.T) {
	for _, ok := range []string{"/", "/login", "/a/b-c_d.html", "/search?q=a+b&page=2", "/p/%E2%9C%93"} {
		if !ValidPath(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, no := range []string{"", "x", "//x", "/a//b", "/..", "/a/./b", "/a#b", "/a b", "/%2e%2E/x", "http://x/"} {
		if ValidPath(no) {
			t.Errorf("%q should be invalid", no)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	for host, want := range map[string]bool{
		"shop.example.org": true, "SHOP.example.org.": true, "cdn.shop.example.org": true,
		"example.org": false, "evilshop.example.org": false, "shop.example.org.evil.test": false,
		"": false, "127.0.0.1": false, "169.254.169.254": false, "metadata.google.internal": false,
	} {
		if got := HostAllowed(host, "shop.example.org"); got != want {
			t.Errorf("HostAllowed(%q) = %v", host, got)
		}
	}
	if HostAllowed("a", "") {
		t.Error("empty site must allow nothing")
	}
}

func TestRedact(t *testing.T) {
	got := Redact("login failed for hunter two with pw=hunter+two and hunter%20two", []string{"hunter two", "", "ab"})
	if strings.Contains(got, "hunter") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("%q", got)
	}
	if Redact("ab ab", []string{"ab"}) != "ab ab" {
		t.Error("very short secrets must not wreck the text")
	}
}

func intp(n int) *int { return &n }

func TestSanitize(t *testing.T) {
	png := append([]byte{0x89}, []byte("PNG\r\n\x1a\n.....")...)
	good := func() *Result {
		return &Result{OK: false, DurationMS: 900, FailedStep: intp(2), Error: "step 2 failed: password hunter2 rejected", Screenshot: png,
			Steps: []StepResult{{Index: 0, Action: "goto", OK: true, MS: 100}, {Index: 1, Action: "fill", MS: 5, Error: "typed hunter2 into the wrong field"}}}
	}
	r := good()
	if err := r.Sanitize([]string{"hunter2"}, 3); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.Error, "hunter2") || strings.Contains(r.Steps[1].Error, "hunter2") {
		t.Fatalf("secret survived: %+v", r)
	}
	long := good()
	long.Error = strings.Repeat("é", 2000)
	_ = long.Sanitize(nil, 3)
	if n := len([]rune(long.Error)); n != MaxErrorLen {
		t.Fatalf("error length %d", n)
	}
	for name, mut := range map[string]func(*Result){
		"too many step results": func(r *Result) { r.Steps = append(r.Steps, r.Steps...) },
		"negative duration":     func(r *Result) { r.DurationMS = -1 },
		"huge duration":         func(r *Result) { r.DurationMS = 1 << 30 },
		"failed step range":     func(r *Result) { r.FailedStep = intp(9) },
		"failed step zero":      func(r *Result) { r.FailedStep = intp(0) },
		"failure without step":  func(r *Result) { r.FailedStep = nil },
		"pass with failure":     func(r *Result) { r.OK = true },
		"big screenshot":        func(r *Result) { r.Screenshot = make([]byte, MaxScreenshot+1) },
		"not a png":             func(r *Result) { r.Screenshot = []byte("<html>not an image at all</html>") },
		"bad cls":               func(r *Result) { v := 1e9; r.CLS = &v },
		"bad ttfb":              func(r *Result) { r.TTFBMS = intp(-3) },
		"step index":            func(r *Result) { r.Steps[0].Index = 7 },
	} {
		r := good()
		mut(r)
		if err := r.Sanitize(nil, 3); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := &Result{OK: true, DurationMS: 5, Steps: []StepResult{{Index: 0, Action: "goto", OK: true}}}
	if err := ok.Sanitize(nil, 1); err != nil {
		t.Fatal(err)
	}
	_ = fmt.Sprint(ok)
}

// The same cases are run by the browser runner's tests (browser-runner/test/spec.test.mjs): the two validators
// must agree, because the runner re-validates every definition before executing it.
func TestSharedCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/spec_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ Valid, Invalid []string }
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Valid {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("valid case rejected: %s: %v", s, err)
		}
	}
	for _, s := range c.Invalid {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("invalid case accepted: %s", s)
		}
	}
}
