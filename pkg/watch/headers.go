package watch

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CookieInfo describes a cookie's flags. Values are never kept.
type CookieInfo struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site"` // "", lax, strict, none
}

// HeaderResult is what a fetch of the site's front page showed.
type HeaderResult struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"` // selected response headers, lower-case names, truncated values
	Cookies []CookieInfo      `json:"cookies,omitempty"`
	// HTTPRedirect: true when http://host/ redirects to https on the same host, false when it serves content or
	// redirects elsewhere, nil when port 80 could not be examined (closed ports are fine).
	HTTPRedirect *bool `json:"http_redirect,omitempty"`
}

var observedHeaders = []string{
	"strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy",
	"permissions-policy", "x-frame-options", "server", "x-powered-by", "cross-origin-opener-policy",
	"cross-origin-resource-policy",
}

// FetchHeaders requests https://host/ (following up to 3 safe redirects) and http://host/ (not followed).
func FetchHeaders(ctx context.Context, follow, noFollow *http.Client, host string) (*HeaderResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := follow.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	res := &HeaderResult{Status: resp.StatusCode, Headers: map[string]string{}}
	for _, h := range observedHeaders {
		if v := resp.Header.Values(h); len(v) > 0 {
			res.Headers[h] = truncate(strings.Join(v, ", "), 500)
		}
	}
	for _, c := range resp.Cookies() {
		ss := ""
		switch c.SameSite {
		case http.SameSiteLaxMode:
			ss = "lax"
		case http.SameSiteStrictMode:
			ss = "strict"
		case http.SameSiteNoneMode:
			ss = "none"
		}
		if len(res.Cookies) < 20 {
			res.Cookies = append(res.Cookies, CookieInfo{Name: truncate(c.Name, 64), Secure: c.Secure, HTTPOnly: c.HttpOnly, SameSite: ss})
		}
	}

	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err == nil {
		hreq.Header.Set("User-Agent", UserAgent)
		if hresp, err := noFollow.Do(hreq); err == nil {
			_ = hresp.Body.Close()
			ok := false
			if hresp.StatusCode >= 300 && hresp.StatusCode < 400 {
				if loc, err := hresp.Location(); err == nil {
					ok = loc.Scheme == "https" && strings.EqualFold(loc.Hostname(), host)
				}
			}
			res.HTTPRedirect = &ok
		}
	}
	return res, nil
}

var (
	maxAgeRe  = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)"?`)
	versionRe = regexp.MustCompile(`\d+\.\d+`)
)

// hstsMinAge is 6 months: the shortest value commonly accepted as meaningful.
const hstsMinAge = 15552000

// HeaderReport is the explainable result of AnalyzeHeaders.
type HeaderReport struct {
	Score    int               `json:"score"`
	Rules    []Rule            `json:"rules"`
	Observed map[string]string `json:"observed"`
}

// directive returns the value list of a CSP directive, and whether it is present.
func directive(csp, name string) ([]string, bool) {
	for _, part := range strings.Split(csp, ";") {
		f := strings.Fields(strings.TrimSpace(part))
		if len(f) > 0 && strings.EqualFold(f[0], name) {
			return f[1:], true
		}
	}
	return nil, false
}

func hasToken(vals []string, tok string) bool {
	for _, v := range vals {
		if strings.EqualFold(strings.Trim(v, "'"), tok) {
			return true
		}
	}
	return false
}

// AnalyzeHeaders scores the response headers out of 100 by fixed weights:
//
//	HSTS 25 · CSP 25 · X-Content-Type-Options 10 · Referrer-Policy 10 · Permissions-Policy 5
//	anti-clickjacking 10 · HTTP→HTTPS redirect 10 · cookie flags 5
//
// Points not earned become rules with the reason. This is a header check, not a security audit.
func AnalyzeHeaders(res *HeaderResult) HeaderReport {
	rep := HeaderReport{Observed: res.Headers}
	score := 0
	add := func(pts int) { score += pts }
	miss := func(id, sev, title, detail string, pts int) {
		rep.Rules = append(rep.Rules, Rule{ID: id, Severity: sev, Title: title, Detail: detail, Points: pts})
	}
	h := res.Headers

	// HSTS (25)
	if v, ok := h["strict-transport-security"]; !ok {
		miss("headers.hsts_missing", SevMedium, "Strict-Transport-Security is not set", "Browsers may reach the site over plain HTTP.", 25)
	} else {
		age := int64(-1)
		if m := maxAgeRe.FindStringSubmatch(v); m != nil {
			age, _ = strconv.ParseInt(m[1], 10, 64)
		}
		lv := strings.ToLower(v)
		switch {
		case age < 0 || age == 0:
			miss("headers.hsts_invalid", SevMedium, "Strict-Transport-Security has no usable max-age", v, 25)
		case age < hstsMinAge:
			add(12)
			miss("headers.hsts_short", SevLow, "Strict-Transport-Security max-age is under 6 months", "max-age="+strconv.FormatInt(age, 10), 13)
		default:
			add(20)
			if strings.Contains(lv, "includesubdomains") {
				add(3)
			} else {
				miss("headers.hsts_subdomains", SevInfo, "HSTS does not include subdomains", "", 3)
			}
			if strings.Contains(lv, "preload") {
				add(2)
			} else {
				miss("headers.hsts_preload", SevInfo, "HSTS is not marked for preload", "", 2)
			}
		}
	}

	// CSP (25)
	csp, hasCSP := h["content-security-policy"]
	if !hasCSP {
		miss("headers.csp_missing", SevMedium, "Content-Security-Policy is not set", "A CSP limits the damage of injected scripts.", 25)
	} else {
		add(15)
		script, hasScript := directive(csp, "script-src")
		if !hasScript {
			script, hasScript = directive(csp, "default-src")
		}
		switch {
		case !hasScript:
			miss("headers.csp_no_script_src", SevLow, "The CSP does not restrict scripts", "No script-src or default-src.", 6)
		case hasToken(script, "unsafe-inline") || hasToken(script, "unsafe-eval") || hasToken(script, "*"):
			miss("headers.csp_unsafe", SevMedium, "The CSP allows unsafe script sources", "unsafe-inline, unsafe-eval or a wildcard in script-src.", 6)
		default:
			add(6)
		}
		obj, hasObj := directive(csp, "object-src")
		def, hasDef := directive(csp, "default-src")
		if (hasObj && hasToken(obj, "none")) || (hasDef && (hasToken(def, "none") || hasToken(def, "self"))) {
			add(2)
		} else {
			miss("headers.csp_object_src", SevInfo, "The CSP does not restrict object-src", "", 2)
		}
		if _, ok := directive(csp, "frame-ancestors"); ok {
			add(2)
		} else {
			miss("headers.csp_frame_ancestors", SevInfo, "The CSP has no frame-ancestors directive", "", 2)
		}
	}

	// X-Content-Type-Options (10)
	if strings.EqualFold(strings.TrimSpace(h["x-content-type-options"]), "nosniff") {
		add(10)
	} else {
		miss("headers.nosniff_missing", SevLow, "X-Content-Type-Options: nosniff is not set", "", 10)
	}

	// Referrer-Policy (10)
	if v, ok := h["referrer-policy"]; !ok {
		miss("headers.referrer_missing", SevLow, "Referrer-Policy is not set", "", 10)
	} else if lv := strings.ToLower(v); strings.Contains(lv, "unsafe-url") || strings.Contains(lv, "no-referrer-when-downgrade") {
		miss("headers.referrer_weak", SevLow, "Referrer-Policy leaks full URLs", v, 10)
	} else {
		add(10)
	}

	// Permissions-Policy (5)
	if _, ok := h["permissions-policy"]; ok {
		add(5)
	} else {
		miss("headers.permissions_missing", SevInfo, "Permissions-Policy is not set", "", 5)
	}

	// Clickjacking (10)
	xfo := strings.ToUpper(strings.TrimSpace(h["x-frame-options"]))
	_, fa := directive(csp, "frame-ancestors")
	if fa || xfo == "DENY" || xfo == "SAMEORIGIN" {
		add(10)
	} else {
		miss("headers.clickjacking", SevLow, "The page can be framed by other sites", "No X-Frame-Options or CSP frame-ancestors.", 10)
	}

	// HTTP -> HTTPS (10)
	switch {
	case res.HTTPRedirect == nil || *res.HTTPRedirect:
		add(10) // port 80 closed (HTTPS only) or redirecting: fine
	default:
		miss("headers.no_https_redirect", SevMedium, "http:// does not redirect to https://", "Plain HTTP serves content or redirects elsewhere.", 10)
	}

	// Cookies (5)
	bad := 0
	for _, c := range res.Cookies {
		if !c.Secure || !c.HTTPOnly {
			bad++
		}
	}
	if bad == 0 {
		add(5)
	} else {
		miss("headers.cookie_flags", SevLow, "Some cookies lack Secure or HttpOnly", strconv.Itoa(bad)+" of "+strconv.Itoa(len(res.Cookies))+" cookies", 5)
	}

	// Version disclosure (informational, not scored).
	for _, name := range []string{"server", "x-powered-by"} {
		if v, ok := h[name]; ok && versionRe.MatchString(v) {
			miss("headers.version_disclosure", SevLow, "The "+name+" header reveals a software version", truncate(v, 100), 0)
			break
		}
	}

	rep.Score = score
	return rep
}
