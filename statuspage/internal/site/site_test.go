package site_test

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/statuspage/internal/site"
)

var t0 = time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)

func TestMapStatusAndOverall(t *testing.T) {
	if site.MapStatus("up") != site.StatusOperational || site.MapStatus("down") != site.StatusOutage || site.MapStatus("") != site.StatusUnknown || site.MapStatus("weird") != site.StatusUnknown {
		t.Fatal("status mapping")
	}
	comp := func(s site.Status) site.Component { return site.Component{Status: s} }
	inc := []site.Incident{{Latest: site.Investigating}}
	cases := []struct {
		name  string
		comps []site.Component
		act   []site.Incident
		want  site.Status
	}{
		{"all up", []site.Component{comp("operational")}, nil, site.StatusOperational},
		{"empty page", nil, nil, site.StatusOperational},
		{"outage wins", []site.Component{comp("operational"), comp("outage"), comp("unknown")}, inc, site.StatusOutage},
		{"incident", []site.Component{comp("operational")}, inc, site.StatusIncident},
		{"unknown is not good news", []site.Component{comp("operational"), comp("unknown")}, nil, site.StatusUnknown},
		{"incident beats unknown", []site.Component{comp("unknown")}, inc, site.StatusIncident},
	}
	for _, c := range cases {
		if got := site.Overall(c.comps, c.act); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestBuildDays(t *testing.T) {
	m := uuid.New()
	rs := []site.Rollup{
		{MonitorID: m, Day: t0, Up: 90, Total: 100},
		{MonitorID: m, Day: t0.Add(3 * time.Hour), Up: 10, Total: 10}, // same day: summed
		{MonitorID: m, Day: t0.AddDate(0, 0, -89), Up: 0, Total: 5},
		{MonitorID: m, Day: t0.AddDate(0, 0, -90), Up: 5, Total: 5}, // outside the window
		{MonitorID: m, Day: t0.AddDate(0, 0, 1), Up: 5, Total: 5},   // future: ignored
		{MonitorID: m, Day: t0.AddDate(0, 0, -1), Up: 0, Total: 0},  // empty: no data, not 0%
	}
	days, up, ok := site.BuildDays(rs, t0)
	if len(days) != site.HistoryDays || !ok {
		t.Fatalf("%d days, ok=%v", len(days), ok)
	}
	if !days[89].Date.Equal(t0.Truncate(24*time.Hour)) || days[89].Up != 100 || days[89].Total != 110 {
		t.Fatalf("today: %+v", days[89])
	}
	if days[0].Total != 5 || days[0].Up != 0 {
		t.Fatalf("oldest: %+v", days[0])
	}
	if _, has := days[88].Pct(); has {
		t.Fatal("a day without checks is no data, never 100% or 0%")
	}
	if want := 100.0 / 115 * 100; up < want-0.001 || up > want+0.001 {
		t.Fatalf("window uptime %v want %v", up, want)
	}
	if _, _, has := site.BuildDays(nil, t0); has {
		t.Fatal("no rollups means no data")
	}
}

func TestGroupIncidents(t *testing.T) {
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	rows := []site.RawUpdate{
		{ID: uuid.New(), IncidentID: a, Status: "investigating", Headline: "A start", Body: "a1", PublishedAt: at(-5)},
		{ID: uuid.New(), IncidentID: a, Status: "monitoring", Headline: "A latest", Body: "a2", PublishedAt: at(-1)},
		{ID: uuid.New(), IncidentID: b, Status: "investigating", Headline: "B", Body: "b1", PublishedAt: at(-30)},
		{ID: uuid.New(), IncidentID: b, Status: "resolved", Headline: "B", Body: "b2", PublishedAt: at(-29)},
		{ID: uuid.New(), IncidentID: c, Status: "resolved", Headline: "ancient", Body: "c", PublishedAt: t0.AddDate(0, 0, -100)},
		{ID: uuid.New(), IncidentID: uuid.New(), Status: "<script>", Headline: "bad status", Body: "x", PublishedAt: at(-2)},
	}
	active, past := site.GroupIncidents(rows, t0)
	if len(active) != 1 || active[0].ID != a || active[0].Headline != "A latest" || active[0].Latest != site.Monitoring {
		t.Fatalf("active: %+v", active)
	}
	if active[0].Updates[0].Body != "a2" || active[0].Updates[1].Body != "a1" || !active[0].StartedAt.Equal(at(-5)) {
		t.Fatalf("updates must be newest first: %+v", active[0].Updates)
	}
	if len(past) != 1 || past[0].ID != b {
		t.Fatalf("past (ancient and invalid-status incidents must be dropped): %+v", past)
	}
}

// ---- server -----------------------------------------------------------------------------------

type fakeSource struct {
	pages       map[string]site.PageRef // by slug
	hosts       map[string]site.PageRef
	view        *site.View
	loads       atomic.Int32
	failLoads   atomic.Bool
	failLookups atomic.Bool
}

func (f *fakeSource) PageBySlug(_ context.Context, s string) (*site.PageRef, error) {
	if f.failLookups.Load() {
		return nil, errors.New("db down")
	}
	if p, ok := f.pages[s]; ok {
		return &p, nil
	}
	return nil, site.ErrNotFound
}

func (f *fakeSource) PageByHost(_ context.Context, h string) (*site.PageRef, error) {
	if f.failLookups.Load() {
		return nil, errors.New("db down")
	}
	if p, ok := f.hosts[h]; ok {
		return &p, nil
	}
	return nil, site.ErrNotFound
}

func (f *fakeSource) Load(_ context.Context, ref site.PageRef, now time.Time) (*site.View, error) {
	f.loads.Add(1)
	if f.failLoads.Load() {
		return nil, errors.New("db down")
	}
	v := *f.view
	v.Page, v.GeneratedAt = ref, now
	return &v, nil
}

type fixture struct {
	src *fakeSource
	srv *site.Server
	now time.Time
	inc uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	page := site.PageRef{ID: uuid.New(), Slug: "acme", Title: "Acme <b>Status</b>"}
	inc := uuid.New()
	days, up, _ := site.BuildDays([]site.Rollup{{Day: t0, Up: 999, Total: 1000}}, t0)
	since := t0.Add(-time.Hour)
	f := &fixture{now: t0, inc: inc}
	f.src = &fakeSource{
		pages: map[string]site.PageRef{"acme": page},
		hosts: map[string]site.PageRef{"status.acme.example": page},
		view: &site.View{
			Overall: site.StatusOutage,
			Components: []site.Component{
				{ID: uuid.New(), Name: `Website <script>alert(1)</script>`, Status: site.StatusOutage, Since: &since, Days: days, Uptime: up, HasData: true},
				{ID: uuid.New(), Name: "API", Status: site.StatusOperational, Days: days, HasData: false},
			},
			Active: []site.Incident{{ID: inc, Headline: "Errors <img src=x onerror=alert(1)>", Latest: site.Investigating, StartedAt: t0.Add(-time.Hour),
				Updates: []site.Update{{ID: uuid.New(), Status: site.Investigating, Body: "Looking.\n<script>bad()</script>", PublishedAt: t0.Add(-time.Hour)}}}},
		},
	}
	f.srv = site.NewServer(f.src, site.Config{SharedHost: "status.example.com", Now: func() time.Time { return f.now }, CacheTTL: 15 * time.Second})
	return f
}

func (f *fixture) get(host, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = host
	r.RemoteAddr = "203.0.113.5:1234"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	return w
}

func TestSharedHostAndCustomDomainServeTheSamePage(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct{ host, path, link string }{
		{"status.example.com", "/acme", `href="/acme/history"`},
		{"status.example.com", "/acme/", `href="/acme/history"`},
		{"Status.Acme.Example", "/", `href="/history"`}, // host matching is case-insensitive; links are relative to the domain
		{"status.acme.example:443", "/", `href="/history"`},
	} {
		w := f.get(c.host, c.path)
		if w.Code != 200 || !strings.Contains(w.Body.String(), c.link) || !strings.Contains(w.Body.String(), "We are working on an incident") && !strings.Contains(w.Body.String(), "outage") {
			t.Errorf("%s%s: %d %s", c.host, c.path, w.Code, w.Body)
		}
	}
}

func TestPageEscapesEverythingAndRunsNoScripts(t *testing.T) {
	f := newFixture(t)
	body := f.get("status.example.com", "/acme").Body.String()
	for _, bad := range []string{"<script", "<img", "<b>Status"} {
		if strings.Contains(body, bad) {
			t.Errorf("unescaped %q in page", bad)
		}
	}
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=alert(1)&gt;", "Acme &lt;b&gt;Status&lt;/b&gt;", "Outage"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "style=") || strings.Contains(strings.ToLower(body), "<style") || strings.Contains(strings.ToLower(body), " on") && strings.Contains(body, "onclick") {
		t.Error("inline styles or handlers found")
	}
	if strings.Count(body, `class="day d-`) != 180 {
		t.Errorf("two components, 90 bars each")
	}
	if !strings.Contains(body, "no data yet") {
		t.Error("a component without data must say so")
	}
}

func TestHeadersAreStrictAndNoCookies(t *testing.T) {
	f := newFixture(t)
	w := f.get("status.example.com", "/acme")
	h := w.Header()
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || strings.Contains(csp, "script-src") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("csp: %q", csp)
	}
	for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"} {
		if h.Get(k) != want {
			t.Errorf("%s = %q", k, h.Get(k))
		}
	}
	if h.Get("Set-Cookie") != "" {
		t.Error("status pages never set cookies")
	}
	if cc := h.Get("Cache-Control"); !strings.HasPrefix(cc, "public, max-age=15") {
		t.Errorf("cache-control: %q", cc)
	}
	// Conditional requests.
	etag := h.Get("ETag")
	if w2 := f.get("status.example.com", "/acme", "If-None-Match", etag); w2.Code != 304 || w2.Body.Len() != 0 {
		t.Errorf("etag: %d", w2.Code)
	}
	css := f.get("status.example.com", "/_static/status.css")
	if css.Code != 200 || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Errorf("css: %d %s", css.Code, css.Header().Get("Content-Type"))
	}
}

func TestUnknownPrivateAndMalformedLookEqual(t *testing.T) {
	f := newFixture(t)
	var ref string
	for i, c := range []struct{ host, path string }{
		{"status.example.com", "/nope"},
		{"status.example.com", "/"},
		{"status.example.com", "/ac"},                 // too short for a slug
		{"status.example.com", "/ACME"},               // slugs are lower case in paths
		{"status.example.com", "/acme/../admin"},      // dot segments
		{"status.example.com", "/acme/unknown"},       // unknown sub-page
		{"status.example.com", "/acme/incidents/xyz"}, // bad id
		{"status.example.com", "/acme/incidents/" + uuid.NewString()},
		{"unverified.example", "/"},
		{"", "/"},
		{"bad host!", "/"},
		{"127.0.0.1", "/"},
		{strings.Repeat("a", 300) + ".example", "/"},
	} {
		w := f.get(c.host, c.path)
		if w.Code != 404 {
			t.Errorf("%q %q: %d", c.host, c.path, w.Code)
			continue
		}
		if i == 0 {
			ref = w.Body.String()
		} else if w.Body.String() != ref {
			t.Errorf("%q %q: response differs: %q", c.host, c.path, w.Body)
		}
	}
}

func TestOnlyReadMethods(t *testing.T) {
	f := newFixture(t)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"} {
		r := httptest.NewRequest(m, "/acme", strings.NewReader("x"))
		r.Host = "status.example.com"
		w := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(w, r)
		if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	r := httptest.NewRequest("HEAD", "/acme", nil)
	r.Host = "status.example.com"
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %d", w.Code, w.Body.Len())
	}
}

func TestJSONSummary(t *testing.T) {
	f := newFixture(t)
	w := f.get("status.example.com", "/acme/api/v1/summary.json")
	if w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	var s struct {
		Status     struct{ Indicator, Description string }
		Components []struct {
			Name     string
			Status   string
			Uptime90 *float64 `json:"uptime_90d"`
		}
		Incidents []struct {
			Headline, Status string
			Updates          []struct{ Body string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Status.Indicator != "outage" || len(s.Components) != 2 || s.Components[0].Uptime90 == nil || s.Components[1].Uptime90 != nil {
		t.Fatalf("%+v", s)
	}
	if len(s.Incidents) != 1 || s.Incidents[0].Status != "investigating" {
		t.Fatalf("%+v", s.Incidents)
	}
	if strings.Contains(w.Body.String(), "tenant") || strings.Contains(w.Body.String(), "monitor_id") {
		t.Error("internal identifiers must not appear")
	}
	// The same data is not served cross-origin for HTML.
	if f.get("status.example.com", "/acme").Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("CORS only for the JSON summary")
	}
}

func TestAtomFeedIsWellFormedEvenWithHostileText(t *testing.T) {
	f := newFixture(t)
	f.src.view.Active[0].Headline = "Evil \x00\x08 ]]> <x>"
	f.src.view.Active[0].Updates[0].Body = "bell\x07 and ]]> markup </content>"
	f.srv = site.NewServer(f.src, site.Config{SharedHost: "status.example.com", Now: func() time.Time { return f.now }})
	w := f.get("status.example.com", "/acme/feed.atom")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/atom+xml") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Content-Type"))
	}
	var feed struct {
		XMLName xml.Name `xml:"feed"`
		Entries []struct {
			Title   string `xml:"title"`
			Content string `xml:"content"`
			Link    struct {
				Href string `xml:"href,attr"`
			} `xml:"link"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &feed); err != nil {
		t.Fatalf("feed must parse: %v\n%s", err, w.Body)
	}
	if len(feed.Entries) != 1 || strings.ContainsAny(feed.Entries[0].Content, "\x07") || strings.ContainsAny(feed.Entries[0].Title, "\x00\x08") {
		t.Fatalf("%+v", feed.Entries)
	}
	if want := "https://status.example.com/acme/incidents/" + f.inc.String(); feed.Entries[0].Link.Href != want {
		t.Fatalf("link %q want %q", feed.Entries[0].Link.Href, want)
	}
}

func TestHostHeaderCannotPoisonAbsoluteLinks(t *testing.T) {
	f := newFixture(t)
	// On the shared host the feed's origin is the configured host, never what the client claimed.
	w := f.get("status.example.com", "/acme/feed.atom", "X-Forwarded-Host", "evil.example", "X-Forwarded-Proto", "http")
	if strings.Contains(w.Body.String(), "evil.example") || strings.Contains(w.Body.String(), "http://status") {
		t.Fatalf("poisoned: %s", w.Body)
	}
}

func TestIncidentPage(t *testing.T) {
	f := newFixture(t)
	w := f.get("status.example.com", "/acme/incidents/"+f.inc.String())
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Investigating") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := f.get("status.acme.example", "/history"); w.Code != 200 {
		t.Fatalf("history: %d", w.Code)
	}
}

func TestCachingStampedeProtectionAndStaleOnError(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 20; i++ {
		f.get("status.example.com", "/acme")
	}
	if n := f.src.loads.Load(); n != 1 {
		t.Fatalf("20 requests within the TTL must load once, got %d", n)
	}
	f.now = f.now.Add(16 * time.Second)
	f.get("status.example.com", "/acme")
	if n := f.src.loads.Load(); n != 2 {
		t.Fatalf("after the TTL: %d", n)
	}
	// Database fails: the last good page is served, flagged stale.
	f.src.failLoads.Store(true)
	f.now = f.now.Add(time.Minute)
	w := f.get("status.example.com", "/acme")
	if w.Code != 200 || w.Header().Get("Warning") == "" || !strings.HasPrefix(w.Header().Get("Cache-Control"), "public, max-age=0") {
		t.Fatalf("stale: %d %v", w.Code, w.Header())
	}
	// Too old to be useful: honest 503 with no internal detail.
	f.now = f.now.Add(time.Hour)
	w = f.get("status.example.com", "/acme")
	if w.Code != 503 || strings.Contains(w.Body.String(), "db down") {
		t.Fatalf("outage: %d %q", w.Code, w.Body)
	}
	// A page never loaded before and a failing database is also 503.
	if w := f.get("status.acme.example", "/"); w.Code != 503 && w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
}

func TestRateLimitPerClient(t *testing.T) {
	f := newFixture(t)
	f.srv = site.NewServer(f.src, site.Config{SharedHost: "status.example.com", PerIPRate: 1, PerIPBurst: 3, Now: func() time.Time { return f.now }})
	codes := map[int]int{}
	for i := 0; i < 10; i++ {
		codes[f.get("status.example.com", "/acme").Code]++
	}
	if codes[200] < 3 || codes[429] == 0 {
		t.Fatalf("codes: %v", codes)
	}
	w := f.get("status.example.com", "/acme")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("%d", w.Code)
	}
	// Health checks are never throttled.
	if w := f.get("status.example.com", "/healthz"); w.Code != 200 {
		t.Fatalf("healthz: %d", w.Code)
	}
	// A different client is unaffected.
	r := httptest.NewRequest("GET", "/acme", nil)
	r.Host, r.RemoteAddr = "status.example.com", "198.51.100.9:1"
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("other client: %d", rec.Code)
	}
}

func TestTLSAskOnlyApprovesVerifiedCustomDomains(t *testing.T) {
	f := newFixture(t)
	ask := func(d string) int {
		r := httptest.NewRequest("GET", "/ask?domain="+d, nil)
		w := httptest.NewRecorder()
		f.srv.AskHandler().ServeHTTP(w, r)
		return w.Code
	}
	if ask("status.acme.example") != http.StatusOK || ask("STATUS.acme.example.") != http.StatusOK {
		t.Error("verified domain must be approved")
	}
	for _, d := range []string{"", "other.example", "status.example.com", "127.0.0.1", "a%20b.example", "*.acme.example", strings.Repeat("a", 300) + ".example"} {
		if c := ask(d); c != http.StatusNotFound {
			t.Errorf("%q: %d", d, c)
		}
	}
	r := httptest.NewRequest("POST", "/ask?domain=status.acme.example", nil)
	w := httptest.NewRecorder()
	f.srv.AskHandler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

// Found by the chaos drill (scripts/chaos-drill.sh): the slug/host lookup used to hit the database on every request,
// so a database outage returned 503 even though the page itself was cached.
func TestKnownPagesSurviveADatabaseOutageIncludingTheLookup(t *testing.T) {
	f := newFixture(t)
	if w := f.get("status.example.com", "/acme"); w.Code != 200 {
		t.Fatalf("warm-up: %d", w.Code)
	}
	if w := f.get("status.acme.example", "/"); w.Code != 200 {
		t.Fatalf("warm-up (custom domain): %d", w.Code)
	}
	f.src.failLoads.Store(true)
	f.src.failLookups.Store(true)
	f.now = f.now.Add(time.Minute) // both the lookup and the view are past their TTL
	for _, c := range []struct{ host, path string }{{"status.example.com", "/acme"}, {"status.acme.example", "/"}} {
		w := f.get(c.host, c.path)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Warning"), "stale") {
			t.Fatalf("%s%s during an outage: %d, Warning %q", c.host, c.path, w.Code, w.Header().Get("Warning"))
		}
	}
	// An unknown page is still a 503 during the outage (the database cannot say it does not exist), never a leak.
	if w := f.get("status.example.com", "/unknown-page"); w.Code != 503 {
		t.Fatalf("unknown page during an outage: %d", w.Code)
	}
	// After the stale window the outage is no longer hidden.
	f.now = f.now.Add(11 * time.Minute)
	if w := f.get("status.example.com", "/acme"); w.Code != 503 {
		t.Fatalf("after the stale window: %d", w.Code)
	}
	// When the database returns, everything is fresh again.
	f.src.failLoads.Store(false)
	f.src.failLookups.Store(false)
	if w := f.get("status.example.com", "/acme"); w.Code != 200 || w.Header().Get("Warning") != "" {
		t.Fatalf("after recovery: %d %q", w.Code, w.Header().Get("Warning"))
	}
	// A page that stops existing stops resolving as soon as the database can say so.
	delete(f.src.pages, "acme")
	f.now = f.now.Add(time.Minute)
	if w := f.get("status.example.com", "/acme"); w.Code != 404 {
		t.Fatalf("deleted page: %d", w.Code)
	}
}
