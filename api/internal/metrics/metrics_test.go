package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrape(t *testing.T, r *Registry) string {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape: %d", rec.Code)
	}
	return rec.Body.String()
}

func TestRecordsRoutePatternsNotURLs(t *testing.T) {
	r := New("v1")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/things/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("POST /v1/fail", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", 500) })
	h := r.Middleware(mux)
	for _, p := range []string{"/v1/things/alice@example.test", "/v1/things/secret-token-123", "/nope/x?token=abc"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", p, nil))
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/fail", nil))
	out := scrape(t, r)
	for _, want := range []string{
		`vel_http_requests_total{route="GET /v1/things/{id}",method="GET",class="2xx"} 2`,
		`vel_http_requests_total{route="POST /v1/fail",method="POST",class="5xx"} 1`,
		`route="unmatched"`,
		`vel_http_request_duration_seconds_count{route="POST /v1/fail"} 1`,
		`vel_build_info{version="v1"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, leak := range []string{"alice", "secret-token", "token=abc"} {
		if strings.Contains(out, leak) {
			t.Errorf("metrics leak %q", leak)
		}
	}
}

func TestLabelsStayBoundedUnderHostileMethods(t *testing.T) {
	r := New("v")
	h := r.Middleware(http.NotFoundHandler())
	for _, m := range []string{"BREW", "PROPFIND", "XAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Method = m
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	out := scrape(t, r)
	if strings.Contains(out, "BREW") || strings.Contains(out, "PROPFIND") || !strings.Contains(out, `method="other",class="4xx"} 3`) {
		t.Fatalf("methods not normalised:\n%s", out)
	}
}

func TestOnlyMetricsPathAndGauges(t *testing.T) {
	r := New("v")
	r.AddGauges(func() map[string]float64 { return map[string]float64{"vel_db_pool_acquired_conns": 3} })
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/other", nil))
	if rec.Code != 404 {
		t.Fatalf("other path: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/metrics", nil))
	if rec.Code != 404 {
		t.Fatalf("post: %d", rec.Code)
	}
	if out := scrape(t, r); !strings.Contains(out, "vel_db_pool_acquired_conns 3") {
		t.Fatalf("gauge missing:\n%s", out)
	}
}
