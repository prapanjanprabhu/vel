package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vel-app/vel/api/internal/httpapi"
	"github.com/vel-app/vel/api/internal/metrics"
)

func TestMetricsSeeMatchedRoutePatternThroughTheHardeningWrapper(t *testing.T) {
	reg := metrics.New("test")
	h := httpapi.New(nil, reg, func(mux *http.ServeMux) {
		mux.HandleFunc("GET /v1/demo/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/demo/someone@example.test", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))

	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	out := rec.Body.String()
	if !strings.Contains(out, `route="GET /v1/demo/{id}",method="GET",class="2xx"} 1`) || !strings.Contains(out, `route="GET /healthz"`) {
		t.Fatalf("patterns missing:\n%s", out)
	}
	if strings.Contains(out, "someone@example.test") {
		t.Fatal("a path value reached the metrics")
	}
	// The public handler must never serve metrics.
	pub := httptest.NewRecorder()
	h.ServeHTTP(pub, httptest.NewRequest("GET", "/metrics", nil))
	if pub.Code != http.StatusNotFound {
		t.Fatalf("/metrics on the public handler: %d", pub.Code)
	}
}
