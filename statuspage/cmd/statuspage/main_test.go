package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthAndReadOnly(t *testing.T) {
	h := newHandler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz: %d", rec.Code)
	}

	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/healthz", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /healthz = %d, want 405", m, rec.Code)
		}
	}

	if got := rec.Header().Get("Set-Cookie"); got != "" {
		t.Errorf("status page must never set cookies, got %q", got)
	}
}
