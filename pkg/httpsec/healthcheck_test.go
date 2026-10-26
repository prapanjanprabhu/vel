package httpsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeURL(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0:8080":   "http://127.0.0.1:8080/healthz",
		":8081":          "http://127.0.0.1:8081/healthz",
		"127.0.0.1:9000": "http://127.0.0.1:9000/healthz",
		"":               "http://127.0.0.1:8080/healthz",
	} {
		if got := ProbeURL(in, "127.0.0.1:8080", "/healthz"); got != want {
			t.Errorf("ProbeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProbeOnlyAcceptsOK(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	if err := Probe(context.Background(), ok.URL); err != nil {
		t.Fatalf("healthy: %v", err)
	}
	if err := Probe(context.Background(), bad.URL); err == nil {
		t.Fatal("503 must be unhealthy")
	}
	ok.Close()
	if err := Probe(context.Background(), ok.URL); err == nil {
		t.Fatal("a closed port must be unhealthy")
	}
}
