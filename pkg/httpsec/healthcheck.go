package httpsec

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// ProbeURL turns a listen address into the URL a container health check should request: a wildcard or empty host
// becomes 127.0.0.1, so "0.0.0.0:8080" and ":8080" both probe the local loopback.
func ProbeURL(listenAddr, def, path string) string {
	if listenAddr == "" {
		listenAddr = def
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host, port = "127.0.0.1", "0"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + path
}

// Probe requests url and returns nil only for HTTP 200. Distroless images have no shell or curl, so each service
// binary offers this as its own `-healthcheck` flag.
func Probe(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req) // loopback only: the URL is built from the local listen address
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check answered %d", resp.StatusCode)
	}
	return nil
}

// ProbeExit runs Probe and returns a process exit code (0 healthy, 1 not). It prints nothing: the orchestrator only
// needs the exit status.
func ProbeExit(listenAddr, def, path string) int {
	if err := Probe(context.Background(), ProbeURL(listenAddr, def, path)); err != nil {
		return 1
	}
	return 0
}
