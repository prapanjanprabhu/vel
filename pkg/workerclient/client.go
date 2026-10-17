// Package workerclient is the worker side of the gateway protocol: an mTLS HTTP client and the claim/execute/
// report loop. Workers hold no database credentials and no secrets other than their own client key.
package workerclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/workerapi"
)

// Client talks to the gateway.
type Client struct {
	base *url.URL
	http *http.Client
}

// StatusError is a non-2xx gateway answer.
type StatusError struct {
	Status int
	Code   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("gateway returned %d (%s)", e.Status, e.Code)
}

// NewClient builds a client with an explicit TLS configuration (used by tests and by NewFromFiles).
func NewClient(gatewayURL string, tlsCfg *tls.Config) (*Client, error) {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("workerclient: gateway URL must be https://host:port")
	}
	return &Client{
		base: u,
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy:               nil, // the gateway is reached directly over the private network
				TLSClientConfig:     tlsCfg,
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        4,
				IdleConnTimeout:     60 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// certReloader serves the client certificate from disk, re-reading it when the files change (rotation
// without restart).
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	mtime             time.Time
	cert              *tls.Certificate
}

func (r *certReloader) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && st.ModTime().Equal(r.mtime) {
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.mtime = &c, st.ModTime()
	return r.cert, nil
}

// NewFromFiles builds an mTLS client from PEM files: the worker certificate and key, and the CA that signed the
// gateway's server certificate.
func NewFromFiles(gatewayURL, certFile, keyFile, caFile string) (*Client, error) {
	caPEM, err := os.ReadFile(caFile) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("workerclient: no certificates in CA file")
	}
	rl := &certReloader{certFile: certFile, keyFile: keyFile}
	if _, err := rl.get(nil); err != nil {
		return nil, fmt.Errorf("workerclient: load client certificate: %w", err)
	}
	return NewClient(gatewayURL, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, GetClientCertificate: rl.get})
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.ResolveReference(&url.URL{Path: path}).String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &StatusError{Status: resp.StatusCode, Code: e.Error}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Claim leases up to max jobs.
func (c *Client) Claim(ctx context.Context, max int) ([]workerapi.Job, error) {
	var resp workerapi.ClaimResponse
	if err := c.post(ctx, workerapi.PathClaim, workerapi.ClaimRequest{Max: max}, &resp); err != nil {
		return nil, err
	}
	return resp.Jobs, nil
}

// Report sends a job's result.
func (c *Client) Report(ctx context.Context, lease uuid.UUID, res checks.Result) error {
	return c.post(ctx, workerapi.PathResult, workerapi.ResultRequest{LeaseID: lease, Result: res}, nil)
}

// Heartbeat tells the gateway the worker is alive.
func (c *Client) Heartbeat(ctx context.Context, version string) error {
	return c.post(ctx, workerapi.PathHeartbeat, workerapi.HeartbeatRequest{Version: version}, nil)
}
