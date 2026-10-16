package safenet

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ErrTooManyRedirects is returned when a redirect chain exceeds the configured limit.
var ErrTooManyRedirects = errors.New("too many redirects")

// ClientOptions bound what a single request may do.
type ClientOptions struct {
	Dialer         *Dialer
	MaxRedirects   int           // 0 = do not follow
	MaxHeaderBytes int64         // response header cap (default 64 KiB)
	TLSHandshake   time.Duration // default 10s
	HeaderTimeout  time.Duration // default 15s
}

// NewHTTPClient builds an http.Client that cannot reach disallowed destinations: it never uses proxies,
// never reuses connections, and re-validates every redirect hop with ParseHTTPTarget before dialing.
// Total request time must be bounded by the caller's context.
func NewHTTPClient(o ClientOptions) *http.Client {
	if o.Dialer == nil {
		o.Dialer = NewDialer()
	}
	if o.MaxHeaderBytes <= 0 {
		o.MaxHeaderBytes = 64 << 10
	}
	if o.TLSHandshake <= 0 {
		o.TLSHandshake = 10 * time.Second
	}
	if o.HeaderTimeout <= 0 {
		o.HeaderTimeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:                  nil, // never ProxyFromEnvironment: an env proxy would bypass the dialer
		DialContext:            o.Dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    o.TLSHandshake,
		ResponseHeaderTimeout:  o.HeaderTimeout,
		MaxResponseHeaderBytes: o.MaxHeaderBytes,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
	}
	return &http.Client{
		Transport: tr,
		Jar:       nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > o.MaxRedirects {
				if o.MaxRedirects == 0 {
					return http.ErrUseLastResponse
				}
				return ErrTooManyRedirects
			}
			if _, err := ParseHTTPTarget(req.URL.String()); err != nil {
				return fmt.Errorf("redirect refused: %w", err)
			}
			return nil
		},
	}
}

// ReadLimited reads at most max bytes and reports whether more data was available.
func ReadLimited(r io.Reader, max int64) (data []byte, truncated bool, err error) {
	data, err = io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return data, false, err
	}
	if int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}
