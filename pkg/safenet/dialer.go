package safenet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Resolver looks up addresses; *net.Resolver satisfies it. Tests inject a fake to simulate DNS rebinding.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ErrNoAddresses is returned when a name resolves to nothing usable.
var ErrNoAddresses = errors.New("host did not resolve to any address")

// Dialer connects only to addresses permitted by Policy.
type Dialer struct {
	Policy      Policy
	Resolver    Resolver      // default: pure-Go resolver
	DialTimeout time.Duration // per attempt (default 5s)
	MaxAddrs    int           // how many verified addresses to try (default 3)
}

// NewDialer returns a production dialer (zero Policy, pure-Go resolver).
func NewDialer() *Dialer {
	return &Dialer{Resolver: &net.Resolver{PreferGo: true}, DialTimeout: 5 * time.Second, MaxAddrs: 3}
}

func (d *Dialer) resolver() Resolver {
	if d.Resolver != nil {
		return d.Resolver
	}
	return &net.Resolver{PreferGo: true}
}

// Resolve returns the verified addresses for host. Every address must pass the policy; if any does not, the
// whole name is refused so a mixed public+internal answer can never be "partially" used.
func (d *Dialer) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if reason, blocked := d.Policy.Blocked(ip); blocked {
			return nil, &BlockedError{Host: host, Reason: reason}
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	addrs, err := d.resolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, ErrNoAddresses
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if reason, blocked := d.Policy.Blocked(a); blocked {
			return nil, &BlockedError{Host: host, Reason: fmt.Sprintf("%s resolves to a disallowed address (%s)", host, reason)}
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// control runs inside the connect(2) path with the final socket address. It is the last line of defence and
// makes the guarantee independent of how the address was obtained.
func (d *Dialer) control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return &BlockedError{Host: address, Reason: "malformed socket address"}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return &BlockedError{Host: host, Reason: "socket address is not an IP"}
	}
	if reason, blocked := d.Policy.Blocked(ip); blocked {
		return &BlockedError{Host: host, Reason: reason}
	}
	return nil
}

// DialContext resolves once, verifies, then dials the verified IP (never the name). It matches the
// signature of http.Transport.DialContext.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, &BlockedError{Host: address, Reason: "only TCP is supported"}
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTarget, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port", ErrInvalidTarget)
	}
	addrs, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	max := d.MaxAddrs
	if max <= 0 {
		max = 3
	}
	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	nd := &net.Dialer{Timeout: timeout, Control: d.control, KeepAlive: -1}

	var lastErr error
	for i, a := range addrs {
		if i >= max {
			break
		}
		nw := "tcp4"
		if a.Is6() {
			nw = "tcp6"
		}
		conn, err := nd.DialContext(ctx, nw, netip.AddrPortFrom(a, uint16(port)).String()) // #nosec G115 -- port validated 1..65535
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
