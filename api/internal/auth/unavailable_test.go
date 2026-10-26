package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnavailableClassifiesDependencyOutagesNotBugs(t *testing.T) {
	for name, err := range map[string]error{
		"connect error":    &pgconn.ConnectError{},
		"refused":          fmt.Errorf("query: %w", syscall.ECONNREFUSED),
		"reset":            fmt.Errorf("query: %w", syscall.ECONNRESET),
		"timeout":          fmt.Errorf("query: %w", context.DeadlineExceeded),
		"eof":              fmt.Errorf("query: %w", io.ErrUnexpectedEOF),
		"net error":        &net.OpError{Op: "dial", Err: errors.New("no route")},
		"admin shutdown":   &pgconn.PgError{Code: "57P01"},
		"too many":         &pgconn.PgError{Code: "53300"},
		"pgx text":         errors.New("failed to connect to `host=db`: dial error"),
		"closed pool":      errors.New("closed pool"),
		"connection class": &pgconn.PgError{Code: "08006"},
	} {
		if !Unavailable(err) {
			t.Errorf("%s should be treated as an outage", name)
		}
	}
	for name, err := range map[string]error{
		"plain bug":         errors.New("nil pointer in handler"),
		"unique violation":  &pgconn.PgError{Code: "23505"},
		"permission":        &pgconn.PgError{Code: "42501"},
		"syntax":            &pgconn.PgError{Code: "42601"},
		"cancelled by user": context.Canceled,
	} {
		if Unavailable(err) {
			t.Errorf("%s must stay a 500 (a bug to look at), not a retryable outage", name)
		}
	}
}
