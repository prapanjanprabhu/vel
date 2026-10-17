// Command velca manages the private CA used for worker mutual TLS.
//
//	velca init          -dir ca
//	velca issue-server  -dir ca -dns gateway.internal -ip 10.8.0.1 -out gateway
//	velca issue-worker  -dir ca -region eu -name worker-eu-1 -out worker-eu-1     (needs VEL_MIGRATE_DSN)
//	velca revoke        -serial <hex>                                             (needs VEL_MIGRATE_DSN)
//
// Issuing a worker certificate also registers its serial in the workers table; the gateway only accepts
// registered, non-revoked serials, so a stolen-but-unregistered or revoked certificate is useless even though it
// still chains to the CA. Key files are written 0600 and existing files are never overwritten.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "issue-server":
		err = cmdIssueServer(os.Args[2:])
	case "issue-worker":
		err = cmdIssueWorker(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "velca:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: velca init|issue-server|issue-worker|revoke [flags]")
	os.Exit(2)
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- operator-supplied output path
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "ca", "directory for ca.crt and ca.key")
	cn := fs.String("cn", "Vel private CA", "CA common name")
	_ = fs.Parse(args)
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	ca, err := pki.NewCA(*cn, time.Now())
	if err != nil {
		return err
	}
	cert, key, err := ca.MarshalCA()
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(*dir, "ca.crt"), cert, 0o644); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(*dir, "ca.key"), key, 0o600); err != nil {
		return err
	}
	fmt.Printf("CA written to %s (back up ca.key offline; anyone holding it can mint worker identities)\n", *dir)
	return nil
}

func loadCA(dir string) (*pki.CA, error) {
	c, err := os.ReadFile(filepath.Join(dir, "ca.crt")) // #nosec G304 -- operator-supplied directory
	if err != nil {
		return nil, err
	}
	k, err := os.ReadFile(filepath.Join(dir, "ca.key")) // #nosec G304 -- operator-supplied directory
	if err != nil {
		return nil, err
	}
	return pki.LoadCA(c, k)
}

func writeIssued(out string, iss *pki.Issued, prefix string) error {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(out, prefix+".crt"), iss.CertPEM, 0o644); err != nil {
		return err
	}
	return writeNew(filepath.Join(out, prefix+".key"), iss.KeyPEM, 0o600)
}

func cmdIssueServer(args []string) error {
	fs := flag.NewFlagSet("issue-server", flag.ExitOnError)
	dir := fs.String("dir", "ca", "CA directory")
	dns := fs.String("dns", "", "comma-separated DNS names")
	ips := fs.String("ip", "", "comma-separated IP addresses")
	out := fs.String("out", "gateway", "output directory")
	days := fs.Int("days", 90, "validity in days")
	_ = fs.Parse(args)
	if *dns == "" && *ips == "" {
		return errors.New("give at least one of -dns or -ip")
	}
	ca, err := loadCA(*dir)
	if err != nil {
		return err
	}
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	iss, err := ca.IssueServer(split(*dns), split(*ips), time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		return err
	}
	if err := writeIssued(*out, iss, "server"); err != nil {
		return err
	}
	fmt.Printf("server certificate %s valid until %s\n", iss.Serial, iss.NotAfter.Format(time.RFC3339))
	return nil
}

func connect(ctx context.Context) (*pgx.Conn, error) {
	dsn := os.Getenv("VEL_MIGRATE_DSN")
	if dsn == "" {
		return nil, errors.New("VEL_MIGRATE_DSN is required (schema-owner connection)")
	}
	return pgx.Connect(ctx, dsn)
}

func cmdIssueWorker(args []string) error {
	fs := flag.NewFlagSet("issue-worker", flag.ExitOnError)
	dir := fs.String("dir", "ca", "CA directory")
	region := fs.String("region", "", "region id (e.g. in, eu, us)")
	name := fs.String("name", "", "worker name (lower-case, digits, hyphens)")
	out := fs.String("out", "", "output directory (default: worker name)")
	days := fs.Int("days", 30, "validity in days (max 90)")
	_ = fs.Parse(args)
	if *out == "" {
		*out = *name
	}
	ca, err := loadCA(*dir)
	if err != nil {
		return err
	}
	iss, err := ca.IssueWorker(*region, *name, time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `INSERT INTO workers (serial, region, name) VALUES ($1, $2, $3)`, iss.Serial, *region, *name); err != nil {
		return fmt.Errorf("register worker: %w", err)
	}
	if err := writeIssued(*out, iss, "worker"); err != nil {
		return err
	}
	fmt.Printf("worker %s/%s certificate %s valid until %s (registered)\n", *region, *name, iss.Serial, iss.NotAfter.Format(time.RFC3339))
	return nil
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	serial := fs.String("serial", "", "certificate serial (hex)")
	_ = fs.Parse(args)
	if *serial == "" {
		return errors.New("-serial is required")
	}
	ctx := context.Background()
	conn, err := connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	tag, err := conn.Exec(ctx, `UPDATE workers SET revoked_at = now() WHERE serial = $1 AND revoked_at IS NULL`, strings.ToLower(*serial))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("no active worker with that serial")
	}
	fmt.Println("revoked; the gateway refuses it within its cache window (30 s)")
	return nil
}
