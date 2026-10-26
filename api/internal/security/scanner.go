package security

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/pkg/watch"
)

// Check names, in the order they are scheduled for a new domain.
var allChecks = []string{"reverify", "dns", "expiry", "tls", "headers", "content", "ct", "ports"}

// How often each check runs. Passive checks are cheap; active ones are spaced so the owner's server sees only a
// handful of requests per day.
var interval = map[string]time.Duration{
	"reverify": 24 * time.Hour, "dns": time.Hour, "expiry": 24 * time.Hour, "tls": 6 * time.Hour,
	"headers": 6 * time.Hour, "content": time.Hour, "ct": 6 * time.Hour, "ports": 24 * time.Hour,
}

const (
	leaseFor        = 10 * time.Minute
	checkTimeout    = 3 * time.Minute
	retryAfterError = 30 * time.Minute
	revokeAfter     = 3 // consecutive definite "proof is gone" results
	snapshotKeep    = 30 * 24 * time.Hour
)

// Scanner runs due checks for verified domains with the system role.
type Scanner struct {
	pool        *pgxpool.Pool
	prober      Prober
	log         *slog.Logger
	now         func() time.Time
	Concurrency int
}

// NewScanner creates a Scanner. pool must connect as the system role.
func NewScanner(pool *pgxpool.Pool, prober Prober, log *slog.Logger) *Scanner {
	return &Scanner{pool: pool, prober: prober, log: log, now: time.Now, Concurrency: 4}
}

// SetClock replaces the time source (tests).
func (s *Scanner) SetClock(now func() time.Time) { s.now = now }

type job struct {
	domainID, tenantID uuid.UUID
	check              string
}

type domainRow struct {
	id, tenantID uuid.UUID
	host, method string
	token        string
	recordTypes  []string
	failures     int
}

// finding is a candidate finding produced by a check.
type finding struct {
	source, rule, fingerprint, severity, title string
	evidence                                   map[string]any
	autoResolve                                bool
}

// RunDue schedules new domains, claims up to batch due checks and runs them. It returns how many ran.
func (s *Scanner) RunDue(ctx context.Context, batch int) (int, error) {
	now := s.now()
	if err := s.ensureSchedule(ctx, now); err != nil {
		return 0, err
	}
	jobs, err := s.claim(ctx, now, batch)
	if err != nil {
		return 0, err
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(s.Concurrency, 1))
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer func() { <-sem; wg.Done() }()
			s.runOne(ctx, j)
		}(j)
	}
	wg.Wait()
	return len(jobs), nil
}

// ensureSchedule creates schedule rows for verified domains and removes them for domains that are not (or no
// longer) verified or have not authorised the port check. This is what makes "verified only" structural: a domain
// without a verified_at has no schedule, and claim() joins on verified_at as well.
func (s *Scanner) ensureSchedule(ctx context.Context, now time.Time) error {
	if _, err := s.pool.Exec(ctx, `INSERT INTO watch_schedule (domain_id, tenant_id, check_name, next_run_at)
		SELECT d.id, d.tenant_id, c, $1 FROM watched_domains d CROSS JOIN unnest($2::text[]) AS c
		WHERE d.verified_at IS NOT NULL AND (c <> 'ports' OR d.port_scan_authorized_at IS NOT NULL)
		  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = d.tenant_id AND t.status = 'active')
		ON CONFLICT DO NOTHING`, now, allChecks); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM watch_schedule w USING watched_domains d
		WHERE d.id = w.domain_id AND d.tenant_id = w.tenant_id
		  AND (d.verified_at IS NULL OR (w.check_name = 'ports' AND d.port_scan_authorized_at IS NULL))`)
	return err
}

func (s *Scanner) claim(ctx context.Context, now time.Time, batch int) ([]job, error) {
	rows, err := s.pool.Query(ctx, `
		WITH picked AS (
		  SELECT w.domain_id, w.check_name FROM watch_schedule w
		    JOIN watched_domains d ON d.id = w.domain_id AND d.tenant_id = w.tenant_id
		   WHERE w.next_run_at <= $1 AND (w.lease_until IS NULL OR w.lease_until < $1)
		     AND d.verified_at IS NOT NULL
		     AND (w.check_name <> 'ports' OR d.port_scan_authorized_at IS NOT NULL)
		     AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = d.tenant_id AND t.status = 'active')
		   ORDER BY w.next_run_at LIMIT $2 FOR UPDATE OF w SKIP LOCKED)
		UPDATE watch_schedule w SET lease_until = $3 FROM picked
		 WHERE w.domain_id = picked.domain_id AND w.check_name = picked.check_name
		RETURNING w.domain_id, w.tenant_id, w.check_name`, now, batch, now.Add(leaseFor))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.domainID, &j.tenantID, &j.check); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Scanner) loadDomain(ctx context.Context, j job) (*domainRow, error) {
	d := &domainRow{id: j.domainID, tenantID: j.tenantID}
	err := s.pool.QueryRow(ctx, `SELECT hostname, verification_method, verification_token, dns_record_types, verify_failures
		FROM watched_domains WHERE id = $1 AND tenant_id = $2 AND verified_at IS NOT NULL`, j.domainID, j.tenantID).
		Scan(&d.host, &d.method, &d.token, &d.recordTypes, &d.failures)
	return d, err
}

func (s *Scanner) runOne(ctx context.Context, j job) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var runErr error
	d, err := s.loadDomain(ctx, j)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return // revoked or deleted while queued; the schedule row is removed on the next pass
	case err != nil:
		runErr = err
	default:
		runErr = s.dispatch(ctx, d, j.check)
	}
	now := s.now()
	next := now.Add(interval[j.check])
	class := ""
	if runErr != nil {
		next = now.Add(min(retryAfterError, interval[j.check]))
		class = errClass(runErr)
		s.log.Warn("security check failed", "check", j.check, "domain", j.domainID, "error", class)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE watch_schedule SET last_run_at = $3, last_ok = $4, last_error = NULLIF($5, ''), next_run_at = $6, lease_until = NULL
		WHERE domain_id = $1 AND check_name = $2`, j.domainID, j.check, now, runErr == nil, class, next); err != nil {
		s.log.Error("could not record security check result", "error", err)
	}
}

func errClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

func (s *Scanner) dispatch(ctx context.Context, d *domainRow, check string) error {
	switch check {
	case "reverify":
		return s.reverify(ctx, d)
	case "dns":
		return s.dnsCheck(ctx, d)
	case "expiry":
		return s.expiryCheck(ctx, d)
	case "tls":
		return s.tlsCheck(ctx, d)
	case "headers":
		return s.headersCheck(ctx, d)
	case "content":
		return s.contentCheck(ctx, d)
	case "ct":
		return s.ctCheck(ctx, d)
	case "ports":
		return s.portsCheck(ctx, d)
	}
	return fmt.Errorf("unknown check %q", check)
}

// ---- findings persistence -----------------------------------------------------------------------------

const sevRank = `CASE %s WHEN 'low' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END`

func marshalEvidence(m map[string]any) []byte {
	if m == nil {
		m = map[string]any{}
	}
	b, err := json.Marshal(m)
	if err != nil || len(b) > 12000 {
		return []byte(`{"truncated":true}`)
	}
	return b
}

// syncState records the current state findings of one source and resolves the ones that are gone. A finding the
// team marked false_positive is left alone, so it does not come back; a resolved finding that reappears reopens
// (and is announced again); an acknowledged one reopens only when its severity went up.
func syncState(ctx context.Context, tx pgx.Tx, d *domainRow, source string, desired []finding, now time.Time) error {
	fps := make([]string, 0, len(desired))
	for _, f := range desired {
		fps = append(fps, f.fingerprint)
		_, err := tx.Exec(ctx, `INSERT INTO security_findings (tenant_id, domain_id, source, rule, fingerprint, severity, title, evidence, auto_resolve, first_seen_at, last_seen_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, $9)
			ON CONFLICT (tenant_id, domain_id, fingerprint) DO UPDATE SET
			  last_seen_at = EXCLUDED.last_seen_at, title = EXCLUDED.title, evidence = EXCLUDED.evidence,
			  status = CASE WHEN security_findings.status = 'resolved'
			                 OR (security_findings.status = 'acknowledged' AND `+fmt.Sprintf(sevRank, "EXCLUDED.severity")+` > `+fmt.Sprintf(sevRank, "security_findings.severity")+`)
			               THEN 'open' ELSE security_findings.status END,
			  notified_at = CASE WHEN security_findings.status = 'resolved'
			                      OR (security_findings.status = 'acknowledged' AND `+fmt.Sprintf(sevRank, "EXCLUDED.severity")+` > `+fmt.Sprintf(sevRank, "security_findings.severity")+`)
			                    THEN NULL ELSE security_findings.notified_at END,
			  resolved_at = CASE WHEN security_findings.status = 'resolved' THEN NULL ELSE security_findings.resolved_at END,
			  severity = EXCLUDED.severity`,
			d.tenantID, d.id, source, f.rule, f.fingerprint, f.severity, truncateStr(f.title, 300), marshalEvidence(f.evidence), now)
		if err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE security_findings SET status = 'resolved', resolved_at = $4
		WHERE tenant_id = $1 AND domain_id = $2 AND source = $3 AND auto_resolve AND status IN ('open', 'acknowledged')
		  AND fingerprint <> ALL($5::text[])`, d.tenantID, d.id, source, now, fps)
	return err
}

// addEvent records a one-off event finding (DNS changed, new certificate). The fingerprint makes it idempotent.
func addEvent(ctx context.Context, tx pgx.Tx, d *domainRow, f finding, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO security_findings (tenant_id, domain_id, source, rule, fingerprint, severity, title, evidence, auto_resolve, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, $9, $9) ON CONFLICT (tenant_id, domain_id, fingerprint) DO NOTHING`,
		d.tenantID, d.id, f.source, f.rule, f.fingerprint, f.severity, truncateStr(f.title, 300), marshalEvidence(f.evidence), now)
	return err
}

func truncateStr(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func rulesToFindings(source string, rules []watch.Rule, extra map[string]any) []finding {
	var out []finding
	for _, r := range rules {
		if r.Severity == watch.SevInfo {
			continue
		}
		ev := map[string]any{"detail": r.Detail, "rule": r.ID}
		for k, v := range extra {
			ev[k] = v
		}
		out = append(out, finding{source: source, rule: r.ID, fingerprint: r.ID, severity: r.Severity, title: r.Title, evidence: ev, autoResolve: true})
	}
	return out
}

func (s *Scanner) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, fn)
}

// ---- the checks ----------------------------------------------------------------------------------------

func (s *Scanner) reverify(ctx context.Context, d *domainRow) error {
	var out watch.Outcome
	if d.method == watch.MethodHTTP {
		out = s.prober.ProofHTTP(ctx, d.host, d.token)
	} else {
		out = s.prober.ProofDNS(ctx, d.host, d.token)
	}
	now := s.now()
	switch out {
	case watch.Proven:
		_, err := s.pool.Exec(ctx, `UPDATE watched_domains SET last_checked_at = $2, verify_failures = 0 WHERE id = $1`, d.id, now)
		return err
	case watch.Unknown:
		_, err := s.pool.Exec(ctx, `UPDATE watched_domains SET last_checked_at = $2 WHERE id = $1`, d.id, now)
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		var failures int
		if err := tx.QueryRow(ctx, `UPDATE watched_domains SET last_checked_at = $2, verify_failures = verify_failures + 1,
			verified_at = CASE WHEN verify_failures + 1 >= $3 THEN NULL ELSE verified_at END
			WHERE id = $1 RETURNING verify_failures`, d.id, now, revokeAfter).Scan(&failures); err != nil {
			return err
		}
		if failures < revokeAfter {
			return nil
		}
		s.log.Warn("domain ownership proof is gone: scanning stopped", "domain", d.id)
		return addEvent(ctx, tx, d, finding{source: "ownership", rule: "ownership.lost", fingerprint: "ownership:lost:" + now.UTC().Format("20060102"),
			severity: watch.SevHigh, title: "Ownership proof for " + d.host + " is gone: scanning stopped",
			evidence: map[string]any{"detail": "The verification record could not be found three times in a row. Publish it again and verify the domain to resume."}}, now)
	})
}

func (s *Scanner) dnsCheck(ctx context.Context, d *domainRow) error {
	recs, err := s.prober.Records(ctx, d.host, d.recordTypes)
	if err != nil {
		return err
	}
	now := s.now()
	return s.tx(ctx, func(tx pgx.Tx) error {
		var prevRaw []byte
		var prevHash []byte
		err := tx.QueryRow(ctx, `SELECT records, records_hash FROM dns_snapshots WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, d.id).Scan(&prevRaw, &prevHash)
		first := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !first {
			return err
		}
		hash := recs.Hash()
		if !first && string(prevHash) == string(hash) {
			return nil
		}
		raw, _ := json.Marshal(recs)
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO dns_snapshots (id, tenant_id, domain_id, taken_at, records, records_hash) VALUES ($1, $2, $3, $4, $5, $6)`, id, d.tenantID, d.id, now, raw, hash); err != nil {
			return err
		}
		if first {
			return nil // the first snapshot is the baseline
		}
		var prev watch.Records
		_ = json.Unmarshal(prevRaw, &prev) // an unreadable old snapshot behaves like no baseline: nothing to diff
		changes := watch.Diff(prev, recs)
		if len(changes) == 0 {
			return nil // only the watched types changed
		}
		return addEvent(ctx, tx, d, finding{source: "dns", rule: "dns.changed", fingerprint: "dns:" + id.String(), severity: watch.DNSChangeSeverity(changes),
			title:    "DNS records changed for " + d.host,
			evidence: map[string]any{"changes": changes, "detail": describeChanges(changes)}}, now)
	})
}

func describeChanges(cs []watch.Change) string {
	out := ""
	for _, c := range cs {
		out += fmt.Sprintf("%s: +%d -%d. ", c.Type, len(c.Added), len(c.Removed))
	}
	return truncateStr(out, 300)
}

func (s *Scanner) expiryCheck(ctx context.Context, d *domainRow) error {
	exp, err := s.prober.Expiry(ctx, d.host)
	if errors.Is(err, watch.ErrNoRDAP) {
		return nil // the registry publishes no expiry for this TLD: nothing to watch, not a failure
	}
	if err != nil {
		return err
	}
	now := s.now()
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO domain_expiry (domain_id, tenant_id, registrable, expires_at, registrar, checked_at) VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6)
			ON CONFLICT (domain_id) DO UPDATE SET registrable = EXCLUDED.registrable, expires_at = EXCLUDED.expires_at, registrar = EXCLUDED.registrar, checked_at = EXCLUDED.checked_at`,
			d.id, d.tenantID, exp.Domain, exp.ExpiresAt, exp.Registrar, now); err != nil {
			return err
		}
		days := int(exp.ExpiresAt.Sub(now).Hours() / 24)
		var desired []finding
		sev, title := "", ""
		switch {
		case exp.ExpiresAt.Before(now):
			sev, title = watch.SevHigh, "The registration of "+exp.Domain+" has expired"
		case days <= 7:
			sev, title = watch.SevHigh, "The registration of "+exp.Domain+" expires within 7 days"
		case days <= 14:
			sev, title = watch.SevMedium, "The registration of "+exp.Domain+" expires within 14 days"
		case days <= 30:
			sev, title = watch.SevLow, "The registration of "+exp.Domain+" expires within 30 days"
		}
		if sev != "" {
			desired = append(desired, finding{source: "expiry", rule: "expiry.domain", fingerprint: "expiry:domain", severity: sev, title: title,
				evidence: map[string]any{"detail": "Expires " + exp.ExpiresAt.UTC().Format("2006-01-02") + " (" + strconv.Itoa(days) + " days)", "expires_at": exp.ExpiresAt.UTC()}, autoResolve: true})
		}
		return syncState(ctx, tx, d, "expiry", desired, now)
	})
}

func (s *Scanner) tlsCheck(ctx context.Context, d *domainRow) error {
	rep, err := s.prober.TLS(ctx, d.host)
	now := s.now()
	if errors.Is(err, watch.ErrNoTLS) {
		return s.tx(ctx, func(tx pgx.Tx) error {
			return syncState(ctx, tx, d, "tls", []finding{{source: "tls", rule: "tls.unavailable", fingerprint: "tls.unavailable", severity: watch.SevLow,
				title:    "No TLS service answered on port 443 for " + d.host,
				evidence: map[string]any{"detail": "If this name serves a website, HTTPS is not reachable."}, autoResolve: true}}, now)
		})
	}
	if err != nil {
		return err
	}
	grade, score, rules := watch.GradeTLS(rep)
	if rules == nil {
		rules = []watch.Rule{}
	}
	details, _ := json.Marshal(map[string]any{"score": score, "rules": rules, "report": rep})
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tls_grades (tenant_id, domain_id, taken_at, grade, details) VALUES ($1, $2, $3, $4, $5)`, d.tenantID, d.id, now, grade, details); err != nil {
			return err
		}
		return syncState(ctx, tx, d, "tls", rulesToFindings("tls", rules, map[string]any{"grade": grade}), now)
	})
}

func (s *Scanner) headersCheck(ctx context.Context, d *domainRow) error {
	res, err := s.prober.Headers(ctx, d.host)
	if err != nil {
		return err
	}
	rep := watch.AnalyzeHeaders(res)
	if rep.Rules == nil {
		rep.Rules = []watch.Rule{}
	}
	details, _ := json.Marshal(map[string]any{"rules": rep.Rules, "observed": rep.Observed})
	now := s.now()
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO header_scans (tenant_id, domain_id, taken_at, score, findings) VALUES ($1, $2, $3, $4, $5)`, d.tenantID, d.id, now, rep.Score, details); err != nil {
			return err
		}
		return syncState(ctx, tx, d, "headers", rulesToFindings("headers", rep.Rules, map[string]any{"score": rep.Score}), now)
	})
}

type watchedPath struct{ path, mode string }

func (s *Scanner) contentCheck(ctx context.Context, d *domainRow) error {
	rows, err := s.pool.Query(ctx, `SELECT path, mode FROM watched_urls WHERE domain_id = $1 ORDER BY path`, d.id)
	if err != nil {
		return err
	}
	var paths []watchedPath
	for rows.Next() {
		var p watchedPath
		if err := rows.Scan(&p.path, &p.mode); err != nil {
			rows.Close()
			return err
		}
		paths = append(paths, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(paths) == 0 {
		paths = []watchedPath{{"/", watch.ModeDynamic}} // the front page, tolerant of normal changes
	}
	var firstErr error
	for _, p := range paths {
		if err := s.contentOne(ctx, d, p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Scanner) contentOne(ctx context.Context, d *domainRow, wp watchedPath) error {
	page, err := s.prober.Page(ctx, d.host, wp.path)
	if err != nil {
		return err
	}
	if page.Status != 200 {
		return nil // availability belongs to the uptime monitors; the last good fingerprint stays the baseline
	}
	now := s.now()
	return s.tx(ctx, func(tx pgx.Tx) error {
		var prev watch.Page
		err := tx.QueryRow(ctx, `SELECT status_code, size_bytes, sha256, COALESCE(title, ''), external_hosts, phrases FROM content_hashes
			WHERE domain_id = $1 AND url = $2 ORDER BY taken_at DESC LIMIT 1`, d.id, wp.path).
			Scan(&prev.Status, &prev.Size, &prev.SHA256, &prev.Title, &prev.ExternalHosts, &prev.Phrases)
		first := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !first {
			return err
		}
		if !first && string(prev.SHA256) == string(page.SHA256) {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO content_hashes (tenant_id, domain_id, url, taken_at, sha256, changed, status_code, size_bytes, title, external_hosts, phrases)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11)`,
			d.tenantID, d.id, wp.path, now, page.SHA256, !first, page.Status, page.Size, page.Title, page.ExternalHosts, page.Phrases); err != nil {
			return err
		}
		if first {
			return nil
		}
		for _, ind := range watch.Compare(&prev, page, wp.mode) {
			ev := map[string]any{"path": wp.path, "detail": ind.Title, "mode": wp.mode}
			for k, v := range ind.Evidence {
				ev[k] = v
			}
			sum := hex.EncodeToString(page.SHA256[:8])
			if err := addEvent(ctx, tx, d, finding{source: "content", rule: ind.ID, fingerprint: "content:" + wp.path + ":" + ind.ID + ":" + sum,
				severity: ind.Severity, title: ind.Title + " (" + d.host + wp.path + ")", evidence: ev}, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Scanner) ctCheck(ctx context.Context, d *domainRow) error {
	certs, err := s.prober.Certificates(ctx, d.host)
	if err != nil {
		return err
	}
	now := s.now()
	return s.tx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT cert_serial, issuer FROM ct_findings WHERE domain_id = $1`, d.id)
		if err != nil {
			return err
		}
		known := map[string]bool{}
		issuers := map[string]bool{}
		for rows.Next() {
			var serial, issuer string
			if err := rows.Scan(&serial, &issuer); err != nil {
				rows.Close()
				return err
			}
			known[serial] = true
			issuers[issuer] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		baseline := len(known) == 0
		var fresh []watch.CTCert
		for _, c := range certs {
			if known[c.Serial] {
				continue
			}
			var nb, na any
			if !c.NotBefore.IsZero() {
				nb = c.NotBefore
			}
			if !c.NotAfter.IsZero() {
				na = c.NotAfter
			}
			if _, err := tx.Exec(ctx, `INSERT INTO ct_findings (tenant_id, domain_id, cert_serial, issuer, not_before, not_after, names, seen_at, baseline)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (domain_id, cert_serial) DO NOTHING`,
				d.tenantID, d.id, c.Serial, c.Issuer, nb, na, c.Names, now, baseline); err != nil {
				return err
			}
			fresh = append(fresh, c)
		}
		if baseline {
			return nil // everything already logged is the baseline; only later issuance is news
		}
		sort.Slice(fresh, func(i, j int) bool { return fresh[i].Serial < fresh[j].Serial })
		for i, c := range fresh {
			if i >= 10 {
				break
			}
			sev := watch.SevLow
			if !issuers[c.Issuer] {
				sev = watch.SevMedium // a CA we have not seen issue for this domain before
			}
			if err := addEvent(ctx, tx, d, finding{source: "ct", rule: "ct.new_certificate", fingerprint: "ct:" + c.Serial, severity: sev,
				title: "A new certificate was issued for " + d.host,
				evidence: map[string]any{"serial": c.Serial, "issuer": c.Issuer, "not_before": c.NotBefore, "not_after": c.NotAfter, "names": c.Names,
					"new_issuer": !issuers[c.Issuer], "more_in_this_batch": max(len(fresh)-10, 0),
					"detail": "Issued by " + truncateStr(c.Issuer, 120) + ". If you did not request it, investigate."}}, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Scanner) portsCheck(ctx context.Context, d *domainRow) error {
	res, err := s.prober.Ports(ctx, d.host)
	if err != nil {
		return err
	}
	now := s.now()
	open := make([]int32, 0, len(res.Open))
	for _, p := range res.Open {
		open = append(open, int32(p)) // #nosec G115 -- ports are 1..65535
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		var prev []int32
		err := tx.QueryRow(ctx, `SELECT open_ports FROM port_snapshots WHERE domain_id = $1 ORDER BY taken_at DESC LIMIT 1`, d.id).Scan(&prev)
		first := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !first {
			return err
		}
		changed := first || len(prev) != len(open)
		if !changed {
			for i := range prev {
				if prev[i] != open[i] {
					changed = true
				}
			}
		}
		if !changed {
			return nil
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO port_snapshots (id, tenant_id, domain_id, taken_at, open_ports) VALUES ($1, $2, $3, $4, $5)`, id, d.tenantID, d.id, now, open); err != nil {
			return err
		}
		if first {
			return nil
		}
		was := map[int32]bool{}
		for _, p := range prev {
			was[p] = true
		}
		for _, p := range open {
			if was[p] {
				continue
			}
			sev := watch.SevMedium
			if watch.SensitivePorts[int(p)] {
				sev = watch.SevHigh
			}
			if err := addEvent(ctx, tx, d, finding{source: "ports", rule: "ports.opened", fingerprint: fmt.Sprintf("ports:%d:%s", p, id), severity: sev,
				title:    fmt.Sprintf("Port %d is newly reachable on %s", p, d.host),
				evidence: map[string]any{"port": p, "ips": res.IPs, "detail": "A TCP connection to this port now succeeds from the internet."}}, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// Prune removes old snapshots, always keeping the newest of each kind per domain so change detection keeps its
// baseline. Returns the number of rows removed.
func (s *Scanner) Prune(ctx context.Context) (int64, error) {
	cutoff := s.now().Add(-snapshotKeep)
	var total int64
	for _, q := range []string{
		`DELETE FROM tls_grades t WHERE taken_at < $1 AND EXISTS (SELECT 1 FROM tls_grades n WHERE n.domain_id = t.domain_id AND n.taken_at > t.taken_at)`,
		`DELETE FROM header_scans t WHERE taken_at < $1 AND EXISTS (SELECT 1 FROM header_scans n WHERE n.domain_id = t.domain_id AND n.taken_at > t.taken_at)`,
		`DELETE FROM dns_snapshots t WHERE taken_at < $1 AND EXISTS (SELECT 1 FROM dns_snapshots n WHERE n.domain_id = t.domain_id AND n.taken_at > t.taken_at)`,
		`DELETE FROM port_snapshots t WHERE taken_at < $1 AND EXISTS (SELECT 1 FROM port_snapshots n WHERE n.domain_id = t.domain_id AND n.taken_at > t.taken_at)`,
		`DELETE FROM content_hashes t WHERE taken_at < $1 AND EXISTS (SELECT 1 FROM content_hashes n WHERE n.domain_id = t.domain_id AND n.url = t.url AND n.taken_at > t.taken_at)`,
	} {
		tag, err := s.pool.Exec(ctx, q, cutoff)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
