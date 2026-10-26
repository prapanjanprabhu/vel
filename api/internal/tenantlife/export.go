package tenantlife

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// section is one table (or the team row) in the export. Columns listed in drop are removed from every row: they
// are secrets (encrypted configuration, token hashes, verification tokens) that a data export must never contain.
type section struct {
	name  string
	table string
	order string
	limit int
	drop  []string
}

// ExportLimitRows caps the large time-series sections; the export says when a section was cut.
const exportBigLimit = 200_000

// sections is the export, in output order.
var sections = []section{
	{name: "members", table: "memberships", order: "created_at"},
	{name: "api_keys", table: "api_keys", order: "created_at", drop: []string{"key_hash"}},
	{name: "monitors", table: "monitors", order: "created_at"},
	{name: "maintenance_windows", table: "maintenance_windows", order: "starts_at"},
	{name: "maintenance_window_monitors", table: "maintenance_window_monitors", order: "window_id"},
	{name: "incidents", table: "incidents", order: "opened_at"},
	{name: "incident_events", table: "incident_events", order: "at"},
	{name: "incident_public_updates", table: "incident_public_updates", order: "published_at"},
	{name: "postmortems", table: "postmortems", order: "updated_at"},
	{name: "alert_channels", table: "alert_channels", order: "created_at", drop: []string{"config_enc", "key_id"}},
	{name: "alert_routes", table: "alert_routes", order: "id"},
	{name: "notification_deliveries", table: "notification_deliveries", order: "created_at", limit: 50_000, drop: []string{"last_error"}},
	{name: "oncall_schedules", table: "oncall_schedules", order: "id"},
	{name: "oncall_rotations", table: "oncall_rotations", order: "id"},
	{name: "oncall_rotation_members", table: "oncall_rotation_members", order: "rotation_id"},
	{name: "oncall_overrides", table: "oncall_overrides", order: "id"},
	{name: "escalation_policies", table: "escalation_policies", order: "id"},
	{name: "escalation_steps", table: "escalation_steps", order: "policy_id"},
	{name: "status_pages", table: "status_pages", order: "created_at"},
	{name: "status_page_components", table: "status_page_components", order: "page_id"},
	{name: "custom_domains", table: "custom_domains", order: "created_at", drop: []string{"verification_token"}},
	{name: "watched_domains", table: "watched_domains", order: "created_at", drop: []string{"verification_token"}},
	{name: "watched_urls", table: "watched_urls", order: "created_at"},
	{name: "security_findings", table: "security_findings", order: "first_seen_at", limit: 50_000},
	{name: "dns_snapshots", table: "dns_snapshots", order: "taken_at", limit: 20_000, drop: []string{"records_hash"}},
	{name: "tls_grades", table: "tls_grades", order: "taken_at", limit: 20_000},
	{name: "header_scans", table: "header_scans", order: "taken_at", limit: 20_000},
	{name: "ct_findings", table: "ct_findings", order: "seen_at", limit: 20_000},
	{name: "domain_expiry", table: "domain_expiry", order: "domain_id"},
	{name: "weekly_digests", table: "weekly_digests", order: "period_start"},
	{name: "synthetic_checks", table: "synthetic_checks", order: "created_at"},
	{name: "synthetic_variables", table: "synthetic_variables", order: "name", drop: []string{"value_enc", "key_id"}},
	{name: "synthetic_runs", table: "synthetic_runs", order: "started_at", limit: 50_000},
	{name: "subscription", table: "subscriptions", order: "tenant_id", drop: []string{"provider_customer_id", "provider_subscription_id"}},
	{name: "check_rollups_hourly", table: "check_rollups_hourly", order: "hour", limit: exportBigLimit},
	{name: "check_results", table: "check_results", order: "checked_at DESC", limit: exportBigLimit},
	{name: "audit_log", table: "audit_log", order: "seq", limit: exportBigLimit, drop: []string{"payload_enc"}},
}

// Excluded lists every other table that holds tenant data, with the reason it is not exported. A test fails when a
// new tenant table is in neither list, so no table can be forgotten silently.
var Excluded = map[string]string{
	"billing_events":           "payment-provider events: a minimal processing log, not team content",
	"channel_verifications":    "one-time verification codes (secret)",
	"heartbeats":               "ping token hashes (secret); the heartbeat settings are in monitors.config",
	"invitations":              "contains invitation token hashes (secret)",
	"incident_escalations":     "transient escalation state",
	"incident_event_fanout":    "internal delivery bookkeeping",
	"jobs":                     "transient check queue",
	"monitor_events":           "internal outbox for state changes; the history is in incidents",
	"monitor_state":            "current state, recomputed continuously",
	"security_notify_channels": "settings are exported through security_settings",
	"signed_links":             "single-use link tokens (secret)",
	"synthetic_jobs":           "transient browser-check queue",
	"synthetic_screenshots":    "failure images that may show customer pages; kept 7 days, not exported",
	"usage_counters":           "unused",
	"user_contact_channels":    "personal contact details of each user, not team data",
	"watch_schedule":           "internal scheduler state",
	"audit_batch_tenants":      "cross-team integrity summaries used to verify the audit log",
	"content_hashes":           "page fingerprints derived from your site; recomputed",
	"port_snapshots":           "derived scan data",
	"security_settings":        "included in the team settings below",
}

func (s section) query() string {
	expr := "to_jsonb(t)"
	for _, c := range s.drop {
		expr += " - '" + c + "'"
	}
	lim := ""
	if s.limit > 0 {
		lim = fmt.Sprintf(" LIMIT %d", s.limit+1)
	}
	return fmt.Sprintf(`SELECT coalesce(jsonb_agg(%s), '[]'::jsonb), count(*) FROM (SELECT * FROM %s ORDER BY %s%s) t`, expr, s.table, s.order, lim)
}

// WriteExport streams the whole export as one JSON document. tx must be scoped to the team (row-level security does
// the filtering: no query below mentions the team id).
func WriteExport(ctx context.Context, tx pgx.Tx, w io.Writer, now time.Time) error {
	var team []byte
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(t) - 'dek_wrapped' - 'purge_after' - 'deletion_requested_at' FROM tenants t`).Scan(&team); err != nil {
		return err
	}
	var settings []byte
	if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT to_jsonb(s) FROM security_settings s), 'null'::jsonb)`).Scan(&settings); err != nil {
		return err
	}
	head, _ := json.Marshal(map[string]any{"format": "vel-team-export", "version": 1, "exported_at": now.UTC().Format(time.RFC3339)})
	if _, err := fmt.Fprintf(w, `{"export":%s,"team":%s,"security_settings":%s`, head, team, settings); err != nil {
		return err
	}
	var cut []string
	for _, s := range sections {
		var data []byte
		var n int
		if err := tx.QueryRow(ctx, s.query()).Scan(&data, &n); err != nil {
			return fmt.Errorf("export %s: %w", s.name, err)
		}
		if s.limit > 0 && n > s.limit {
			cut = append(cut, s.name)
			var rows []json.RawMessage
			if err := json.Unmarshal(data, &rows); err == nil && len(rows) > s.limit {
				data, _ = json.Marshal(rows[:s.limit])
			}
		}
		if _, err := fmt.Fprintf(w, `,%q:%s`, s.name, data); err != nil {
			return err
		}
	}
	notes, _ := json.Marshal(map[string]any{
		"truncated_sections": cut,
		"not_included":       "secrets (encrypted configuration, token hashes, test-account values), screenshots, and the encrypted payloads of audit entries; see docs/tenant-lifecycle.md",
	})
	_, err := fmt.Fprintf(w, `,"notes":%s}`+"\n", notes)
	return err
}

// ExportCovered reports whether a table is handled (exported or deliberately excluded).
func ExportCovered(table string) bool {
	if _, ok := Excluded[table]; ok {
		return true
	}
	for _, s := range sections {
		if s.table == table {
			return true
		}
	}
	return table == "tenants" || strings.HasPrefix(table, "pg_")
}
