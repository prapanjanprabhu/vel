package insights

import (
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
)

// Handler exposes /v1/insights.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/insights/report", h.auth.Authed(rbac.MonitorRead, h.report))
	mux.HandleFunc("GET /v1/insights/monitors/{id}", h.auth.Authed(rbac.MonitorRead, h.trend))
	mux.HandleFunc("GET /v1/insights/export", h.auth.Authed(rbac.MonitorRead, h.export))
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
	default:
		h.auth.Fail(w, r, err)
	}
}

func intParam(r *http.Request, name string, def int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, ErrInvalid
	}
	return n, nil
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	days, err := intParam(r, "days", 30)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var slo float64
	if v := r.URL.Query().Get("slo"); v != "" {
		if slo, err = strconv.ParseFloat(v, 64); err != nil {
			h.fail(w, r, ErrInvalid)
			return
		}
	}
	rep, err := h.svc.Report(r.Context(), p, days, slo)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, rep)
}

func (h *Handler) trend(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	days, err := intParam(r, "days", 30)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	t, err := h.svc.Trend(r.Context(), p, id, days)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, t)
}

// SafeCell neutralises spreadsheet formulas: a cell that starts with = + - @ tab or CR would be executed by Excel
// or Sheets when the file is opened, and monitor names and incident titles are chosen by users.
func SafeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	days, err := intParam(r, "days", 30)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	kind := r.URL.Query().Get("kind")
	var rows [][]string
	var name string
	switch kind {
	case "monitors":
		rep, err := h.svc.Report(r.Context(), p, days, 0)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		name = "vel-monitors-" + strconv.Itoa(days) + "d.csv"
		rows = append(rows, []string{"monitor", "type", "paused", "checks", "success_rate_percent", "uptime_percent", "downtime_minutes", "incidents", "mttr_minutes", "p50_typical_ms", "p95_typical_ms", "p95_worst_ms", "last_incident_at"})
		f := func(v *float64) string {
			if v == nil {
				return ""
			}
			return strconv.FormatFloat(*v, 'f', 3, 64)
		}
		n := func(v *int) string {
			if v == nil {
				return ""
			}
			return strconv.Itoa(*v)
		}
		for _, m := range rep.Monitors {
			rows = append(rows, []string{SafeCell(m.Name), m.Type, strconv.FormatBool(m.Paused), strconv.Itoa(m.Checks), f(m.SuccessRate), f(m.Uptime), strconv.Itoa(m.DowntimeMinutes), strconv.Itoa(m.Incidents), n(m.MTTRMinutes), n(m.P50TypicalMS), n(m.P95TypicalMS), n(m.P95WorstMS), fmtTime(m.LastIncidentAt)})
		}
	case "incidents":
		list, _, err := h.svc.IncidentTimeline(r.Context(), p, days)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		name = "vel-incidents-" + strconv.Itoa(days) + "d.csv"
		rows = append(rows, []string{"incident_id", "monitor", "title", "severity", "state", "opened_at", "acknowledged_at", "resolved_at", "duration_minutes"})
		for _, in := range list {
			dur := ""
			if in.ResolvedAt != nil {
				dur = strconv.Itoa(minutes(in.ResolvedAt.Sub(in.OpenedAt)))
			}
			rows = append(rows, []string{in.ID, SafeCell(in.Monitor), SafeCell(in.Title), in.Severity, in.State, in.OpenedAt.UTC().Format(time.RFC3339), fmtTime(in.AckedAt), fmtTime(in.ResolvedAt), dur})
		}
	default:
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_request", "kind must be monitors or incidents.")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	cw := csv.NewWriter(w)
	_ = cw.WriteAll(rows)
}
