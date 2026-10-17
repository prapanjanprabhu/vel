package oncall

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vel-app/vel/api/internal/auth"
	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/api/internal/tenant"
)

// Errors.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Limits.
const (
	MaxSchedules    = 25
	MaxOverrides    = 200
	MaxContacts     = 5
	maxOverrideSpan = 31 * 24 * time.Hour
)

// ---- resolution (shared with the escalation engine) ------------------------------------------

// LoadRotation reads a schedule's rotation. It returns nil (and no error) when the schedule has none yet.
func LoadRotation(ctx context.Context, tx pgx.Tx, scheduleID uuid.UUID) (*Rotation, string, error) {
	var tz string
	if err := tx.QueryRow(ctx, `SELECT time_zone FROM oncall_schedules WHERE id = $1`, scheduleID).Scan(&tz); errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrNotFound
	} else if err != nil {
		return nil, "", err
	}
	loc, err := LoadLocation(tz)
	if err != nil {
		return nil, tz, err
	}
	var id uuid.UUID
	r := Rotation{Location: loc}
	err = tx.QueryRow(ctx, `SELECT id, start_at, shift_length_h, to_char(handoff_time, 'HH24:MI') FROM oncall_rotations WHERE schedule_id = $1`, scheduleID).
		Scan(&id, &r.StartAt, &r.ShiftHours, &r.Handoff)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, tz, nil
	}
	if err != nil {
		return nil, tz, err
	}
	rows, err := tx.Query(ctx, `SELECT user_id FROM oncall_rotation_members WHERE rotation_id = $1 ORDER BY position`, id)
	if err != nil {
		return nil, tz, err
	}
	defer rows.Close()
	for rows.Next() {
		var u uuid.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, tz, err
		}
		r.Members = append(r.Members, u)
	}
	return &r, tz, rows.Err()
}

// LoadOverrides reads the overrides that end after `from`, oldest first (a later row wins when they overlap).
func LoadOverrides(ctx context.Context, tx pgx.Tx, scheduleID uuid.UUID, from time.Time) ([]Override, []uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT id, user_id, starts_at, ends_at FROM oncall_overrides WHERE schedule_id = $1 AND ends_at > $2 ORDER BY id`, scheduleID, from)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []Override
	var ids []uuid.UUID
	for i := 0; rows.Next(); i++ {
		var id uuid.UUID
		o := Override{CreatedAt: time.Unix(int64(i), 0)} // ids are UUIDv7: row order is creation order
		if err := rows.Scan(&id, &o.User, &o.StartsAt, &o.EndsAt); err != nil {
			return nil, nil, err
		}
		out = append(out, o)
		ids = append(ids, id)
	}
	return out, ids, rows.Err()
}

// Current describes who is on call.
type Current struct {
	UserID *uuid.UUID `json:"user_id"`
	Source string     `json:"source,omitempty"` // "override" or "rotation"
	Until  *time.Time `json:"until,omitempty"`
}

// WhoIsOnCall resolves the on-call user for a schedule at an instant. It works in any transaction that can read
// the schedule (tenant-scoped API role or the system role used by the escalation engine).
func WhoIsOnCall(ctx context.Context, tx pgx.Tx, scheduleID uuid.UUID, at time.Time) (Current, error) {
	rot, _, err := LoadRotation(ctx, tx, scheduleID)
	if err != nil {
		return Current{}, err
	}
	ovs, _, err := LoadOverrides(ctx, tx, scheduleID, at)
	if err != nil {
		return Current{}, err
	}
	if rot != nil && len(rot.Members) == 0 {
		rot = nil
	}
	u, src, until, ok := Resolve(rot, ovs, at)
	if !ok {
		return Current{}, nil
	}
	return Current{UserID: &u, Source: src, Until: &until}, nil
}

// ---- schedules -------------------------------------------------------------------------------

// RotationInput configures a rotation.
type RotationInput struct {
	StartAt    time.Time   `json:"start_at"`
	ShiftHours int         `json:"shift_hours"`
	Handoff    string      `json:"handoff_time"`
	MemberIDs  []uuid.UUID `json:"member_ids"`
}

// ScheduleInput creates or replaces a schedule.
type ScheduleInput struct {
	Name     string         `json:"name"`
	TimeZone string         `json:"time_zone"`
	Rotation *RotationInput `json:"rotation"`
}

// Person identifies a team member.
type Person struct {
	UserID uuid.UUID `json:"user_id"`
	Email  string    `json:"email"`
}

// OverrideView is an override as returned by the API.
type OverrideView struct {
	ID       uuid.UUID `json:"id"`
	UserID   uuid.UUID `json:"user_id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}

// RotationView is a rotation as returned by the API.
type RotationView struct {
	StartAt    time.Time `json:"start_at"`
	ShiftHours int       `json:"shift_hours"`
	Handoff    string    `json:"handoff_time"`
	Members    []Person  `json:"members"`
}

// Schedule is the API representation.
type Schedule struct {
	ID        uuid.UUID      `json:"id"`
	Name      string         `json:"name"`
	TimeZone  string         `json:"time_zone"`
	Rotation  *RotationView  `json:"rotation"`
	Overrides []OverrideView `json:"overrides"`
	OnCall    Current        `json:"on_call"`
}

// ShiftView is one upcoming rotation shift.
type ShiftView struct {
	UserID uuid.UUID `json:"user_id"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
}

// Service implements schedule operations on the tenant-scoped pool.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService creates a Service.
func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// SetClock replaces the time source (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func audit(ctx context.Context, tx pgx.Tx, p *auth.Principal, action, resource string) error {
	kind, id := "user", p.UserID.String()
	if p.Kind == "apikey" {
		kind, id = "api_key", p.KeyID.String()
	}
	_, err := tx.Exec(ctx, `SELECT audit_append($1, $2, $3, $4, $5, NULL)`, p.TenantID, kind, id, action, resource)
	return err
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", invalid("name must be 1-100 printable characters")
	}
	return name, nil
}

func buildRotation(in *RotationInput, loc *time.Location) (*Rotation, error) {
	r := Rotation{StartAt: in.StartAt, ShiftHours: in.ShiftHours, Handoff: in.Handoff, Members: in.MemberIDs, Location: loc}
	if in.Handoff == "" {
		r.Handoff = "09:00"
	}
	if in.StartAt.IsZero() {
		return nil, invalid("rotation.start_at is required")
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), "oncall: "))
	}
	return &r, nil
}

func mapFK(err error, what string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return invalid("%s must be a member of this team", what)
	}
	return err
}

// writeRotation replaces the schedule's rotation (inside tx).
func writeRotation(ctx context.Context, tx pgx.Tx, tenantID, scheduleID uuid.UUID, r *Rotation) error {
	if _, err := tx.Exec(ctx, `DELETE FROM oncall_rotations WHERE schedule_id = $1`, scheduleID); err != nil {
		return err
	}
	if r == nil {
		return nil
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO oncall_rotations (id, tenant_id, schedule_id, shift_length_h, handoff_time, start_at) VALUES ($1, $2, $3, $4, $5::time, $6)`,
		id, tenantID, scheduleID, r.ShiftHours, r.Handoff, r.StartAt); err != nil {
		return err
	}
	for i, m := range r.Members {
		if _, err := tx.Exec(ctx, `INSERT INTO oncall_rotation_members (tenant_id, rotation_id, position, user_id) VALUES ($1, $2, $3, $4)`, tenantID, id, i, m); err != nil {
			return mapFK(err, "every rotation member")
		}
	}
	return nil
}

func (s *Service) view(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Schedule, error) {
	var sc Schedule
	if err := tx.QueryRow(ctx, `SELECT id, name, time_zone FROM oncall_schedules WHERE id = $1`, id).Scan(&sc.ID, &sc.Name, &sc.TimeZone); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	rot, _, err := LoadRotation(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if rot != nil {
		rv := &RotationView{StartAt: rot.StartAt, ShiftHours: rot.ShiftHours, Handoff: rot.Handoff, Members: []Person{}}
		for _, m := range rot.Members {
			p := Person{UserID: m}
			_ = tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, m).Scan(&p.Email)
			rv.Members = append(rv.Members, p)
		}
		sc.Rotation = rv
	}
	now := s.now()
	ovs, ids, err := LoadOverrides(ctx, tx, id, now)
	if err != nil {
		return nil, err
	}
	sc.Overrides = []OverrideView{}
	for i, o := range ovs {
		sc.Overrides = append(sc.Overrides, OverrideView{ID: ids[i], UserID: o.User, StartsAt: o.StartsAt, EndsAt: o.EndsAt})
	}
	sc.OnCall, err = WhoIsOnCall(ctx, tx, id, now)
	return &sc, err
}

// Create adds a schedule.
func (s *Service) Create(ctx context.Context, p *auth.Principal, in ScheduleInput) (*Schedule, error) {
	if !p.Can(rbac.OnCallWrite) {
		return nil, auth.ErrForbidden
	}
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	loc, err := LoadLocation(in.TimeZone)
	if err != nil {
		return nil, invalid("time_zone must be an IANA zone such as Asia/Kolkata")
	}
	var rot *Rotation
	if in.Rotation != nil {
		if rot, err = buildRotation(in.Rotation, loc); err != nil {
			return nil, err
		}
	}
	var out *Schedule
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oncall_schedules`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxSchedules {
			return invalid("a team can have at most %d schedules", MaxSchedules)
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO oncall_schedules (id, tenant_id, name, time_zone) VALUES ($1, $2, $3, $4)`, id, p.TenantID, name, in.TimeZone); err != nil {
			return err
		}
		if err := writeRotation(ctx, tx, p.TenantID, id, rot); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "oncall.schedule.create", "schedule/"+id.String()); err != nil {
			return err
		}
		out, err = s.view(ctx, tx, id)
		return err
	})
	return out, err
}

// Replace overwrites a schedule's name, zone and rotation.
func (s *Service) Replace(ctx context.Context, p *auth.Principal, id uuid.UUID, in ScheduleInput) (*Schedule, error) {
	if !p.Can(rbac.OnCallWrite) {
		return nil, auth.ErrForbidden
	}
	name, err := cleanName(in.Name)
	if err != nil {
		return nil, err
	}
	loc, err := LoadLocation(in.TimeZone)
	if err != nil {
		return nil, invalid("time_zone must be an IANA zone such as Asia/Kolkata")
	}
	var rot *Rotation
	if in.Rotation != nil {
		if rot, err = buildRotation(in.Rotation, loc); err != nil {
			return nil, err
		}
	}
	var out *Schedule
	err = tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE oncall_schedules SET name = $2, time_zone = $3 WHERE id = $1`, id, name, in.TimeZone)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if err := writeRotation(ctx, tx, p.TenantID, id, rot); err != nil {
			return err
		}
		if err := audit(ctx, tx, p, "oncall.schedule.update", "schedule/"+id.String()); err != nil {
			return err
		}
		out, err = s.view(ctx, tx, id)
		return err
	})
	return out, err
}

// Get returns a schedule with its current on-call person.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id uuid.UUID) (*Schedule, error) {
	if !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	var out *Schedule
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		out, err = s.view(ctx, tx, id)
		return err
	})
	return out, err
}

// List returns all schedules.
func (s *Service) List(ctx context.Context, p *auth.Principal) ([]Schedule, error) {
	if !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	out := []Schedule{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM oncall_schedules ORDER BY name, id`)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			v, err := s.view(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, *v)
		}
		return nil
	})
	return out, err
}

// Delete removes a schedule (policies that reference it are checked when they run: a missing schedule is skipped).
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id uuid.UUID) error {
	if !p.Can(rbac.OnCallWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM oncall_schedules WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "oncall.schedule.delete", "schedule/"+id.String())
	})
}

// At returns who is on call at the given instant (zero time = now).
func (s *Service) At(ctx context.Context, p *auth.Principal, id uuid.UUID, at time.Time) (Current, error) {
	if !p.Can(rbac.OnCallRead) {
		return Current{}, auth.ErrForbidden
	}
	if at.IsZero() {
		at = s.now()
	}
	var out Current
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) (err error) {
		out, err = WhoIsOnCall(ctx, tx, id, at)
		return err
	})
	return out, err
}

// Shifts lists the rotation's shifts overlapping [from, to) (overrides are listed separately).
func (s *Service) Shifts(ctx context.Context, p *auth.Principal, id uuid.UUID, from, to time.Time) ([]ShiftView, error) {
	if !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	if from.IsZero() {
		from = s.now()
	}
	if to.IsZero() {
		to = from.AddDate(0, 0, 30)
	}
	if !to.After(from) || to.Sub(from) > 366*24*time.Hour {
		return nil, invalid("the window must be between 0 and 366 days")
	}
	out := []ShiftView{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rot, _, err := LoadRotation(ctx, tx, id)
		if err != nil {
			return err
		}
		if rot == nil {
			return nil
		}
		for _, sh := range rot.Upcoming(from, to, 400) {
			out = append(out, ShiftView{UserID: sh.User, Start: sh.Start, End: sh.End})
		}
		return nil
	})
	return out, err
}

// OverrideInput creates an override.
type OverrideInput struct {
	UserID   uuid.UUID `json:"user_id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}

// AddOverride puts someone on call for a period, taking precedence over the rotation.
func (s *Service) AddOverride(ctx context.Context, p *auth.Principal, scheduleID uuid.UUID, in OverrideInput) (*OverrideView, error) {
	if !p.Can(rbac.OnCallWrite) {
		return nil, auth.ErrForbidden
	}
	if in.StartsAt.IsZero() || in.EndsAt.IsZero() || !in.EndsAt.After(in.StartsAt) {
		return nil, invalid("ends_at must be after starts_at")
	}
	if in.EndsAt.Sub(in.StartsAt) > maxOverrideSpan {
		return nil, invalid("an override can last at most 31 days")
	}
	if !in.EndsAt.After(s.now()) {
		return nil, invalid("the override has already ended")
	}
	var out OverrideView
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM oncall_schedules WHERE id = $1`, scheduleID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oncall_overrides WHERE schedule_id = $1 AND ends_at > $2`, scheduleID, s.now()).Scan(&n); err != nil {
			return err
		}
		if n >= MaxOverrides {
			return invalid("a schedule can have at most %d active overrides", MaxOverrides)
		}
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO oncall_overrides (id, tenant_id, schedule_id, user_id, starts_at, ends_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, p.TenantID, scheduleID, in.UserID, in.StartsAt, in.EndsAt); err != nil {
			return mapFK(err, "the user")
		}
		out = OverrideView{ID: id, UserID: in.UserID, StartsAt: in.StartsAt, EndsAt: in.EndsAt}
		return audit(ctx, tx, p, "oncall.override.create", "schedule/"+scheduleID.String())
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteOverride removes an override.
func (s *Service) DeleteOverride(ctx context.Context, p *auth.Principal, scheduleID, id uuid.UUID) error {
	if !p.Can(rbac.OnCallWrite) {
		return auth.ErrForbidden
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM oncall_overrides WHERE id = $1 AND schedule_id = $2`, id, scheduleID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return audit(ctx, tx, p, "oncall.override.delete", "schedule/"+scheduleID.String())
	})
}

// ---- personal contact channels ---------------------------------------------------------------

// Contacts returns the channels through which the signed-in user is paged.
func (s *Service) Contacts(ctx context.Context, p *auth.Principal) ([]uuid.UUID, error) {
	if p.Kind != "session" || !p.Can(rbac.OnCallRead) {
		return nil, auth.ErrForbidden
	}
	out := []uuid.UUID{}
	err := tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT channel_id FROM user_contact_channels WHERE user_id = $1 ORDER BY position`, p.UserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// SetContacts replaces the signed-in user's contact channels. Only verified channels can be attached, so a
// person is never paged through an address nobody has proven control of.
func (s *Service) SetContacts(ctx context.Context, p *auth.Principal, channels []uuid.UUID) error {
	if p.Kind != "session" || !p.Can(rbac.OnCallRead) {
		return auth.ErrForbidden
	}
	if len(channels) > MaxContacts {
		return invalid("at most %d contact channels", MaxContacts)
	}
	seen := map[uuid.UUID]bool{}
	for _, c := range channels {
		if seen[c] {
			return invalid("duplicate channel")
		}
		seen[c] = true
	}
	return tenant.ForTenant(ctx, s.pool, p.TenantID, func(tx pgx.Tx) error {
		for _, c := range channels {
			var verified *time.Time
			if err := tx.QueryRow(ctx, `SELECT verified_at FROM alert_channels WHERE id = $1`, c).Scan(&verified); errors.Is(err, pgx.ErrNoRows) {
				return invalid("channel %s does not exist in this team", c)
			} else if err != nil {
				return err
			}
			if verified == nil {
				return invalid("channel %s is not verified yet", c)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_contact_channels WHERE user_id = $1`, p.UserID); err != nil {
			return err
		}
		for i, c := range channels {
			if _, err := tx.Exec(ctx, `INSERT INTO user_contact_channels (tenant_id, user_id, channel_id, position) VALUES ($1, $2, $3, $4)`, p.TenantID, p.UserID, c, i); err != nil {
				return mapFK(err, "you")
			}
		}
		return audit(ctx, tx, p, "oncall.contacts.update", "user/"+p.UserID.String())
	})
}

// ---- HTTP ------------------------------------------------------------------------------------

// Handler exposes /v1/oncall/*.
type Handler struct {
	svc  *Service
	auth *auth.Server
}

// NewHandler wires the service to the auth middleware.
func NewHandler(svc *Service, a *auth.Server) *Handler { return &Handler{svc: svc, auth: a} }

// Routes registers the endpoints.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/oncall/schedules", h.auth.Authed(rbac.OnCallWrite, h.create))
	mux.HandleFunc("GET /v1/oncall/schedules", h.auth.Authed(rbac.OnCallRead, h.list))
	mux.HandleFunc("GET /v1/oncall/schedules/{id}", h.auth.Authed(rbac.OnCallRead, h.get))
	mux.HandleFunc("PUT /v1/oncall/schedules/{id}", h.auth.Authed(rbac.OnCallWrite, h.replace))
	mux.HandleFunc("DELETE /v1/oncall/schedules/{id}", h.auth.Authed(rbac.OnCallWrite, h.delete))
	mux.HandleFunc("GET /v1/oncall/schedules/{id}/oncall", h.auth.Authed(rbac.OnCallRead, h.at))
	mux.HandleFunc("GET /v1/oncall/schedules/{id}/shifts", h.auth.Authed(rbac.OnCallRead, h.shifts))
	mux.HandleFunc("POST /v1/oncall/schedules/{id}/overrides", h.auth.Authed(rbac.OnCallWrite, h.addOverride))
	mux.HandleFunc("DELETE /v1/oncall/schedules/{id}/overrides/{oid}", h.auth.Authed(rbac.OnCallWrite, h.deleteOverride))
	mux.HandleFunc("GET /v1/me/contacts", h.auth.Authed(rbac.OnCallRead, h.contacts))
	mux.HandleFunc("PUT /v1/me/contacts", h.auth.Authed(rbac.OnCallRead, h.setContacts))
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

func pathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		auth.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in ScheduleInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	sc, err := h.svc.Create(r.Context(), p, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, sc)
}

func (h *Handler) replace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in ScheduleInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	sc, err := h.svc.Replace(r.Context(), p, id, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, sc)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	list, err := h.svc.List(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"schedules": list})
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	sc, err := h.svc.Get(r.Context(), p, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, sc)
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), p, id); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseTime(w http.ResponseWriter, v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_input", "Times must be RFC 3339.")
		return time.Time{}, false
	}
	return t, true
}

func (h *Handler) at(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	at, ok := parseTime(w, r.URL.Query().Get("at"))
	if !ok {
		return
	}
	cur, err := h.svc.At(r.Context(), p, id, at)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, cur)
}

func (h *Handler) shifts(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	from, ok := parseTime(w, r.URL.Query().Get("from"))
	if !ok {
		return
	}
	to, ok := parseTime(w, r.URL.Query().Get("to"))
	if !ok {
		return
	}
	sh, err := h.svc.Shifts(r.Context(), p, id, from, to)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"shifts": sh})
}

func (h *Handler) addOverride(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in OverrideInput
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	o, err := h.svc.AddOverride(r.Context(), p, id, in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusCreated, o)
}

func (h *Handler) deleteOverride(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	oid, ok := pathUUID(w, r, "oid")
	if !ok {
		return
	}
	if err := h.svc.DeleteOverride(r.Context(), p, id, oid); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) contacts(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ids, err := h.svc.Contacts(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{"channel_ids": ids})
}

func (h *Handler) setContacts(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var in struct {
		ChannelIDs []uuid.UUID `json:"channel_ids"`
	}
	if auth.DecodeJSON(w, r, &in) != nil {
		return
	}
	if err := h.svc.SetContacts(r.Context(), p, in.ChannelIDs); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
