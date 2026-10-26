package auth

import (
	"context"
	"net"
	"syscall"

	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/rbac"
	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/ratelimit"
)

const (
	maxJSONBody       = 64 << 10
	headerCSRF        = "X-CSRF-Token"
	cookieNameSecure  = "__Host-vel_sid"
	cookieNameDevOnly = "vel_sid"
)

// Server exposes the auth service over HTTP and provides the authentication/authorization middleware.
type Server struct {
	svc *Service
	cfg Config
	log *slog.Logger

	// Limiters (per process; see package ratelimit). Every key is a hash or an opaque id.
	authIP     *ratelimit.Limiter // all unauthenticated auth endpoints, per client IP
	loginEmail *ratelimit.Limiter // password attempts per account (hashed e-mail)
	mfaIP      *ratelimit.Limiter // second-factor attempts per IP
	resetEmail *ratelimit.Limiter // reset e-mails per account (hashed address): no mail-bombing
	perUser    *ratelimit.Limiter // authenticated traffic per user / API key
	perTenant  *ratelimit.Limiter // authenticated traffic per tenant
}

// NewServer creates the HTTP layer.
func NewServer(svc *Service, log *slog.Logger) *Server {
	return &Server{
		svc: svc, cfg: svc.cfg, log: log,
		authIP:     ratelimit.New(0.5, 20, 100_000),    // 20 burst, then 1 request / 2 s
		loginEmail: ratelimit.New(1.0/180, 5, 100_000), // 5 burst, then 1 attempt / 3 min per account
		mfaIP:      ratelimit.New(0.2, 10, 100_000),
		resetEmail: ratelimit.New(1.0/600, 3, 100_000), // 3 burst, then 1 per 10 minutes per account
		perUser:    ratelimit.New(10, 120, 100_000),    // 600/min sustained
		perTenant:  ratelimit.New(30, 600, 100_000),
	}
}

// ---- plumbing --------------------------------------------------------------------------------

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

// fail maps service errors to HTTP responses. Authentication failures are deliberately uniform.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var pwErr *PasswordError
	switch {
	case errors.As(err, &pwErr):
		writeError(w, http.StatusUnprocessableEntity, "weak_password", pwErr.Error())
	case errors.Is(err, ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid e-mail or password.")
	case errors.Is(err, ErrInvalidCode):
		writeError(w, http.StatusUnauthorized, "invalid_code", "The code is invalid or has expired.")
	case errors.Is(err, ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "You do not have permission to do that.")
	case errors.Is(err, ErrReauthRequired):
		writeError(w, http.StatusForbidden, "reauth_required", "Please sign in again to do this.")
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken", "Unable to register with these details.")
	case errors.Is(err, ErrAlreadyEnrolled):
		writeError(w, http.StatusConflict, "already_enrolled", "Already enabled.")
	case errors.Is(err, ErrLastAuthMethod):
		writeError(w, http.StatusConflict, "last_auth_method", "You cannot remove your last sign-in method.")
	case errors.Is(err, ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_input", "The request is invalid.")
	case errors.Is(err, ErrHasherBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "busy", "The server is busy; try again shortly.")
	case Unavailable(err):
		// The database (or another dependency) cannot be reached: tell the client to retry instead of reporting a bug.
		s.log.Warn("dependency unavailable", "err", err, "path", r.URL.Path)
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "unavailable", "The service is temporarily unavailable. Try again shortly.")
	default:
		s.log.Error("request failed", "err", err, "path", r.URL.Path)
		writeError(w, http.StatusInternalServerError, "internal", "Something went wrong.")
	}
}

// Unavailable reports whether err means a dependency could not be reached or answered in time (connection refused,
// reset, timeout, cancelled by the deadline) rather than a bug or bad input.
func Unavailable(err error) bool {
	var ce *pgconn.ConnectError
	var ne net.Error
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe):
		// 57P01 admin shutdown, 57P02 crash shutdown, 57P03 cannot connect now, 08xxx connection exceptions, 53300 too many connections.
		return strings.HasPrefix(pe.Code, "08") || strings.HasPrefix(pe.Code, "57P") || pe.Code == "53300"
	case errors.As(err, &ce), errors.Is(err, context.DeadlineExceeded), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNREFUSED):
		return true
	case errors.As(err, &ne):
		return true
	}
	return strings.Contains(err.Error(), "failed to connect") || strings.Contains(err.Error(), "conn closed") || strings.Contains(err.Error(), "closed pool")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := r.Header.Get("Content-Type")
	if ct != "application/json" && !strings.HasPrefix(ct, "application/json;") {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return ErrInvalidInput
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "The request body is not valid.")
		return ErrInvalidInput
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "The request body is not valid.")
		return ErrInvalidInput
	}
	return nil
}

// ClientIP returns the caller address; see httpsec.ClientIP for the proxy-trust rules.
func ClientIP(r *http.Request, trusted []netip.Prefix) string { return httpsec.ClientIP(r, trusted) }

func (s *Server) meta(r *http.Request) Meta {
	return Meta{IP: ClientIP(r, s.cfg.TrustedProxies), UserAgent: r.UserAgent()}
}

func (s *Server) cookieName() string {
	if s.cfg.InsecureCookies {
		return cookieNameDevOnly
	}
	return cookieNameSecure
}

func (s *Server) setSession(w http.ResponseWriter, sess *IssuedSession) {
	// #nosec G124 -- Secure is always true except InsecureCookies, which config validation limits to localhost
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: sess.ID, Path: "/",
		Expires:  sess.ExpiresAt,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	// #nosec G124 -- see setSession
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait/time.Second) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Please slow down.")
}

func isUnsafe(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// originOK implements the CSRF "Origin" defence: browsers always send Origin on cross-site unsafe
// requests, so a mismatching (or "null") Origin is rejected. Requests without Origin come from non-browser
// clients and are still subject to the CSRF token check for cookie sessions.
func (s *Server) originOK(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return o == s.cfg.BaseOrigin
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	return true
}

// public wraps handlers that need no session: per-IP rate limit and origin check.
func (s *Server) public(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isUnsafe(r.Method) && !s.originOK(r) {
			writeError(w, http.StatusForbidden, "bad_origin", "Cross-origin request refused.")
			return
		}
		if ok, wait := s.authIP.Allow(ClientIP(r, s.cfg.TrustedProxies)); !ok {
			s.tooMany(w, wait)
			return
		}
		h(w, r)
	}
}

// AuthedHandler receives the resolved principal.
type AuthedHandler func(w http.ResponseWriter, r *http.Request, p *Principal)

// authed authenticates (API key or session), enforces CSRF for cookie sessions, applies per-user and
// per-tenant rate limits and checks the RBAC permission. perm "" means "any signed-in user".
func (s *Server) authed(perm rbac.Permission, h AuthedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			if !errors.Is(err, ErrUnauthenticated) {
				s.fail(w, r, err)
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
			return
		}
		if p.Kind == "session" && isUnsafe(r.Method) {
			if !s.originOK(r) {
				writeError(w, http.StatusForbidden, "bad_origin", "Cross-origin request refused.")
				return
			}
			if !constantTimeEqual(r.Header.Get(headerCSRF), s.svc.CSRFFor(p)) {
				writeError(w, http.StatusForbidden, "bad_csrf", "Missing or invalid CSRF token.")
				return
			}
		}
		key := "u:" + p.UserID.String()
		if p.Kind == "apikey" {
			key = "k:" + p.KeyID.String()
		}
		if ok, wait := s.perUser.Allow(key); !ok {
			s.tooMany(w, wait)
			return
		}
		if p.TenantID != uuid.Nil {
			if ok, wait := s.perTenant.Allow(p.TenantID.String()); !ok {
				s.tooMany(w, wait)
				return
			}
		}
		if perm != "" && !p.Can(perm) {
			writeError(w, http.StatusForbidden, "forbidden", "You do not have permission to do that.")
			return
		}
		h(w, r, p)
	}
}

func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	if authz := r.Header.Get("Authorization"); authz != "" {
		tok, ok := strings.CutPrefix(authz, "Bearer ")
		if !ok {
			return nil, ErrUnauthenticated
		}
		return s.svc.AuthenticateAPIKey(r.Context(), strings.TrimSpace(tok))
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return s.svc.Authenticate(r.Context(), c.Value)
}

// sessionOnly rejects API-key principals for endpoints that manage the human account.
func sessionOnly(h AuthedHandler) AuthedHandler {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) {
		if p.Kind != "session" {
			writeError(w, http.StatusForbidden, "forbidden", "This endpoint requires a signed-in user.")
			return
		}
		h(w, r, p)
	}
}

// ---- routes ----------------------------------------------------------------------------------

// Routes registers every /v1 auth endpoint on mux.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/auth/register", s.public(s.handleRegister))
	mux.HandleFunc("POST /v1/auth/login", s.public(s.handleLogin))
	mux.HandleFunc("POST /v1/auth/login/mfa", s.public(s.handleLoginMFA))
	mux.HandleFunc("POST /v1/auth/password-reset/start", s.public(s.handlePasswordResetStart))
	mux.HandleFunc("POST /v1/auth/password-reset/finish", s.public(s.handlePasswordResetFinish))
	mux.HandleFunc("POST /v1/auth/passkey/login/begin", s.public(s.handlePasskeyLoginBegin))
	mux.HandleFunc("POST /v1/auth/passkey/login/finish", s.public(s.handlePasskeyLoginFinish))

	mux.HandleFunc("POST /v1/auth/logout", s.authed("", sessionOnly(s.handleLogout)))
	mux.HandleFunc("POST /v1/auth/logout-all", s.authed("", sessionOnly(s.handleLogoutAll)))
	mux.HandleFunc("GET /v1/me", s.authed("", s.handleMe))
	mux.HandleFunc("POST /v1/auth/switch-tenant", s.authed("", sessionOnly(s.handleSwitchTenant)))

	mux.HandleFunc("POST /v1/auth/totp/enroll", s.authed("", sessionOnly(s.handleTOTPEnroll)))
	mux.HandleFunc("POST /v1/auth/totp/confirm", s.authed("", sessionOnly(s.handleTOTPConfirm)))
	mux.HandleFunc("POST /v1/auth/totp/disable", s.authed("", sessionOnly(s.handleTOTPDisable)))
	mux.HandleFunc("POST /v1/auth/recovery-codes", s.authed("", sessionOnly(s.handleRecoveryCodes)))

	mux.HandleFunc("POST /v1/auth/passkey/register/begin", s.authed("", sessionOnly(s.handlePasskeyRegisterBegin)))
	mux.HandleFunc("POST /v1/auth/passkey/register/finish", s.authed("", sessionOnly(s.handlePasskeyRegisterFinish)))
	mux.HandleFunc("GET /v1/auth/passkeys", s.authed("", sessionOnly(s.handlePasskeyList)))
	mux.HandleFunc("DELETE /v1/auth/passkeys/{id}", s.authed("", sessionOnly(s.handlePasskeyDelete)))

	mux.HandleFunc("POST /v1/api-keys", s.authed(rbac.APIKeyManage, s.handleAPIKeyCreate))
	mux.HandleFunc("GET /v1/api-keys", s.authed(rbac.APIKeyManage, s.handleAPIKeyList))
	mux.HandleFunc("DELETE /v1/api-keys/{id}", s.authed(rbac.APIKeyManage, s.handleAPIKeyRevoke))

	mux.HandleFunc("GET /v1/members", s.authed(rbac.MemberRead, s.handleMembers))
}

// ---- handlers --------------------------------------------------------------------------------

func (s *Server) respondSession(w http.ResponseWriter, status int, sess *IssuedSession, extra map[string]any) {
	s.setSession(w, sess)
	body := map[string]any{"status": "ok", "csrf_token": sess.CSRF, "expires_at": sess.ExpiresAt}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, status, body)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TeamName string `json:"team_name"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	sess, err := s.svc.Register(r.Context(), RegisterInput{Email: in.Email, Password: in.Password, TeamName: in.TeamName, Meta: s.meta(r)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondSession(w, http.StatusCreated, sess, nil)
}

// resetMinDuration is the least time a reset request takes, so response time does not reveal whether an account exists.
const resetMinDuration = 250 * time.Millisecond

// handlePasswordResetStart always answers 202, whether or not the address has an account.
func (s *Server) handlePasswordResetStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	// Known and unknown addresses must take the same time: pad every answer to a fixed minimum.
	start := time.Now()
	defer func() {
		if d := resetMinDuration - time.Since(start); d > 0 {
			select {
			case <-time.After(d):
			case <-r.Context().Done():
			}
		}
	}()
	// Over the per-account limit the answer is still 202: a different answer would reveal the account.
	if ok, _ := s.resetEmail.Allow(string(s.svc.pepper("reset", strings.ToLower(strings.TrimSpace(in.Email))))); ok {
		if err := s.svc.StartPasswordReset(r.Context(), in.Email); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (s *Server) handlePasswordResetFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	if ok, wait := s.mfaIP.Allow(ClientIP(r, s.cfg.TrustedProxies)); !ok { // token guessing is throttled like second-factor guessing
		s.tooMany(w, wait)
		return
	}
	if err := s.svc.FinishPasswordReset(r.Context(), in.Token, in.Password); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	if ok, wait := s.loginEmail.Allow(string(s.svc.pepper("email", strings.ToLower(strings.TrimSpace(in.Email))))); !ok {
		s.tooMany(w, wait)
		return
	}
	res, err := s.svc.Login(r.Context(), in.Email, in.Password, s.meta(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.MFAToken != "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "mfa_required", "mfa_token": res.MFAToken})
		return
	}
	s.respondSession(w, http.StatusOK, res.Session, nil)
}

func (s *Server) handleLoginMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MFAToken string `json:"mfa_token"`
		Code     string `json:"code"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	if ok, wait := s.mfaIP.Allow(ClientIP(r, s.cfg.TrustedProxies)); !ok {
		s.tooMany(w, wait)
		return
	}
	sess, err := s.svc.LoginMFA(r.Context(), in.MFAToken, in.Code, s.meta(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondSession(w, http.StatusOK, sess, nil)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.svc.Logout(r.Context(), p); err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.svc.LogoutEverywhere(r.Context(), p); err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Kind == "apikey" {
		writeJSON(w, http.StatusOK, map[string]any{"kind": "apikey", "tenant_id": p.TenantID, "role": p.Role, "scopes": p.Scopes})
		return
	}
	prof, err := s.svc.Profile(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": "session", "user_id": p.UserID, "profile": prof,
		"tenant_id": nilIfZero(p.TenantID), "role": p.Role,
		"csrf_token": s.svc.CSRFFor(p), "fresh": s.svc.Fresh(p),
	})
}

func nilIfZero(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func (s *Server) handleSwitchTenant(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		TenantID uuid.UUID `json:"tenant_id"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	sess, err := s.svc.SwitchTenant(r.Context(), p, in.TenantID, s.meta(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondSession(w, http.StatusOK, sess, map[string]any{"tenant_id": sess.TenantID})
}

func (s *Server) handleTOTPEnroll(w http.ResponseWriter, r *http.Request, p *Principal) {
	e, err := s.svc.EnrollTOTP(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Code string `json:"code"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	if ok, wait := s.mfaIP.Allow(ClientIP(r, s.cfg.TrustedProxies)); !ok {
		s.tooMany(w, wait)
		return
	}
	res, err := s.svc.ConfirmTOTP(r.Context(), p, in.Code, s.meta(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondSession(w, http.StatusOK, res.Session, map[string]any{"recovery_codes": res.RecoveryCodes})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.svc.DisableTOTP(r.Context(), p); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRecoveryCodes(w http.ResponseWriter, r *http.Request, p *Principal) {
	codes, err := s.svc.RegenerateRecoveryCodes(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, p *Principal) {
	opts, cid, err := s.svc.PasskeyRegisterBegin(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony_id": cid, "options": opts})
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	if err := s.svc.PasskeyRegisterFinish(r.Context(), p, q.Get("cid"), q.Get("name"), r); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	opts, cid, err := s.svc.PasskeyLoginBegin(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony_id": cid, "options": opts})
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	sess, err := s.svc.PasskeyLoginFinish(r.Context(), r.URL.Query().Get("cid"), r, s.meta(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondSession(w, http.StatusOK, sess, nil)
}

func (s *Server) handlePasskeyList(w http.ResponseWriter, r *http.Request, p *Principal) {
	keys, err := s.svc.ListPasskeys(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": keys})
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	if err := s.svc.DeletePasskey(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAPIKeyCreate(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Name       string   `json:"name"`
		Role       string   `json:"role"`
		Scopes     []string `json:"scopes"`
		TTLSeconds int64    `json:"ttl_seconds"`
	}
	if decodeJSON(w, r, &in) != nil {
		return
	}
	token, info, err := s.svc.CreateAPIKey(r.Context(), p, in.Name, rbac.Role(in.Role), in.Scopes, time.Duration(in.TTLSeconds)*time.Second)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "key": info})
}

func (s *Server) handleAPIKeyList(w http.ResponseWriter, r *http.Request, p *Principal) {
	keys, err := s.svc.ListAPIKeys(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) handleAPIKeyRevoke(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	if err := s.svc.RevokeAPIKey(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMembers(w http.ResponseWriter, r *http.Request, p *Principal) {
	ms, err := s.svc.ListMembers(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": ms})
}

// Handler returns the auth routes wrapped in the shared HTTP hardening middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.Routes(mux)
	return httpsec.Chain(mux,
		httpsec.SecureHeaders(httpsec.APIContentSecurityPolicy),
		httpsec.NoStore(),
		httpsec.MaxBody(maxJSONBody),
	)
}

// Authed is the exported form of the authentication/CSRF/rate-limit/RBAC wrapper so other modules (monitors,
// incidents, ...) protect their routes through exactly the same code path. perm "" means any signed-in user.
func (s *Server) Authed(perm rbac.Permission, h AuthedHandler) http.HandlerFunc {
	return s.authed(perm, h)
}

// WriteJSON writes a JSON response.
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }

// WriteError writes the standard error envelope.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	writeError(w, status, code, msg)
}

// DecodeJSON strictly decodes a bounded JSON request body (unknown fields and trailing data are errors);
// on failure it has already written the response and returns a non-nil error.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error { return decodeJSON(w, r, dst) }

// Fail maps a service error to the standard HTTP error response.
func (s *Server) Fail(w http.ResponseWriter, r *http.Request, err error) { s.fail(w, r, err) }
