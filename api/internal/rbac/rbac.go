// Package rbac is the single place that decides what a role may do. Authorization is deny-by-default:
// a permission not explicitly granted to a role is refused, and unknown roles or permissions are refused.
package rbac

// Role is a tenant membership role.
type Role string

const (
	Owner  Role = "owner"
	Admin  Role = "admin"
	Member Role = "member"
	Viewer Role = "viewer"
)

// Permission names follow "resource:action".
type Permission string

const (
	MonitorRead     Permission = "monitor:read"
	MonitorWrite    Permission = "monitor:write"
	IncidentRead    Permission = "incident:read"
	IncidentWrite   Permission = "incident:write" // acknowledge, resolve, notes
	StatusPageRead  Permission = "statuspage:read"
	StatusPageWrite Permission = "statuspage:write"
	AlertRead       Permission = "alert:read"
	AlertWrite      Permission = "alert:write"
	OnCallRead      Permission = "oncall:read"
	OnCallWrite     Permission = "oncall:write"
	SecurityRead    Permission = "security:read"
	SecurityWrite   Permission = "security:write"  // triage findings, scan now, watched paths
	SecurityManage  Permission = "security:manage" // add/verify/remove domains, port-check opt-in, notification settings
	MemberRead      Permission = "member:read"
	MemberManage    Permission = "member:manage"
	APIKeyManage    Permission = "apikey:manage"
	AuditRead       Permission = "audit:read"
	BillingManage   Permission = "billing:manage"
	TenantDelete    Permission = "tenant:delete"
	TenantExport    Permission = "tenant:export"
)

var viewer = []Permission{
	MonitorRead, IncidentRead, StatusPageRead, AlertRead, OnCallRead, SecurityRead, MemberRead,
}

var member = append(append([]Permission{}, viewer...),
	MonitorWrite, IncidentWrite, StatusPageWrite, AlertWrite, OnCallWrite, SecurityWrite,
)

var admin = append(append([]Permission{}, member...),
	MemberManage, APIKeyManage, AuditRead, SecurityManage,
)

var owner = append(append([]Permission{}, admin...),
	BillingManage, TenantDelete, TenantExport,
)

var grants = map[Role]map[Permission]struct{}{
	Viewer: set(viewer), Member: set(member), Admin: set(admin), Owner: set(owner),
}

func set(ps []Permission) map[Permission]struct{} {
	m := make(map[Permission]struct{}, len(ps))
	for _, p := range ps {
		m[p] = struct{}{}
	}
	return m
}

// Allowed reports whether role holds permission. Unknown roles and permissions are denied.
func Allowed(role Role, p Permission) bool {
	g, ok := grants[role]
	if !ok {
		return false
	}
	_, ok = g[p]
	return ok
}

// Rank orders roles; unknown roles rank 0 (below viewer).
func Rank(r Role) int {
	switch r {
	case Owner:
		return 4
	case Admin:
		return 3
	case Member:
		return 2
	case Viewer:
		return 1
	}
	return 0
}

// Valid reports whether r is a known role.
func Valid(r Role) bool { return Rank(r) > 0 }

// CanGrant reports whether an actor may create credentials or memberships carrying target:
// never above their own role, and only owners may mint owners.
func CanGrant(actor, target Role) bool {
	if !Valid(actor) || !Valid(target) {
		return false
	}
	if target == Owner {
		return actor == Owner
	}
	return Rank(actor) >= Rank(target)
}

// ScopeAllows reports whether an API key's scopes (permission strings; empty means "role default") permit p.
// A scope can only narrow a role, never widen it: callers must check Allowed first.
func ScopeAllows(scopes []string, p Permission) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, s := range scopes {
		if Permission(s) == p {
			return true
		}
	}
	return false
}

// DeletionScopes are the only permissions an owner keeps while their team is scheduled for deletion: they can look at
// the schedule, cancel it, and export their data, and nothing else.
var DeletionScopes = []string{string(TenantDelete), string(TenantExport)}

// Known reports whether p is a defined permission (used to validate API key scopes).
func Known(p Permission) bool {
	_, ok := grants[Owner][p]
	return ok
}
