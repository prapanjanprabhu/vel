package rbac_test

import (
	"testing"

	"github.com/vel-app/vel/api/internal/rbac"
)

func TestMatrix(t *testing.T) {
	cases := []struct {
		role  rbac.Role
		perm  rbac.Permission
		allow bool
	}{
		{rbac.Viewer, rbac.MonitorRead, true},
		{rbac.Viewer, rbac.MonitorWrite, false},
		{rbac.Viewer, rbac.APIKeyManage, false},
		{rbac.Viewer, rbac.MemberRead, true},
		{rbac.Member, rbac.MonitorWrite, true},
		{rbac.Member, rbac.IncidentWrite, true},
		{rbac.Member, rbac.APIKeyManage, false},
		{rbac.Member, rbac.MemberManage, false},
		{rbac.Member, rbac.AuditRead, false},
		{rbac.Admin, rbac.APIKeyManage, true},
		{rbac.Admin, rbac.MemberManage, true},
		{rbac.Admin, rbac.AuditRead, true},
		{rbac.Admin, rbac.BillingManage, false},
		{rbac.Admin, rbac.TenantDelete, false},
		{rbac.Admin, rbac.TenantExport, false},
		{rbac.Owner, rbac.TenantExport, true},
		{rbac.Owner, rbac.BillingManage, true},
		{rbac.Owner, rbac.TenantDelete, true},
	}
	for _, c := range cases {
		if got := rbac.Allowed(c.role, c.perm); got != c.allow {
			t.Errorf("Allowed(%s, %s) = %v, want %v", c.role, c.perm, got, c.allow)
		}
	}
}

func TestDenyByDefault(t *testing.T) {
	for _, r := range []rbac.Role{"", "root", "OWNER", "superadmin", "guest"} {
		if rbac.Allowed(r, rbac.MonitorRead) {
			t.Errorf("unknown role %q was allowed", r)
		}
		if rbac.Valid(r) {
			t.Errorf("unknown role %q reported valid", r)
		}
	}
	for _, p := range []rbac.Permission{"", "monitor:*", "*", "tenant:drop", "monitor:read ", "MONITOR:READ"} {
		if rbac.Allowed(rbac.Owner, p) {
			t.Errorf("unknown permission %q was allowed even for owner", p)
		}
		if rbac.Known(p) {
			t.Errorf("unknown permission %q reported known", p)
		}
	}
}

func TestRolesAreStrictlyNested(t *testing.T) {
	order := []rbac.Role{rbac.Viewer, rbac.Member, rbac.Admin, rbac.Owner}
	all := []rbac.Permission{
		rbac.MonitorRead, rbac.MonitorWrite, rbac.IncidentRead, rbac.IncidentWrite, rbac.StatusPageRead,
		rbac.StatusPageWrite, rbac.AlertRead, rbac.AlertWrite, rbac.OnCallRead, rbac.OnCallWrite,
		rbac.SecurityRead, rbac.SecurityWrite, rbac.SecurityManage, rbac.MemberRead, rbac.MemberManage,
		rbac.APIKeyManage, rbac.AuditRead, rbac.BillingManage, rbac.TenantDelete,
	}
	for i := 1; i < len(order); i++ {
		for _, p := range all {
			if rbac.Allowed(order[i-1], p) && !rbac.Allowed(order[i], p) {
				t.Errorf("%s has %s but higher role %s does not", order[i-1], p, order[i])
			}
		}
	}
	for _, p := range all {
		if !rbac.Known(p) || !rbac.Allowed(rbac.Owner, p) {
			t.Errorf("owner must hold every defined permission; missing %s", p)
		}
	}
}

func TestCanGrant(t *testing.T) {
	cases := []struct {
		actor, target rbac.Role
		want          bool
	}{
		{rbac.Admin, rbac.Viewer, true},
		{rbac.Admin, rbac.Admin, true},
		{rbac.Admin, rbac.Owner, false},
		{rbac.Member, rbac.Admin, false},
		{rbac.Viewer, rbac.Viewer, true},
		{rbac.Owner, rbac.Owner, true},
		{rbac.Owner, "root", false},
		{"root", rbac.Viewer, false},
	}
	for _, c := range cases {
		if got := rbac.CanGrant(c.actor, c.target); got != c.want {
			t.Errorf("CanGrant(%s,%s)=%v want %v", c.actor, c.target, got, c.want)
		}
	}
}

func TestScopesOnlyNarrow(t *testing.T) {
	if !rbac.ScopeAllows(nil, rbac.MonitorRead) {
		t.Error("empty scope list must mean role default")
	}
	scopes := []string{"monitor:read"}
	if !rbac.ScopeAllows(scopes, rbac.MonitorRead) || rbac.ScopeAllows(scopes, rbac.MonitorWrite) {
		t.Error("scopes must restrict to the listed permissions")
	}
}
