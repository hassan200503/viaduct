package rbac

import (
	"reflect"
	"testing"
)

func TestValidRoleAndKnownRoles(t *testing.T) {
	want := []string{RoleViewer, RoleAuditor, RoleOperator, RoleAdmin, RoleOwner}
	got := KnownRoles()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("KnownRoles() = %v, want %v", got, want)
	}
	for _, r := range want {
		if !ValidRole(r) {
			t.Errorf("ValidRole(%q) = false, want true", r)
		}
	}
	for _, bad := range []string{"", "superadmin", "VIEWER", "root"} {
		if ValidRole(bad) {
			t.Errorf("ValidRole(%q) = true, want false", bad)
		}
	}
}

func TestPermissionsAndLeastPrivilege(t *testing.T) {
	if p := Permissions(nil); len(p) != 0 {
		t.Fatalf("empty roles permissions = %v, want empty", p)
	}
	if p := Permissions([]string{"unknown"}); len(p) != 0 {
		t.Fatalf("unknown role permissions = %v, want empty", p)
	}

	// Deduplicated and sorted across multiple roles.
	got := Permissions([]string{RoleViewer, RoleAuditor, RoleViewer})
	want := []string{PermAuditRead, PermPolicyRead, PermStatusRead}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("viewer+auditor permissions = %v, want %v", got, want)
	}

	// Verify separation of duties.
	if HasPermission([]string{RoleViewer}, PermPolicyWrite) {
		t.Error("viewer must not write policy")
	}
	if HasPermission([]string{RoleViewer}, PermAuditRead) {
		t.Error("viewer must not read audit")
	}
	if HasPermission([]string{RoleAuditor}, PermPolicyWrite) {
		t.Error("auditor must not write policy")
	}
	if HasPermission([]string{RoleOperator}, PermAuditRead) {
		t.Error("operator must not read audit")
	}
	if HasPermission([]string{RoleOperator}, PermRoleManage) {
		t.Error("operator must not manage roles")
	}
	if !HasPermission([]string{RoleOperator}, PermNodeManage) {
		t.Error("operator must manage nodes")
	}
	if HasPermission([]string{RoleAdmin}, PermRoleManage) {
		t.Error("admin must not manage roles")
	}
	if !HasPermission([]string{RoleAdmin}, PermPolicyWrite) {
		t.Error("admin must write policy")
	}
	if !HasPermission([]string{RoleOwner}, PermRoleManage) {
		t.Error("owner must manage roles")
	}
	if HasPermission([]string{RoleOwner}, "nonexistent.perm") {
		t.Error("unknown permission must return false")
	}
}
