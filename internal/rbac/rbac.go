// Package rbac defines the admin roles and permissions for Viaduct's
// management plane. It has no dependencies so both config and admin can use it.
package rbac

import "sort"

// Roles, ordered from least to most privileged.
const (
	RoleViewer   = "viewer"
	RoleAuditor  = "auditor"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
	RoleOwner    = "owner"
)

// Permissions used by the admin API.
const (
	PermStatusRead       = "status.read"
	PermPolicyRead       = "policy.read"
	PermPolicyWrite      = "policy.write"
	PermAuditRead        = "audit.read"
	PermNodeManage       = "node.manage"
	PermEnrollmentManage = "enrollment.manage"
	PermRoleManage       = "role.manage"
	PermConfigWrite      = "config.write"
)

var rolePermissions = map[string][]string{
	RoleViewer:   {PermStatusRead, PermPolicyRead},
	RoleAuditor:  {PermStatusRead, PermPolicyRead, PermAuditRead},
	RoleOperator: {PermStatusRead, PermPolicyRead, PermNodeManage},
	RoleAdmin:    {PermStatusRead, PermPolicyRead, PermAuditRead, PermNodeManage, PermEnrollmentManage, PermPolicyWrite, PermConfigWrite},
	RoleOwner:    {PermStatusRead, PermPolicyRead, PermAuditRead, PermNodeManage, PermEnrollmentManage, PermPolicyWrite, PermConfigWrite, PermRoleManage},
}

// ValidRole reports whether role is a known role name.
func ValidRole(role string) bool {
	_, ok := rolePermissions[role]
	return ok
}

// Permissions returns the sorted, de-duplicated permission set for roles.
// Unknown roles add nothing. An empty role list yields no permissions.
func Permissions(roles []string) []string {
	set := make(map[string]bool)
	for _, r := range roles {
		for _, p := range rolePermissions[r] {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// HasPermission reports whether any role in roles grants perm.
func HasPermission(roles []string, perm string) bool {
	for _, r := range roles {
		for _, p := range rolePermissions[r] {
			if p == perm {
				return true
			}
		}
	}
	return false
}

// KnownRoles returns all role names in ascending privilege order.
func KnownRoles() []string {
	return []string{RoleViewer, RoleAuditor, RoleOperator, RoleAdmin, RoleOwner}
}
