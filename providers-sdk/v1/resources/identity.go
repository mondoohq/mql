// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "strings"

// Identity kinds a resource can declare with `@identity("<kind>")`. The list
// is closed: codegen refuses any other value, so a consumer can switch on it.
// The kind is the resource's modeled kind. A resource that holds several kinds
// per instance (a user account that only software signs in with) is refined
// from field values, never from the annotation.
const (
	// An account a person signs in with.
	IdentityKindHuman = "human"
	// A non-human account with credentials of its own, created for software.
	IdentityKindServiceAccount = "service-account"
	// An identity a principal assumes and then acts as, with no long-lived
	// credentials of its own.
	IdentityKindRole = "role"
	// A set of identities whose grants apply to its members.
	IdentityKindGroup = "group"
	// The identity a running workload presents, bound to it by the platform.
	IdentityKindWorkload = "workload"
	// A key, token, secret, certificate or federated credential an identity
	// authenticates with.
	IdentityKindCredential = "credential"
	// A registered application that holds grants in the system.
	IdentityKindIntegration = "integration"
)

// IdentityKinds is every valid identity kind, in documentation order.
var IdentityKinds = []string{
	IdentityKindHuman,
	IdentityKindServiceAccount,
	IdentityKindRole,
	IdentityKindGroup,
	IdentityKindWorkload,
	IdentityKindCredential,
	IdentityKindIntegration,
}

// Identity roles a field can declare with `@identity_field("<role>")`. The
// list is closed. Which field types each role accepts, and how many fields of
// a resource may carry it, is checked by codegen (lrcore).
const (
	// The canonical id: an ARN, an object id, an email. `string` or `int`;
	// an int is read as its decimal string. Exactly one per resource.
	IdentityRoleID = "id"
	// The login or display name. `string`.
	IdentityRoleName = "name"
	// The identity's email address. `string`.
	IdentityRoleEmail = "email"
	// The id of the same principal in an external identity provider (SCIM
	// `externalId`). `string` or `int`.
	IdentityRoleExternalID = "external_id"
	// True when the identity can authenticate now. `bool`.
	IdentityRoleEnabled = "enabled"
	// True when the identity cannot authenticate now, for providers that
	// report the negative. `bool`.
	IdentityRoleDisabled = "disabled"
	// The lifecycle state, written `status=<active value>`: that value means
	// enabled, any other value disabled, null unknown. `string`.
	IdentityRoleStatus = "status"
	// When the identity was created. `time`.
	IdentityRoleCreatedAt = "created_at"
	// When it last authenticated or was used, as the provider reports it.
	// `time`.
	IdentityRoleLastUsed = "last_used"
	// When the credential stops being valid. `time`, on credentials only.
	IdentityRoleExpiresAt = "expires_at"
	// The identity's credentials: a list of credential resources.
	IdentityRoleCredentials = "credentials"
	// The groups the identity is a direct member of: a list of group
	// resources.
	IdentityRoleMemberOf = "member_of"
	// The direct members of a group, the inverse of member_of: a list of
	// identity resources, on groups only.
	IdentityRoleMembers = "members"
	// The identity a credential or integration belongs to: a `string`, an
	// `int`, an identity resource, or a list of them. Any number of fields
	// may carry it; a consumer takes the union.
	IdentityRoleOwner = "owner"
)

// IdentityRoles is every valid identity role, in documentation order.
var IdentityRoles = []string{
	IdentityRoleID,
	IdentityRoleName,
	IdentityRoleEmail,
	IdentityRoleExternalID,
	IdentityRoleEnabled,
	IdentityRoleDisabled,
	IdentityRoleStatus,
	IdentityRoleCreatedAt,
	IdentityRoleLastUsed,
	IdentityRoleExpiresAt,
	IdentityRoleCredentials,
	IdentityRoleMemberOf,
	IdentityRoleMembers,
	IdentityRoleOwner,
}

// SplitIdentityRole splits a stored identity role at its first `=` into the
// role and its value. Only `status` carries a value (`status=ACTIVE` gives
// "status", "ACTIVE"); every other role has none.
func SplitIdentityRole(role string) (string, string) {
	name, value, _ := strings.Cut(role, "=")
	return name, value
}
