// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://workos.com/docs/reference/user-management/user,
// .../organization-membership and .../mfa, and the Role model in the WorkOS
// Go SDK.
func TestUsersAndMemberships(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/user_management/users": `{"data":[{
		  "object":"user","id":"user_1","email":"marcelina.davis@example.com","first_name":"Marcelina","last_name":"Davis",
		  "email_verified":true,"external_id":null,"metadata":{"language":"en"},"last_sign_in_at":"2021-06-25T19:07:33.155Z",
		  "locale":"en-US","created_at":"2021-06-25T19:07:33.155Z","updated_at":"2021-06-25T19:07:33.155Z"
		},{
		  "object":"user","id":"user_2","email":"new@example.com","email_verified":false,"last_sign_in_at":null
		}],"list_metadata":{"before":null,"after":null}}`,
		"/user_management/users/user_1/auth_factors": `{"data":[{
		  "object":"authentication_factor","id":"auth_factor_1","type":"totp","user_id":"user_1",
		  "totp":{"issuer":"Foo Corp","user":"marcelina.davis@example.com","secret":"redacted","qr_code":"data:image/png;base64,x"},
		  "created_at":"2022-02-15T15:14:19.392Z","updated_at":"2022-02-15T15:14:19.392Z"
		}],"list_metadata":{"before":null,"after":null}}`,
		"/user_management/organization_memberships": `{"object":"list","data":[{
		  "object":"organization_membership","id":"om_1","user_id":"user_1","organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT",
		  "status":"pending","directory_managed":true,"role":{"slug":"admin"},"roles":[{"slug":"admin"},{"slug":"billing"}],
		  "user":{"object":"user","id":"user_1","email":"marcelina.davis@example.com","email_verified":true}
		},{
		  "object":"organization_membership","id":"om_2","user_id":"user_2","organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT",
		  "status":"active","directory_managed":false,"role":{"slug":"ghost"}
		}],"list_metadata":{"before":null,"after":null}}`,
		"/authorization/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/roles": `{"object":"list","data":[
		  {"object":"role","id":"role_admin","slug":"admin","name":"Admin","type":"EnvironmentRole","permissions":["*"]},
		  {"object":"role","id":"role_billing","slug":"billing","name":"Billing","type":"OrganizationRole","permissions":["billing:read"]}
		]}`,
	})

	root, err := rootResource(runtime)
	require.NoError(t, err)
	users := root.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)
	u1 := users.Data[0].(*mqlWorkosUser)
	assert.True(t, u1.EmailVerified.Data)
	assert.Equal(t, map[string]any{"language": "en"}, u1.Metadata.Data)
	require.NotNil(t, u1.LastSignInAt.Data)
	u2 := users.Data[1].(*mqlWorkosUser)
	assert.False(t, u2.EmailVerified.Data)
	assert.True(t, u2.LastSignInAt.IsNull())

	factors := u1.GetAuthenticationFactors()
	require.NoError(t, factors.Error)
	require.Len(t, factors.Data, 1)
	f := factors.Data[0].(*mqlWorkosUserAuthenticationFactor)
	assert.Equal(t, "totp", f.Type.Data)
	assert.Equal(t, "Foo Corp", f.TotpIssuer.Data)

	ref, err := NewResource(runtime, "workos.user", map[string]*llx.RawData{"id": llx.StringData("user_2")})
	require.NoError(t, err)
	assert.Same(t, u2, ref)
	_, err = NewResource(runtime, "workos.user", map[string]*llx.RawData{"id": llx.StringData("user_missing")})
	assert.ErrorContains(t, err, "not found")

	org, err := NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_01EHZNVPK3SFK441A1RGBFSHRT")})
	require.NoError(t, err)
	ms := org.(*mqlWorkosOrganization).GetMemberships()
	require.NoError(t, ms.Error)
	require.Len(t, ms.Data, 2)

	m1 := ms.Data[0].(*mqlWorkosOrganizationMembership)
	assert.Equal(t, "pending", m1.Status.Data)
	assert.True(t, m1.DirectoryManaged.Data)
	member := m1.GetUser()
	require.NoError(t, member.Error)
	assert.Same(t, u1, member.Data)
	role := m1.GetRole()
	require.NoError(t, role.Error)
	assert.Equal(t, "Admin", role.Data.Name.Data)
	roles := m1.GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 2)
	assert.Equal(t, []any{"billing:read"}, roles.Data[1].(*mqlWorkosRole).Permissions.Data)
	assert.Equal(t, 1, api.count("/authorization/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/roles"))

	// A slug the organization does not define is an error, never a silent
	// empty list.
	m2 := ms.Data[1].(*mqlWorkosOrganizationMembership)
	missing := m2.GetRoles()
	assert.ErrorContains(t, missing.Error, `slug "ghost" not found`)
}
