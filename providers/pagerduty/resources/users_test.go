// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContactMethodKind(t *testing.T) {
	// Synthetic: reference type from the documented GET /users example.
	assert.Equal(t, "email", contactMethodKind("email_contact_method_reference"))
	// Synthetic: full object types from the contact method schema.
	assert.Equal(t, "phone", contactMethodKind("phone_contact_method"))
	assert.Equal(t, "push_notification", contactMethodKind("push_notification_contact_method_reference"))
	assert.Equal(t, "sms", contactMethodKind("sms_contact_method"))
}

// Synthetic: from the documented GET /users and GET /teams examples.
func TestUsers(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	users := r.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)

	u := users.Data[0].(*mqlPagerdutyUser)
	assert.Equal(t, "PXPGF42", u.Id.Data)
	assert.Equal(t, "Earline Greenholt", u.Name.Data)
	assert.Equal(t, "125.greenholt.earline@graham.name", u.Email.Data)
	assert.Equal(t, "admin", u.Role.Data)
	assert.Equal(t, "Director of Engineering", u.JobTitle.Data)
	assert.Equal(t, "America/Lima", u.TimeZone.Data)
	assert.Equal(t, "I'm the boss", u.Description.Data)
	assert.False(t, u.InvitationSent.Data)
	assert.Equal(t, "https://subdomain.pagerduty.com/users/PXPGF42", u.HtmlUrl.Data)
	assert.Equal(t, int64(1), u.ContactMethodCount.Data)
	assert.Equal(t, []any{"email"}, u.ContactMethodTypes.Data)
	assert.Equal(t, int64(1), u.NotificationRuleCount.Data)

	teams := u.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "Engineering", teams.Data[0].(*mqlPagerdutyTeam).Name.Data)
}

// Synthetic: a user without contact methods, the case the "no users without
// contact methods" check looks for; no account showed this.
func TestUserWithoutContactMethods(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/users"] = []byte(`{"users":[{"id":"PNOCM01","html_url":"https://subdomain.pagerduty.com/users/PNOCM01","name":"Nobody","email":"n@example.com","role":"user","job_title":null,"contact_methods":[],"notification_rules":[]}],"more":false}`)
	r, _ := testRuntime(t, routes)
	users := r.GetUsers()
	require.NoError(t, users.Error)
	u := users.Data[0].(*mqlPagerdutyUser)
	assert.Equal(t, int64(0), u.ContactMethodCount.Data)
	assert.Empty(t, u.ContactMethodTypes.Data)
	assert.True(t, u.JobTitle.IsNull())
	// invitation_sent is absent from the record: null, not false.
	assert.True(t, u.InvitationSent.IsNull())
	teams := u.GetTeams()
	require.NoError(t, teams.Error)
	assert.Empty(t, teams.Data)
}
