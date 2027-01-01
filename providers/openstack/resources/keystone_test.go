// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/applicationcredentials"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/projects"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// keystoneRoleAssignmentsBody is a /v3/role_assignments response covering the
// four shapes a deployment produces: a direct project grant, a domain grant
// inherited down to every project inside it, a system-wide grant, and a grant
// made to a group rather than a user.
const keystoneRoleAssignmentsBody = `{
  "role_assignments": [
    {
      "role": {"id": "role-member", "name": "member"},
      "user": {"id": "user-alice"},
      "scope": {"project": {"id": "project-web"}}
    },
    {
      "role": {"id": "role-admin", "name": "admin"},
      "user": {"id": "user-bob"},
      "scope": {
        "domain": {"id": "domain-default"},
        "OS-INHERIT:inherited_to": "projects"
      }
    },
    {
      "role": {"id": "role-admin", "name": "admin"},
      "user": {"id": "user-carol"},
      "scope": {"system": {"all": true}}
    },
    {
      "role": {"id": "role-reader", "name": "reader"},
      "group": {"id": "group-auditors"},
      "scope": {"project": {"id": "project-web"}}
    }
  ]
}`

func TestRoleAssignmentEntryScope(t *testing.T) {
	var body struct {
		RoleAssignments []roleAssignmentEntry `json:"role_assignments"`
	}
	require.NoError(t, json.Unmarshal([]byte(keystoneRoleAssignmentsBody), &body))
	require.Len(t, body.RoleAssignments, 4)

	tests := []struct {
		name      string
		scopeType string
		scopeID   string
		inherited bool
		roleName  string
		userID    string
		groupID   string
	}{
		{
			name:      "direct project grant",
			scopeType: "project",
			scopeID:   "project-web",
			roleName:  "member",
			userID:    "user-alice",
		},
		{
			name:      "domain grant inherited to projects",
			scopeType: "domain",
			scopeID:   "domain-default",
			inherited: true,
			roleName:  "admin",
			userID:    "user-bob",
		},
		{
			name:      "system-wide grant",
			scopeType: "system",
			scopeID:   "all",
			roleName:  "admin",
			userID:    "user-carol",
		},
		{
			name:      "grant to a group",
			scopeType: "project",
			scopeID:   "project-web",
			roleName:  "reader",
			groupID:   "group-auditors",
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := body.RoleAssignments[i]
			scopeType, scopeID := a.scope()
			assert.Equal(t, tt.scopeType, scopeType)
			assert.Equal(t, tt.scopeID, scopeID)
			assert.Equal(t, tt.inherited, a.Scope.InheritedTo != "")
			assert.Equal(t, tt.roleName, a.Role.Name)
			assert.Equal(t, tt.userID, a.User.ID)
			assert.Equal(t, tt.groupID, a.Group.ID)
		})
	}
}

// A grant with no recognizable scope must not be reported as one, so a future
// scope type Keystone adds shows up as unknown rather than silently landing in
// the project or domain bucket.
func TestRoleAssignmentEntryScopeUnknown(t *testing.T) {
	var a roleAssignmentEntry
	require.NoError(t, json.Unmarshal([]byte(`{"scope": {"system": {"all": false}}}`), &a))
	scopeType, scopeID := a.scope()
	assert.Empty(t, scopeType)
	assert.Empty(t, scopeID)
}

func TestProjectImmutable(t *testing.T) {
	// Synthetic: a /v3/projects list shaped like the Keystone API reference,
	// with the immutable option set, cleared, and absent.
	raw := `{"projects": [
		{"id": "p-locked", "options": {"immutable": true}},
		{"id": "p-cleared", "options": {"immutable": false}},
		{"id": "p-empty", "options": {}},
		{"id": "p-none"}
	], "links": {}}`
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	page := projects.ProjectPage{LinkedPageBase: pagination.LinkedPageBase{
		PageResult: pagination.PageResult{Result: gophercloud.Result{Body: body}},
	}}
	items, err := projects.ExtractProjects(page)
	require.NoError(t, err)
	require.Len(t, items, 4)

	assert.True(t, projectImmutable(items[0].Options))
	assert.False(t, projectImmutable(items[1].Options))
	assert.False(t, projectImmutable(items[2].Options))
	assert.False(t, projectImmutable(items[3].Options))
	// Synthetic: a non-bool value is not read as immutable.
	assert.False(t, projectImmutable(map[projects.Option]any{projects.Immutable: "true"}))
}

func TestGetUser(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// users.User reads; the values are made up.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/users/user-a", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user": {
			"id": "user-a", "name": "automation", "enabled": true,
			"description": "deploys the web tier",
			"domain_id": "default", "default_project_id": "project-web",
			"options": {"multi_factor_auth_enabled": true}
		}}`))
	})

	u, err := getUser(client, "user-a")
	require.NoError(t, err)
	assert.Equal(t, "user-a", u.ID)
	assert.Equal(t, "automation", u.Name)
	assert.True(t, u.Enabled)
	assert.Equal(t, "deploys the web tier", u.Description)
	assert.Equal(t, "default", u.DomainID)
	assert.Equal(t, "project-web", u.DefaultProjectID)
	assert.True(t, userOptionBool(u.Options, "multi_factor_auth_enabled"))
}

func TestGetUserErrors(t *testing.T) {
	// Synthetic: no cloud was read. A token that may not read its user gets
	// an error of the matching kind, not a null user.
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			u, err := getUser(client, "user-a")
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, u)
		})
	}
}

func TestGetUserEmptyAnswer(t *testing.T) {
	// Synthetic: a 200 answer without a user object must not become a user
	// resource with empty fields.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})

	u, err := getUser(client, "user-a")
	require.Error(t, err)
	assert.Nil(t, u)
}

func TestApplicationCredentialArgs(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("expired credential with roles and access rules", func(t *testing.T) {
		// Synthetic: no cloud was read. The fields are the ones of
		// gophercloud's applicationcredentials.ApplicationCredential; the
		// values are made up. The struct can carry a secret, so one is set to
		// prove that no field hands it on.
		placeholder := "not-a-real-value"
		expiry := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
		args, roleIDs := applicationCredentialArgs(applicationcredentials.ApplicationCredential{
			ID:           "cred-one",
			Name:         "deploy",
			Description:  "web tier rollout",
			Unrestricted: true,
			Secret:       placeholder,
			ProjectID:    "project-web",
			Roles: []applicationcredentials.Role{
				{ID: "role-member", Name: "member"},
				{Name: "reader"},
			},
			AccessRules: []applicationcredentials.AccessRule{
				{ID: "rule-one", Service: "compute", Method: "GET", Path: "/v2.1/servers"},
			},
			ExpiresAt: expiry,
		}, now)

		assert.Equal(t, "openstack.applicationCredential/cred-one", args["__id"].Value)
		assert.Equal(t, "cred-one", args["id"].Value)
		assert.Equal(t, "deploy", args["name"].Value)
		assert.Equal(t, "web tier rollout", args["description"].Value)
		assert.Equal(t, true, args["unrestricted"].Value)
		assert.Equal(t, []any{"member", "reader"}, args["roleNames"].Value)
		assert.Equal(t, []string{"role-member"}, roleIDs, "a role without an id cannot be resolved and is left out of the ids")
		assert.Equal(t, []any{map[string]any{
			"id": "rule-one", "service": "compute", "method": "GET", "path": "/v2.1/servers",
		}}, args["accessRules"].Value)
		require.NotNil(t, args["expiresAt"].Value)
		assert.True(t, expiry.Equal(*args["expiresAt"].Value.(*time.Time)))
		assert.Equal(t, true, args["expired"].Value)
		for field, data := range args {
			assert.NotEqual(t, placeholder, data.Value, "field %s carries the secret", field)
		}
	})

	t.Run("credential that is still valid", func(t *testing.T) {
		// Synthetic: an expiry after the time the credential is judged at.
		args, _ := applicationCredentialArgs(applicationcredentials.ApplicationCredential{
			ID: "cred-two", ExpiresAt: now.Add(time.Minute),
		}, now)
		assert.Equal(t, false, args["expired"].Value)
		assert.Equal(t, false, args["unrestricted"].Value)
	})

	t.Run("credential without expiry", func(t *testing.T) {
		// Synthetic: a credential that never expires arrives with the zero
		// time. expired must be unknown, not false.
		args, roleIDs := applicationCredentialArgs(applicationcredentials.ApplicationCredential{ID: "cred-three"}, now)
		assert.Nil(t, args["expiresAt"].Value, "no expiry is null, not year 1")
		assert.Nil(t, args["expired"].Value, "a credential without an expiry is not reported as not expired")
		assert.Empty(t, args["accessRules"].Value)
		assert.Empty(t, roleIDs)
	})
}
