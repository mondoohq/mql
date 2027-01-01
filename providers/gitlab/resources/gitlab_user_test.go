// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

func TestDecodePersonalAccessTokenGranularScopes(t *testing.T) {
	// Synthetic: attribute names from the GitLab personal access tokens API for
	// one fine-grained token and one classic token. No target showed this.
	var tokens []*gitlab.PersonalAccessToken
	require.NoError(t, json.Unmarshal([]byte(`[
		{"id": 11, "name": "fine", "granular_scopes": [
			{"access": "selected_memberships", "permissions": ["read_code"], "project_id": 5, "group_id": null},
			{"access": "selected_memberships", "permissions": ["read_pipeline", "run_pipeline"], "project_id": null, "group_id": 9},
			{"access": "user", "permissions": ["read_user"]}
		]},
		{"id": 12, "name": "classic", "scopes": ["api"]}
	]`), &tokens))
	require.Len(t, tokens, 2)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	scopes, err := newGranularScopes(runtime, tokens[0].ID, tokens[0].GranularScopes)
	require.NoError(t, err)
	require.Len(t, scopes, 3)

	first := scopes[0].(*mqlGitlabGranularScope)
	assert.Equal(t, "selected_memberships", first.Access.Data)
	assert.Equal(t, []any{"read_code"}, first.Permissions.Data)
	assert.EqualValues(t, 5, first.cacheProjectID)
	assert.Zero(t, first.cacheGroupID)

	second := scopes[1].(*mqlGitlabGranularScope)
	assert.Equal(t, []any{"read_pipeline", "run_pipeline"}, second.Permissions.Data)
	assert.Zero(t, second.cacheProjectID)
	assert.EqualValues(t, 9, second.cacheGroupID)

	third := scopes[2].(*mqlGitlabGranularScope)
	assert.Equal(t, "user", third.Access.Data)
	assert.Zero(t, third.cacheProjectID)
	assert.Zero(t, third.cacheGroupID)

	classic, err := granularScopesData(runtime, tokens[1].ID, tokens[1].GranularScopes)
	require.NoError(t, err)
	assert.Nil(t, classic.Value, "a classic token must read null, not an empty scope list")
}

func TestGranularScopeIDsDistinguishTokens(t *testing.T) {
	// Synthetic: two tokens whose scopes are identical. Each scope must stay a
	// separate resource, or the second token reports the first one's targets.
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	project := int64(5)
	other := int64(6)

	a, err := newGranularScopes(runtime, 11, []*gitlab.GranularScope{{Access: "selected_memberships", ProjectID: &project}})
	require.NoError(t, err)
	b, err := newGranularScopes(runtime, 12, []*gitlab.GranularScope{{Access: "selected_memberships", ProjectID: &other}})
	require.NoError(t, err)

	require.Len(t, a, 1)
	require.Len(t, b, 1)
	assert.NotSame(t, a[0], b[0])
	assert.EqualValues(t, 5, a[0].(*mqlGitlabGranularScope).cacheProjectID)
	assert.EqualValues(t, 6, b[0].(*mqlGitlabGranularScope).cacheProjectID)
	assert.NotEqual(t, granularScopeID(11, 0), granularScopeID(11, 1))
}

func TestUserScimIdentitiesAndCommitEmail(t *testing.T) {
	newUser := func(t *testing.T, status int, body string) *mqlGitlabUser {
		t.Helper()
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/v4/users/10", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		res, err := CreateResource(runtime, "gitlab.user", map[string]*llx.RawData{"id": llx.IntData(10)})
		require.NoError(t, err)
		return res.(*mqlGitlabUser)
	}

	// Synthetic: an administrator reading a user provisioned into two
	// top-level groups by the same identity provider, so the external id
	// repeats. No target showed this.
	u := newUser(t, http.StatusOK, `{"id": 10, "commit_email": "dev@example.com", "scim_identities": [
		{"extern_uid": "okta|00u1", "group_id": 1, "active": true},
		{"extern_uid": "okta|00u1", "group_id": 2, "active": false}
	]}`)
	assert.Equal(t, "dev@example.com", u.GetCommitEmail().Data)
	identities := u.GetScimIdentities()
	require.NoError(t, identities.Error)
	require.Len(t, identities.Data, 2)
	first := identities.Data[0].(*mqlGitlabGroupScimIdentity)
	second := identities.Data[1].(*mqlGitlabGroupScimIdentity)
	assert.NotSame(t, first, second, "the same external id in two groups is two identities")
	assert.EqualValues(t, 1, first.groupID)
	assert.True(t, first.Active.Data)
	assert.EqualValues(t, 2, second.groupID)
	assert.False(t, second.Active.Data)
	assert.EqualValues(t, 10, second.cacheUserID)

	// Synthetic: a token that cannot read the user.
	denied := newUser(t, http.StatusForbidden, `{"message": "403 Forbidden"}`)
	email := denied.GetCommitEmail()
	require.NoError(t, email.Error)
	assert.NotZero(t, email.State&plugin.StateIsNull, "an unreadable commit email must read null, not empty")
	denied2 := denied.GetScimIdentities()
	require.NoError(t, denied2.Error)
	assert.NotZero(t, denied2.State&plugin.StateIsNull, "unreadable identities must read null, not an empty list")
}

func TestUserSshKeysRefusal(t *testing.T) {
	newUser := func(t *testing.T, status int, body string) *mqlGitlabUser {
		t.Helper()
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/v4/users/10/keys", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		// id, username and name are set so init does not fetch /users/10.
		res, err := CreateResource(runtime, "gitlab.user", map[string]*llx.RawData{
			"id":       llx.IntData(10),
			"username": llx.StringData("dev"),
			"name":     llx.StringData("Dev"),
		})
		require.NoError(t, err)
		return res.(*mqlGitlabUser)
	}

	// Synthetic: a token that may not list another user's keys; no target
	// showed this.
	t.Run("403 is a refusal with structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		keys := newUser(t, http.StatusForbidden, `{"message": "403 Forbidden"}`).GetSshKeys()
		require.Error(t, keys.Error)
		assert.True(t, errors.Is(keys.Error, llx.ErrForbidden))
	})

	t.Run("403 reads as no keys without structured errors", func(t *testing.T) {
		withStructuredErrors(t, false)
		keys := newUser(t, http.StatusForbidden, `{"message": "403 Forbidden"}`).GetSshKeys()
		require.NoError(t, keys.Error)
		assert.Empty(t, keys.Data)
	})

	t.Run("404 reads as no keys", func(t *testing.T) {
		withStructuredErrors(t, true)
		keys := newUser(t, http.StatusNotFound, `{"message": "404 User Not Found"}`).GetSshKeys()
		require.NoError(t, keys.Error)
		assert.Empty(t, keys.Data)
	})

	t.Run("keys are listed", func(t *testing.T) {
		keys := newUser(t, http.StatusOK, `[{"id": 3, "title": "laptop", "key": "ssh-ed25519 AAAA dev@laptop", "usage_type": "auth"}]`).GetSshKeys()
		require.NoError(t, keys.Error)
		require.Len(t, keys.Data, 1)
		assert.EqualValues(t, 3, keys.Data[0].(*mqlGitlabUserSshKey).Id.Data)
	})
}

func TestUserGatedReadsClassifyRefusals(t *testing.T) {
	// Synthetic: a token that may not read another user answers 403, a user
	// that does not exist 404; no target showed these.
	var calls atomic.Int32
	newUser := func(t *testing.T, status int) *mqlGitlabUser {
		t.Helper()
		calls.Store(0)
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			statusHandler(status).ServeHTTP(w, r)
		}))
		// id, username and name are set so init does not fetch /users/10.
		res, err := CreateResource(runtime, "gitlab.user", map[string]*llx.RawData{
			"id":       llx.IntData(10),
			"username": llx.StringData("dev"),
			"name":     llx.StringData("Dev"),
		})
		require.NoError(t, err)
		return res.(*mqlGitlabUser)
	}

	t.Run("isAdmin", func(t *testing.T) {
		assertGatedRead(t, func(t *testing.T, status int) (bool, error) { return gatedResult(newUser(t, status).GetIsAdmin()) })
	})
	t.Run("personalAccessTokens", func(t *testing.T) {
		assertGatedRead(t, func(t *testing.T, status int) (bool, error) {
			return gatedResult(newUser(t, status).GetPersonalAccessTokens())
		})
	})
	t.Run("emails", func(t *testing.T) {
		assertGatedRead(t, func(t *testing.T, status int) (bool, error) { return gatedResult(newUser(t, status).GetEmails()) })
	})

	t.Run("a refused user record is read once", func(t *testing.T) {
		withStructuredErrors(t, true)
		u := newUser(t, http.StatusForbidden)
		require.True(t, errors.Is(u.GetIsAdmin().Error, llx.ErrForbidden))
		require.True(t, errors.Is(u.GetIsAuditor().Error, llx.ErrForbidden))
		assert.EqualValues(t, 1, calls.Load())
	})
}

func TestUserTwoFactorIsNullWhenNotReported(t *testing.T) {
	// Synthetic: GitLab leaves two_factor_enabled out for a token that is not an
	// administrator's.
	read := func(t *testing.T, body string) *plugin.TValue[bool] {
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/api/v4/users/10", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, body)
		}))
		res, err := NewResource(runtime, "gitlab.user", map[string]*llx.RawData{"id": llx.IntData(10)})
		require.NoError(t, err)
		assert.Equal(t, "dev", res.(*mqlGitlabUser).Username.Data)
		return res.(*mqlGitlabUser).GetTwoFactorEnabled()
	}

	assert.NotZero(t, read(t, `{"id": 10, "username": "dev"}`).State&plugin.StateIsNull)
	off := read(t, `{"id": 10, "username": "dev", "two_factor_enabled": false}`)
	assert.Zero(t, off.State&plugin.StateIsNull)
	assert.False(t, off.Data)
	assert.True(t, read(t, `{"id": 10, "username": "dev", "two_factor_enabled": true}`).Data)
}

func TestUserAttributesAreNullWhenNotReported(t *testing.T) {
	read := func(t *testing.T, body string) *mqlGitlabUser {
		runtime := newTestGroupRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, body)
		}))
		res, err := NewResource(runtime, "gitlab.user", map[string]*llx.RawData{"id": llx.IntData(1)})
		require.NoError(t, err)
		return res.(*mqlGitlabUser)
	}

	// Measured: GitLab CE 19.7.0, 2026-12-23. What /users/1 (root, an
	// administrator) returns to a token that is not an administrator's.
	u := read(t, `{"id": 1, "username": "root", "state": "active", "locked": false, "bot": false}`)
	assert.True(t, u.GetIsAdmin().IsNull(), "isAdmin")
	assert.True(t, u.GetIsAuditor().IsNull(), "isAuditor")
	assert.True(t, u.GetExternal().IsNull(), "external")
	assert.True(t, u.GetPrivateProfile().IsNull(), "privateProfile")
	assert.True(t, u.GetUsingLicenseSeat().IsNull(), "usingLicenseSeat")
	assert.True(t, u.GetCanCreateGroup().IsNull(), "canCreateGroup")
	assert.True(t, u.GetCanCreateProject().IsNull(), "canCreateProject")
	assert.True(t, u.GetCanCreateOrganization().IsNull(), "canCreateOrganization")
	assert.True(t, u.GetNote().IsNull(), "note")
	assert.True(t, u.GetProjectsLimit().IsNull(), "projectsLimit")
	assert.True(t, u.GetSharedRunnersMinutesLimit().IsNull(), "sharedRunnersMinutesLimit")

	// Synthetic: values that differ from each other; no target showed them.
	u = read(t, `{"id": 1, "username": "root", "is_admin": true, "is_auditor": false, "external": true,
		"note": "", "projects_limit": 7, "shared_runners_minutes_limit": 0}`)
	assert.True(t, u.GetIsAdmin().Data)
	assert.True(t, u.GetExternal().Data)
	assert.EqualValues(t, 7, u.GetProjectsLimit().Data)
	assert.False(t, u.GetIsAuditor().IsNull(), "false is an answer")
	assert.False(t, u.GetNote().IsNull(), "an empty note is an answer")
	assert.False(t, u.GetSharedRunnersMinutesLimit().IsNull(), "0 is an answer")
}

func TestSettingsAdministrators(t *testing.T) {
	newSettings := func(t *testing.T, handler http.HandlerFunc) *mqlGitlabSettings {
		t.Helper()
		res, err := CreateResource(newTestGroupRuntime(t, handler), "gitlab.settings", map[string]*llx.RawData{"id": llx.IntData(1)})
		require.NoError(t, err)
		return res.(*mqlGitlabSettings)
	}

	// Synthetic: two pages of administrators.
	t.Run("lists every page with the second factor", func(t *testing.T) {
		calls := 0
		admins := newSettings(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			assert.Equal(t, "/api/v4/users", r.URL.Path)
			assert.Equal(t, "true", r.URL.Query().Get("admins"))
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "1" {
				w.Header().Set("X-Next-Page", "2")
				fmt.Fprint(w, `[{"id": 1, "username": "root", "is_admin": true, "two_factor_enabled": false}]`)
				return
			}
			fmt.Fprint(w, `[{"id": 2, "username": "ops", "is_admin": true, "two_factor_enabled": true},
				{"id": 3, "username": "dev", "is_admin": false, "two_factor_enabled": false}]`)
		}).GetAdministrators()
		require.NoError(t, admins.Error)
		require.Len(t, admins.Data, 2)
		root, ops := admins.Data[0].(*mqlGitlabUser), admins.Data[1].(*mqlGitlabUser)
		assert.Equal(t, "root", root.Username.Data)
		assert.False(t, root.GetTwoFactorEnabled().Data)
		assert.Zero(t, root.GetTwoFactorEnabled().State&plugin.StateIsNull)
		assert.True(t, ops.GetTwoFactorEnabled().Data)
		assert.True(t, root.GetIsAdmin().Data)
		assert.Equal(t, 2, calls, "one filtered listing, no call per administrator")
	})

	// Synthetic: GitLab ignores the filter for a token that is not an
	// administrator's and answers with plain users.
	t.Run("an unfiltered answer is not a list of administrators", func(t *testing.T) {
		calls := 0
		handler := func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Next-Page", "2")
			fmt.Fprint(w, `[{"id": 3, "username": "dev"}]`)
		}
		admins := newSettings(t, handler).GetAdministrators()
		require.NoError(t, admins.Error)
		assert.NotZero(t, admins.State&plugin.StateIsNull)
		assert.Equal(t, 1, calls)

		withStructuredErrors(t, true)
		assert.ErrorIs(t, newSettings(t, handler).GetAdministrators().Error, llx.ErrForbidden)
	})

	t.Run("refused", func(t *testing.T) {
		assertGatedRead(t, func(t *testing.T, status int) (bool, error) {
			return gatedResult(newSettings(t, statusHandler(status).ServeHTTP).GetAdministrators())
		})
	})
}

func TestLastUsedIPsData(t *testing.T) {
	decode := func(t *testing.T, payload string) any {
		t.Helper()
		token := &gitlab.PersonalAccessToken{}
		require.NoError(t, json.Unmarshal([]byte(payload), token))
		return lastUsedIPsData(token.LastUsedIPs).Value
	}
	// Synthetic: documentation addresses; no target showed this.
	assert.Equal(t, []any{"192.0.2.10", "2001:db8::1"}, decode(t, `{"id":1,"last_used_ips":["192.0.2.10","2001:db8::1"]}`))
	// Synthetic: a token that was never used; no target showed this.
	assert.Equal(t, []any{}, decode(t, `{"id":1,"last_used_ips":[]}`))
	// Synthetic: an instance that does not report addresses; no target showed this.
	assert.Nil(t, decode(t, `{"id":1}`))
}
