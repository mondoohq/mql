// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// No live WorkOS environment was available. Every fixture below is built from
// the response examples in the WorkOS API reference and the official WorkOS Go
// SDK (github.com/workos/workos-go v11.0.0 models.go), as each comment says.
// Secret-bearing fields keep their documented names, with the example values
// replaced by "redacted".

func serve(t *testing.T, routes map[string]string) (*Client, *[]*http.Request) {
	t.Helper()
	var reqs []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r)
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.URL+"/", "test-api-key", nil), &reqs
}

// Synthetic: from https://workos.com/docs/reference/organization
func TestListOrganizations(t *testing.T) {
	c, reqs := serve(t, map[string]string{"/organizations": `{
	  "object": "list",
	  "data": [{
	    "object": "organization",
	    "id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
	    "name": "Foo Corporation",
	    "allow_profiles_outside_organization": true,
	    "external_id": "2fe01467-f7ea-4dd2-8b79-c2b4f56d0191",
	    "metadata": {"tier": "diamond"},
	    "domains": [{
	      "object": "organization_domain",
	      "id": "org_domain_01EHZNVPK2QXHMVWCEDQEKY69A",
	      "organization_id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
	      "domain": "foo-corp.com",
	      "state": "pending",
	      "verification_prefix": "superapp-domain-verification-z3kjny",
	      "verification_token": "redacted",
	      "verification_strategy": "dns",
	      "created_at": "2021-06-25T19:07:33.155Z",
	      "updated_at": "2021-06-25T19:07:33.155Z"
	    }],
	    "created_at": "2021-06-25T19:07:33.155Z",
	    "updated_at": "2021-06-25T19:07:33.155Z"
	  }, {
	    "object": "organization",
	    "id": "org_01EHZNVPK3SFK441A1RGBFSHRU",
	    "name": "Bar Inc",
	    "domains": [],
	    "metadata": {},
	    "external_id": null,
	    "created_at": "2021-06-25T19:07:33.155Z",
	    "updated_at": "2021-06-25T19:07:33.155Z"
	  }],
	  "list_metadata": {"before": null, "after": null}
	}`})

	orgs, err := c.ListOrganizations(context.Background())
	require.NoError(t, err)
	require.Len(t, orgs, 2)

	o := orgs[0]
	assert.Equal(t, "org_01EHZNVPK3SFK441A1RGBFSHRT", o.ID)
	assert.Equal(t, "Foo Corporation", o.Name)
	require.NotNil(t, o.AllowProfilesOutsideOrganization)
	assert.True(t, *o.AllowProfilesOutsideOrganization)
	assert.Equal(t, "2fe01467-f7ea-4dd2-8b79-c2b4f56d0191", *o.ExternalID)
	assert.Equal(t, map[string]string{"tier": "diamond"}, o.Metadata)
	require.Len(t, o.Domains, 1)
	d := o.Domains[0]
	assert.Equal(t, "foo-corp.com", d.Domain)
	assert.Equal(t, "pending", *d.State)
	assert.Equal(t, "dns", *d.VerificationStrategy)
	assert.Equal(t, "superapp-domain-verification-z3kjny", *d.VerificationPrefix)

	// Synthetic: allow_profiles_outside_organization is optional in the SDK
	// model; an organization without it decodes to nil, not false.
	assert.Nil(t, orgs[1].AllowProfilesOutsideOrganization)
	assert.Nil(t, orgs[1].ExternalID)

	require.Len(t, *reqs, 1)
	r := (*reqs)[0]
	assert.Equal(t, "Bearer test-api-key", r.Header.Get("Authorization"))
	assert.Equal(t, "100", r.URL.Query().Get("limit"))
	assert.Empty(t, r.URL.Query().Get("after"))
}

// Synthetic: from https://workos.com/docs/reference/sso/connection
func TestListConnections(t *testing.T) {
	c, reqs := serve(t, map[string]string{"/connections": `{
	  "object": "list",
	  "data": [{
	    "object": "connection",
	    "id": "conn_01E4ZCR3C56J083X43JQXF3JK5",
	    "organization_id": "org_01EHWNCE74X7JSDV0X3SZ3KJNY",
	    "connection_type": "GoogleOAuth",
	    "name": "Foo Corp",
	    "state": "active",
	    "status": "linked",
	    "domains": [{"id": "conn_domain_01EHWNFTAFCF3CQAE5A9Q0P1YB", "object": "connection_domain", "domain": "foo-corp.com"}],
	    "created_at": "2021-06-25T19:07:33.155Z",
	    "updated_at": "2021-06-25T19:08:33.155Z"
	  }],
	  "list_metadata": {"before": null, "after": null}
	}`})

	conns, err := c.ListConnections(context.Background(), "org_01EHWNCE74X7JSDV0X3SZ3KJNY")
	require.NoError(t, err)
	require.Len(t, conns, 1)
	assert.Equal(t, "GoogleOAuth", conns[0].ConnectionType)
	assert.Equal(t, "active", conns[0].State)
	assert.Equal(t, "org_01EHWNCE74X7JSDV0X3SZ3KJNY", *conns[0].OrganizationID)
	require.Len(t, conns[0].Domains, 1)
	assert.Equal(t, "foo-corp.com", conns[0].Domains[0].Domain)
	assert.Equal(t, "org_01EHWNCE74X7JSDV0X3SZ3KJNY", (*reqs)[0].URL.Query().Get("organization_id"))
}

// Synthetic: from https://workos.com/docs/reference/directory-sync/directory
func TestListDirectories(t *testing.T) {
	c, _ := serve(t, map[string]string{"/directories": `{
	  "object": "list",
	  "data": [{
	    "object": "directory",
	    "id": "directory_01ECAZ4NV9QMV47GW873HDCX74",
	    "domain": "foo-corp.com",
	    "name": "Foo Corp",
	    "organization_id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
	    "state": "unlinked",
	    "type": "gsuite directory",
	    "metadata": {"users": {"active": 12, "inactive": 3}, "groups": 4},
	    "created_at": "2021-06-25T19:07:33.155Z",
	    "updated_at": "2021-06-25T19:08:33.155Z"
	  }, {
	    "object": "directory",
	    "id": "directory_01ECAZ4NV9QMV47GW873HDCX75",
	    "name": "Bar",
	    "organization_id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
	    "state": "linked",
	    "type": "okta scim v2.0",
	    "created_at": "2021-06-25T19:07:33.155Z",
	    "updated_at": "2021-06-25T19:08:33.155Z"
	  }],
	  "list_metadata": {"before": null, "after": null}
	}`})

	dirs, err := c.ListDirectories(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, dirs, 2)
	assert.Equal(t, "gsuite directory", dirs[0].Type)
	assert.Equal(t, "unlinked", dirs[0].State)
	require.NotNil(t, dirs[0].Metadata)
	assert.Equal(t, int64(12), dirs[0].Metadata.Users.Active)
	assert.Equal(t, int64(3), dirs[0].Metadata.Users.Inactive)
	assert.Equal(t, int64(4), *dirs[0].Metadata.Groups)
	// Synthetic: a directory without metadata and domain.
	assert.Nil(t, dirs[1].Metadata)
	assert.Nil(t, dirs[1].Domain)
}

// Synthetic: from https://workos.com/docs/reference/directory-sync/directory-user
// and https://workos.com/docs/reference/directory-sync/directory-group
func TestListDirectoryUsersAndGroups(t *testing.T) {
	c, reqs := serve(t, map[string]string{
		"/directories/directory_01ECAZ4NV9QMV47GW873HDCX74/users": `{
		  "object": "list",
		  "data": [{
		    "object": "directory_user",
		    "id": "directory_user_01E1JG7J09H96KYP8HM9B0G5SJ",
		    "idp_id": "2836",
		    "directory_id": "directory_01ECAZ4NV9QMV47GW873HDCX74",
		    "organization_id": "org_01EZTR6WYX1A0DSE2CYMGXQ24Y",
		    "first_name": "Marcelina",
		    "last_name": "Davis",
		    "email": "marcelina@example.com",
		    "state": "active",
		    "username": "marcelina@example.com",
		    "job_title": "Software Engineer",
		    "raw_attributes": {"secret_note": "not modeled"},
		    "custom_attributes": {"department": "Engineering"},
		    "role": {"slug": "member"},
		    "roles": [{"slug": "member"}, {"slug": "billing"}],
		    "created_at": "2021-06-25T19:07:33.155Z",
		    "updated_at": "2021-06-25T19:07:33.155Z"
		  }],
		  "list_metadata": {"before": null, "after": null}
		}`,
		"/directories/directory_01ECAZ4NV9QMV47GW873HDCX74/groups": `{
		  "object": "list",
		  "data": [{
		    "object": "directory_group",
		    "id": "directory_group_01E1JJS84MFPPQ3G655FHTKX6Z",
		    "idp_id": "02grqrue4294w24",
		    "directory_id": "directory_01ECAZ4NV9QMV47GW873HDCX74",
		    "organization_id": "org_01EZTR6WYX1A0DSE2CYMGXQ24Y",
		    "name": "Developers",
		    "created_at": "2021-06-25T19:07:33.155Z",
		    "updated_at": "2021-06-25T19:07:33.155Z"
		  }],
		  "list_metadata": {"before": null, "after": null}
		}`,
	})

	users, err := c.ListDirectoryUsers(context.Background(), "directory_01ECAZ4NV9QMV47GW873HDCX74", "directory_group_01E1JJS84MFPPQ3G655FHTKX6Z")
	require.NoError(t, err)
	require.Len(t, users, 1)
	u := users[0]
	assert.Equal(t, "2836", u.IdpID)
	assert.Equal(t, "marcelina@example.com", *u.Email)
	assert.Equal(t, "Software Engineer", *u.JobTitle)
	assert.Equal(t, "active", u.State)
	assert.Equal(t, "Engineering", u.CustomAttributes["department"])
	assert.Equal(t, "member", u.Role.Slug)
	assert.Len(t, u.Roles, 2)
	assert.Equal(t, "directory_group_01E1JJS84MFPPQ3G655FHTKX6Z", (*reqs)[0].URL.Query().Get("group"))

	groups, err := c.ListDirectoryGroups(context.Background(), "directory_01ECAZ4NV9QMV47GW873HDCX74", "directory_user_01E1JG7J09H96KYP8HM9B0G5SJ")
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, "Developers", groups[0].Name)
	assert.Equal(t, "02grqrue4294w24", groups[0].IdpID)
	assert.Equal(t, "directory_user_01E1JG7J09H96KYP8HM9B0G5SJ", (*reqs)[1].URL.Query().Get("user"))
}

// Synthetic: from https://workos.com/docs/reference/user-management/user and
// https://workos.com/docs/reference/user-management/organization-membership
func TestListUsersAndMemberships(t *testing.T) {
	c, reqs := serve(t, map[string]string{
		"/user_management/users": `{
		  "data": [{
		    "object": "user",
		    "id": "user_01E4ZCR3C56J083X43JQXF3JK5",
		    "email": "marcelina.davis@example.com",
		    "first_name": "Marcelina",
		    "last_name": "Davis",
		    "email_verified": true,
		    "profile_picture_url": "https://workoscdn.com/images/v1/123abc",
		    "external_id": "f1ffa2b2-c20b-4d39-be5c-212726e11222",
		    "metadata": {"language": "en"},
		    "last_sign_in_at": "2021-06-25T19:07:33.155Z",
		    "locale": "en-US",
		    "created_at": "2021-06-25T19:07:33.155Z",
		    "updated_at": "2021-06-25T19:07:33.155Z"
		  }],
		  "list_metadata": {"before": null, "after": null}
		}`,
		"/user_management/organization_memberships": `{
		  "object": "list",
		  "data": [{
		    "object": "organization_membership",
		    "id": "om_01E4ZCR3C56J083X43JQXF3JK5",
		    "user_id": "user_01E4ZCR3C56J083X43JQXF3JK5",
		    "organization_id": "org_01E4ZCR3C56J083X43JQXF3JK5",
		    "organization_name": "Acme, Inc.",
		    "role": {"slug": "admin"},
		    "roles": [{"slug": "admin"}],
		    "status": "active",
		    "directory_managed": false,
		    "custom_attributes": {},
		    "user": {"object": "user", "id": "user_01E4ZCR3C56J083X43JQXF3JK5", "email": "marcelina.davis@example.com", "email_verified": false},
		    "created_at": "2021-06-25T19:07:33.155Z",
		    "updated_at": "2021-06-25T19:07:33.155Z"
		  }],
		  "list_metadata": {"before": null, "after": null}
		}`,
	})

	users, err := c.ListUsers(context.Background())
	require.NoError(t, err)
	require.Len(t, users, 1)
	assert.True(t, users[0].EmailVerified)
	assert.Equal(t, "2021-06-25T19:07:33.155Z", *users[0].LastSignInAt)
	assert.Equal(t, "en-US", *users[0].Locale)

	ms, err := c.ListOrganizationMemberships(context.Background(), "org_01E4ZCR3C56J083X43JQXF3JK5", "")
	require.NoError(t, err)
	require.Len(t, ms, 1)
	assert.Equal(t, "active", ms[0].Status)
	assert.False(t, ms[0].DirectoryManaged)
	assert.Equal(t, "admin", ms[0].Role.Slug)
	require.NotNil(t, ms[0].User)
	assert.Equal(t, "marcelina.davis@example.com", ms[0].User.Email)

	// The API returns only active memberships unless every status is asked for.
	q := (*reqs)[1].URL.Query()
	assert.ElementsMatch(t, []string{"active", "inactive", "pending"}, q["statuses"])
	assert.Equal(t, "org_01E4ZCR3C56J083X43JQXF3JK5", q.Get("organization_id"))
	assert.Empty(t, q.Get("user_id"))

	_, err = c.ListOrganizationMemberships(context.Background(), "", "")
	assert.Error(t, err)
}

// Synthetic: from https://workos.com/docs/reference/user-management/mfa
func TestListAuthenticationFactors(t *testing.T) {
	c, _ := serve(t, map[string]string{"/user_management/users/user_01E4ZCR3C56J083X43JQXF3JK5/auth_factors": `{
	  "data": [{
	    "object": "authentication_factor",
	    "id": "auth_factor_01FVYZ5QM8N98T9ME5BCB2BBMJ",
	    "created_at": "2022-02-15T15:14:19.392Z",
	    "updated_at": "2022-02-15T15:14:19.392Z",
	    "type": "totp",
	    "totp": {
	      "issuer": "Foo Corp",
	      "user": "alan.turing@example.com",
	      "qr_code": "data:image/png;base64,{base64EncodedPng}",
	      "secret": "redacted",
	      "uri": "otpauth://totp/redacted"
	    },
	    "user_id": "user_01E4ZCR3C56J083X43JQXF3JK5"
	  }],
	  "list_metadata": {"before": null, "after": null}
	}`})

	factors, err := c.ListAuthenticationFactors(context.Background(), "user_01E4ZCR3C56J083X43JQXF3JK5")
	require.NoError(t, err)
	require.Len(t, factors, 1)
	assert.Equal(t, "totp", factors[0].Type)
	assert.Equal(t, "Foo Corp", factors[0].TOTP.Issuer)
}

// Synthetic: from the Role and RoleList models in the WorkOS Go SDK
// (authorization.go, models.go) and https://workos.com/docs/reference/roles
func TestListRoles(t *testing.T) {
	roles := `{
	  "object": "list",
	  "data": [{
	    "object": "role",
	    "id": "role_01EHQMYV6MBK39QC5PZXHY59C3",
	    "slug": "admin",
	    "name": "Admin",
	    "description": null,
	    "type": "EnvironmentRole",
	    "resource_type_slug": "organization",
	    "permissions": ["posts:read", "posts:write"],
	    "created_at": "2024-01-01T00:00:00.000Z",
	    "updated_at": "2024-01-01T00:00:00.000Z"
	  }]
	}`
	c, _ := serve(t, map[string]string{
		"/authorization/roles": roles,
		"/authorization/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/roles": roles,
	})

	env, err := c.ListEnvironmentRoles(context.Background())
	require.NoError(t, err)
	require.Len(t, env, 1)
	assert.Equal(t, "EnvironmentRole", env[0].Type)
	assert.Equal(t, []string{"posts:read", "posts:write"}, env[0].Permissions)
	assert.Nil(t, env[0].Description)

	org, err := c.ListOrganizationRoles(context.Background(), "org_01EHZNVPK3SFK441A1RGBFSHRT")
	require.NoError(t, err)
	assert.Len(t, org, 1)
}

// Synthetic: from the WebhookEndpoint, OrganizationAPIKey and
// AuditLogConfiguration models in the WorkOS Go SDK (models.go).
func TestWebhooksAPIKeysAuditLogs(t *testing.T) {
	c, _ := serve(t, map[string]string{
		"/webhook_endpoints": `{
		  "data": [{
		    "object": "webhook_endpoint",
		    "id": "we_0123456789",
		    "endpoint_url": "https://example.com/webhooks",
		    "secret": "redacted",
		    "status": "enabled",
		    "events": ["user.created", "dsync.user.created"],
		    "created_at": "2026-01-15T12:00:00.000Z",
		    "updated_at": "2026-01-15T12:00:00.000Z"
		  }],
		  "list_metadata": {"after": null}
		}`,
		"/organizations/org_1/api_keys": `{
		  "data": [{
		    "object": "api_key",
		    "id": "api_key_01EHZNVPK2QXHMVWCEDQEKY69A",
		    "owner": {"type": "organization", "id": "org_1"},
		    "name": "Production",
		    "obfuscated_value": "sk_...3A9x",
		    "last_used_at": null,
		    "expires_at": "2027-01-01T00:00:00.000Z",
		    "permissions": ["posts:read"],
		    "created_at": "2026-01-15T12:00:00.000Z",
		    "updated_at": "2026-01-15T12:00:00.000Z"
		  }],
		  "list_metadata": {"after": null}
		}`,
		"/organizations/org_1/audit_log_configuration": `{
		  "organization_id": "org_1",
		  "retention_period_in_days": 30,
		  "state": "active",
		  "log_stream": {"id": "als_01", "type": "Datadog", "state": "active", "last_synced_at": "2026-02-01T00:00:00.000Z", "created_at": "2026-01-01T00:00:00.000Z"}
		}`,
	})
	ctx := context.Background()

	eps, err := c.ListWebhookEndpoints(ctx)
	require.NoError(t, err)
	require.Len(t, eps, 1)
	assert.Equal(t, "example.com", eps[0].URLHost)
	assert.Equal(t, "https", eps[0].URLScheme)
	assert.Equal(t, "enabled", eps[0].Status)
	assert.Equal(t, []string{"user.created", "dsync.user.created"}, eps[0].Events)

	keys, err := c.ListOrganizationAPIKeys(ctx, "org_1")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "sk_...3A9x", keys[0].ObfuscatedValue)
	assert.Nil(t, keys[0].LastUsedAt)
	assert.Equal(t, "2027-01-01T00:00:00.000Z", *keys[0].ExpiresAt)

	cfg, err := c.GetAuditLogConfiguration(ctx, "org_1")
	require.NoError(t, err)
	assert.Equal(t, int64(30), *cfg.RetentionPeriodInDays)
	assert.Equal(t, "active", *cfg.State)
	require.NotNil(t, cfg.LogStream)
	assert.Equal(t, "Datadog", cfg.LogStream.Type)

	_, err = c.GetAuditLogConfiguration(ctx, "org_2")
	assert.True(t, IsNotFound(err))
}

// Synthetic: the cursor walk described in https://workos.com/docs/reference/pagination;
// no target showed a multi-page list.
func TestListAllPaginates(t *testing.T) {
	var afters []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		afters = append(afters, after)
		switch after {
		case "":
			_, _ = w.Write([]byte(`{"data":[{"id":"we_1"},{"id":"we_2"}],"list_metadata":{"before":null,"after":"we_2"}}`))
		case "we_2":
			_, _ = w.Write([]byte(`{"data":[{"id":"we_3"}],"list_metadata":{"before":"we_3","after":null}}`))
		default:
			t.Errorf("unexpected cursor %q", after)
		}
	}))
	defer srv.Close()

	eps, err := NewClient(srv.URL, "k", nil).ListWebhookEndpoints(context.Background())
	require.NoError(t, err)
	require.Len(t, eps, 3)
	assert.Equal(t, "we_3", eps[2].ID)
	assert.Equal(t, []string{"", "we_2"}, afters)
}

// Synthetic: a server that keeps returning the same cursor must not loop
// forever.
func TestListAllStuckCursor(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"data":[{"id":"we_1"}],"list_metadata":{"after":"we_1"}}`))
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, "k", nil).ListWebhookEndpoints(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "twice")
	assert.Equal(t, 2, calls)
}

// Synthetic: the status codes listed in https://workos.com/docs/reference/errors.
func TestErrorClassification(t *testing.T) {
	cases := []struct {
		status     int
		header     string
		kind       llx.ErrorKind
		retryAfter time.Duration
	}{
		{http.StatusUnauthorized, "", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, 0},
		{http.StatusForbidden, "", llx.ErrorKind_ERROR_KIND_FORBIDDEN, 0},
		{http.StatusNotFound, "", llx.ErrorKind_ERROR_KIND_NOT_FOUND, 0},
		{http.StatusTooManyRequests, "7", llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, 7 * time.Second},
		{http.StatusInternalServerError, "", llx.ErrorKind_ERROR_KIND_UNAVAILABLE, 0},
		{http.StatusServiceUnavailable, "", llx.ErrorKind_ERROR_KIND_UNAVAILABLE, 0},
		{http.StatusBadRequest, "", llx.ErrorKind_ERROR_KIND_UNSPECIFIED, 0},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.header != "" {
				w.Header().Set("Retry-After", tc.header)
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"code":"some_code","message":"some message"}`))
		}))
		c := NewClient(srv.URL, "k", nil)
		c.sleep = func(context.Context, time.Duration) error { return nil }
		_, err := c.ListOrganizations(context.Background())
		srv.Close()

		require.Error(t, err, tc.status)
		assert.Equal(t, tc.kind, llx.KindOf(err), tc.status)
		assert.Contains(t, err.Error(), "some message", tc.status)
		assert.Equal(t, tc.status == http.StatusNotFound, IsNotFound(err), tc.status)

		var lerr *llx.Error
		if errors.As(err, &lerr) {
			assert.Equal(t, tc.retryAfter, lerr.RetryAfter, tc.status)
			assert.Equal(t, tc.status == http.StatusUnauthorized, lerr.Scope == llx.ErrorScope_ERROR_SCOPE_ASSET, tc.status)
		}
	}
}

// Synthetic: a transport failure is not a refusal and stays unclassified; a
// body that does not parse is malformed data.
func TestErrorClassificationTransportAndDecode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	_, err := NewClient(url, "k", nil).ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.False(t, IsNotFound(err))

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data": "not a list"}`))
	}))
	defer srv.Close()
	_, err = NewClient(srv.URL, "k", nil).ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: a body over the size limit is reported, not cut off into a parse
// error.
func TestGetRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[`))
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = ' '
		}
		for written := 0; written <= maxBodySize; written += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, "k", nil).ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: the directory user model of the WorkOS Go SDK carries a groups
// list; an absent key must stay nil so the provider can tell it from "in no
// group".
func TestDirectoryUserGroupsDecode(t *testing.T) {
	var withGroups, empty, absent DirectoryUser
	require.NoError(t, json.Unmarshal([]byte(`{"id":"u1","groups":[{"id":"g1","name":"Dev"}]}`), &withGroups))
	require.NoError(t, json.Unmarshal([]byte(`{"id":"u2","groups":[]}`), &empty))
	require.NoError(t, json.Unmarshal([]byte(`{"id":"u3"}`), &absent))
	require.Len(t, withGroups.Groups, 1)
	assert.Equal(t, "g1", withGroups.Groups[0].ID)
	assert.NotNil(t, empty.Groups)
	assert.Empty(t, empty.Groups)
	assert.Nil(t, absent.Groups)
}

// retryServer answers with the given statuses in order, then 200 with an
// empty organization list. It counts the requests it served.
func retryServer(t *testing.T, retryAfter string, statuses ...int) (*Client, *int, *[]time.Duration) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls <= len(statuses) {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(statuses[calls-1])
			_, _ = w.Write([]byte(`{"message":"slow down"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"org_1"}],"list_metadata":{}}`))
	}))
	t.Cleanup(srv.Close)
	var waits []time.Duration
	c := NewClient(srv.URL, "k", nil)
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return c, &calls, &waits
}

// Synthetic: a 429 followed by a 200 succeeds after waiting the Retry-After.
func TestGetRetriesRateLimit(t *testing.T) {
	c, calls, waits := retryServer(t, "3", http.StatusTooManyRequests)
	orgs, err := c.ListOrganizations(context.Background())
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	assert.Equal(t, 2, *calls)
	assert.Equal(t, []time.Duration{3 * time.Second}, *waits)
}

// Synthetic: a 429 without Retry-After backs off exponentially.
func TestGetRetriesRateLimitWithoutHeader(t *testing.T) {
	c, calls, waits := retryServer(t, "", http.StatusTooManyRequests, http.StatusTooManyRequests)
	_, err := c.ListOrganizations(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

// Synthetic: a 503 followed by a 200 succeeds; 502 and 504 retry the same way.
func TestGetRetriesGatewayErrors(t *testing.T) {
	c, calls, waits := retryServer(t, "", http.StatusServiceUnavailable, http.StatusBadGateway)
	_, err := c.ListOrganizations(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *waits)
}

// Synthetic: gateway errors give up after two retries.
func TestGetGatewayRetriesGiveUp(t *testing.T) {
	c, calls, _ := retryServer(t, "", http.StatusGatewayTimeout, http.StatusGatewayTimeout, http.StatusGatewayTimeout, http.StatusGatewayTimeout)
	_, err := c.ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))
	assert.Equal(t, 1+maxGatewayRetries, *calls)
}

// Synthetic: a Retry-After that would exceed the wait budget is not waited
// for; the 429 comes back as TooManyRequests with its Retry-After.
func TestGetRateLimitGivesUpAfterBudget(t *testing.T) {
	c, calls, waits := retryServer(t, "40", http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests)
	_, err := c.ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(err))
	assert.Equal(t, 2, *calls)
	assert.Equal(t, []time.Duration{40 * time.Second}, *waits)
}

// Synthetic: a 500 is not a gateway error and is not retried.
func TestGetDoesNotRetryInternalError(t *testing.T) {
	c, calls, _ := retryServer(t, "", http.StatusInternalServerError)
	_, err := c.ListOrganizations(context.Background())
	require.Error(t, err)
	assert.Equal(t, 1, *calls)
}

// Synthetic: Retry-After in seconds and as an HTTP date.
func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, 5*time.Second, parseRetryAfter("5", now))
	assert.Equal(t, 30*time.Second, parseRetryAfter("Thu, 01 Jan 2026 12:00:30 GMT", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("0", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("Thu, 01 Jan 2026 11:00:00 GMT", now))
}

// Synthetic: endpoint URLs as a webhook configuration may hold them.
func TestURLSchemeHost(t *testing.T) {
	cases := []struct{ in, scheme, host string }{
		{"https://example.com/webhooks", "https", "example.com"},
		{"HTTP://user:secret@hooks.example.org:8080/p?token=x", "http", "hooks.example.org:8080"},
		{"", "", ""},
		{"not a url", "", ""},
		{"://broken", "", ""},
	}
	for _, tc := range cases {
		scheme, host := urlSchemeHost(tc.in)
		assert.Equal(t, tc.scheme, scheme, tc.in)
		assert.Equal(t, tc.host, host, tc.in)
	}
}
