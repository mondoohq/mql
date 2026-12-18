// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://workos.com/docs/reference/organization, with a
// second organization that omits allow_profiles_outside_organization.
const organizationsFixture = `{"object":"list","data":[{
  "object": "organization",
  "id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
  "name": "Foo Corporation",
  "allow_profiles_outside_organization": true,
  "domains": [
    {"object":"organization_domain","id":"org_domain_1","organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","domain":"foo-corp.com","state":"pending","verification_strategy":"dns","verification_prefix":"superapp-domain-verification-z3kjny","verification_token":"redacted"},
    {"object":"organization_domain","id":"org_domain_2","organization_id":"org_01EHZNVPK3SFK441A1RGBFSHRT","domain":"foo-corp.io","state":"legacy_verified"}
  ],
  "metadata": {"tier": "diamond"},
  "external_id": "2fe01467-f7ea-4dd2-8b79-c2b4f56d0191",
  "created_at": "2021-06-25T19:07:33.155Z",
  "updated_at": "2021-06-25T19:07:33.155Z"
},{
  "object": "organization",
  "id": "org_2",
  "name": "Bar Inc",
  "domains": [],
  "metadata": {},
  "external_id": null
}],"list_metadata":{"before":null,"after":null}}`

// Synthetic: every documented domain state.
func TestDomainVerified(t *testing.T) {
	assert.True(t, domainVerified("verified"))
	assert.True(t, domainVerified("legacy_verified"))
	assert.False(t, domainVerified("pending"))
	assert.False(t, domainVerified("unverified"))
	assert.False(t, domainVerified("failed"))
	assert.False(t, domainVerified(""))
}

func TestOrganizations(t *testing.T) {
	runtime, api := newTestRuntime(t, map[string]string{"/organizations": organizationsFixture})

	root, err := rootResource(runtime)
	require.NoError(t, err)
	orgs := root.GetOrganizations()
	require.NoError(t, orgs.Error)
	require.Len(t, orgs.Data, 2)

	foo := orgs.Data[0].(*mqlWorkosOrganization)
	assert.Equal(t, "Foo Corporation", foo.Name.Data)
	assert.True(t, foo.AllowProfilesOutsideOrganization.Data)
	assert.Equal(t, map[string]any{"tier": "diamond"}, foo.Metadata.Data)

	bar := orgs.Data[1].(*mqlWorkosOrganization)
	assert.True(t, bar.AllowProfilesOutsideOrganization.IsNull())
	assert.Equal(t, "", bar.ExternalId.Data)
	assert.True(t, bar.CreatedAt.IsNull())

	domains := foo.GetDomains()
	require.NoError(t, domains.Error)
	require.Len(t, domains.Data, 2)
	d1 := domains.Data[0].(*mqlWorkosOrganizationDomain)
	assert.Equal(t, "foo-corp.com", d1.Domain.Data)
	assert.Equal(t, "pending", d1.State.Data)
	assert.False(t, d1.Verified.Data)
	assert.Equal(t, "dns", d1.VerificationStrategy.Data)
	d2 := domains.Data[1].(*mqlWorkosOrganizationDomain)
	assert.True(t, d2.Verified.Data)
	assert.Equal(t, "", d2.VerificationStrategy.Data)

	// A reference by id resolves through the list already fetched.
	ref, err := NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_2")})
	require.NoError(t, err)
	assert.Same(t, bar, ref)
	assert.Equal(t, 1, api.count("/organizations"))

	_, err = NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_missing")})
	assert.ErrorContains(t, err, "not found")
}

// Synthetic: from the AuditLogConfiguration model in the WorkOS Go SDK; the
// second organization has no configuration and the API answers 404.
func TestAuditLogConfiguration(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/audit_log_configuration": `{
		  "organization_id": "org_01EHZNVPK3SFK441A1RGBFSHRT",
		  "retention_period_in_days": 365,
		  "state": "active",
		  "log_stream": {"id": "als_1", "type": "Splunk", "state": "error", "last_synced_at": null, "created_at": "2026-01-01T00:00:00.000Z"}
		}`,
	})
	root, err := rootResource(runtime)
	require.NoError(t, err)
	orgs := root.GetOrganizations()
	require.NoError(t, orgs.Error)

	cfg := orgs.Data[0].(*mqlWorkosOrganization).GetAuditLogConfiguration()
	require.NoError(t, cfg.Error)
	require.NotNil(t, cfg.Data)
	assert.Equal(t, int64(365), cfg.Data.RetentionPeriodDays.Data)
	assert.Equal(t, "active", cfg.Data.State.Data)
	assert.Equal(t, "Splunk", cfg.Data.LogStreamType.Data)
	assert.Equal(t, "error", cfg.Data.LogStreamState.Data)
	assert.True(t, cfg.Data.LogStreamLastSyncedAt.IsNull())

	none := orgs.Data[1].(*mqlWorkosOrganization).GetAuditLogConfiguration()
	require.NoError(t, none.Error)
	assert.Nil(t, none.Data)
	assert.True(t, none.IsNull())
}

// Synthetic: an audit log configuration without retention or a log stream.
func TestAuditLogConfigurationArgsAbsent(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/organizations/org_2/audit_log_configuration": `{"organization_id":"org_2","state":"disabled"}`,
	})
	org, err := NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_2")})
	require.NoError(t, err)
	cfg := org.(*mqlWorkosOrganization).GetAuditLogConfiguration()
	require.NoError(t, cfg.Error)
	assert.True(t, cfg.Data.RetentionPeriodDays.IsNull())
	assert.Equal(t, "disabled", cfg.Data.State.Data)
	assert.Equal(t, "", cfg.Data.LogStreamType.Data)
}

// Synthetic: from the OrganizationAPIKey model in the WorkOS Go SDK. A key
// without permission to list another organization's API keys is refused, and
// the refusal is an error, not an empty list.
func TestAPIKeys(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"/organizations": organizationsFixture,
		"/organizations/org_01EHZNVPK3SFK441A1RGBFSHRT/api_keys": `{"data":[{
		  "object": "api_key", "id": "api_key_1", "owner": {"type": "organization", "id": "org_01EHZNVPK3SFK441A1RGBFSHRT"},
		  "name": "CI", "obfuscated_value": "sk_...3A9x", "last_used_at": "2026-03-01T00:00:00.000Z", "expires_at": null,
		  "permissions": ["posts:read"], "created_at": "2026-01-15T12:00:00.000Z", "updated_at": "2026-01-15T12:00:00.000Z"
		}],"list_metadata":{"after":null}}`,
		"/organizations/org_2/api_keys": `!403 {"message":"Forbidden"}`,
	})
	org, err := NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_01EHZNVPK3SFK441A1RGBFSHRT")})
	require.NoError(t, err)
	keys := org.(*mqlWorkosOrganization).GetApiKeys()
	require.NoError(t, keys.Error)
	require.Len(t, keys.Data, 1)
	k := keys.Data[0].(*mqlWorkosOrganizationApiKey)
	assert.Equal(t, "sk_...3A9x", k.ObfuscatedValue.Data)
	assert.Equal(t, []any{"posts:read"}, k.Permissions.Data)
	assert.True(t, k.ExpiresAt.IsNull())
	require.NotNil(t, k.LastUsedAt.Data)

	org2, err := NewResource(runtime, "workos.organization", map[string]*llx.RawData{"id": llx.StringData("org_2")})
	require.NoError(t, err)
	refused := org2.(*mqlWorkosOrganization).GetApiKeys()
	require.Error(t, refused.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(refused.Error))
}
