// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadFixture decodes a fixture API response into the SDK type the resource
// reads it through, which is what pins the SDK's own field tags against the
// payload shape the API documents.
func loadFixture[T any](t *testing.T, name string, out *T) {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
}

func TestAclDefaultDeny(t *testing.T) {
	// Synthetic: every pairing of the two inputs; no target showed these.
	tests := []struct {
		name          string
		enabled       bool
		defaultPolicy string
		want          bool
	}{
		{"enabled and deny", true, "deny", true},
		{"enabled and allow", true, "allow", false},
		// a default policy of deny on an agent with ACLs switched off denies
		// nothing, and reporting true here would pass the check that matters
		{"disabled but deny", false, "deny", false},
		{"disabled and allow", false, "allow", false},
		{"enabled with nothing reported", true, "", false},
		{"case and padding do not change the answer", true, " Deny ", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, aclDefaultDeny(tc.enabled, tc.defaultPolicy))
		})
	}
}

func TestLinksIncludeGlobalManagement(t *testing.T) {
	// Synthetic: reserved identifier, name and nil links; no target showed these.
	t.Run("matched by reserved identifier", func(t *testing.T) {
		// renaming the built-in policy must not hide it
		assert.True(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{
			{ID: globalManagementPolicyID, Name: "renamed-by-an-operator"},
		}))
	})

	t.Run("matched by name", func(t *testing.T) {
		assert.True(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{
			{ID: "aaaaaaaa-0000-0000-0000-000000000000", Name: globalManagementPolicyName},
		}))
	})

	t.Run("no match", func(t *testing.T) {
		assert.False(t, linksIncludeGlobalManagement(nil))
		assert.False(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{}))
		assert.False(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{
			{ID: "aaaaaaaa-0000-0000-0000-000000000000", Name: "web-read"},
		}))
		// the read-only built-in is not the unrestricted one
		assert.False(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{
			{ID: "00000000-0000-0000-0000-000000000002", Name: "builtin/global-read-only"},
		}))
	})

	t.Run("nil entries are skipped rather than panicking", func(t *testing.T) {
		assert.False(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{nil}))
		assert.True(t, linksIncludeGlobalManagement([]*consulapi.ACLLink{
			nil, {Name: globalManagementPolicyName},
		}))
	})
}

func TestIsGlobalManagementPolicy(t *testing.T) {
	// Synthetic: reserved identifier and name of the built-in policies.
	assert.True(t, isGlobalManagementPolicy(globalManagementPolicyID, "anything"))
	assert.True(t, isGlobalManagementPolicy("anything", globalManagementPolicyName))
	assert.False(t, isGlobalManagementPolicy("00000000-0000-0000-0000-000000000002", "builtin/global-read-only"))
	assert.False(t, isGlobalManagementPolicy("", ""))
}

func TestTokenListFixtureDecodesAndDerives(t *testing.T) {
	// Synthetic: testdata/acl-tokens.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	var entries []*consulapi.ACLTokenListEntry
	loadFixture(t, "acl-tokens.json", &entries)
	require.Len(t, entries, 3)

	byDescription := map[string]aclTokenRecord{}
	for _, entry := range entries {
		byDescription[entry.Description] = tokenRecordFromListEntry(entry)
	}

	t.Run("management token", func(t *testing.T) {
		record := byDescription["Initial Management Token"]
		assert.Equal(t, "70606984-d544-3def-9dd2-c9fa325a0b74", record.AccessorID)
		assert.False(t, record.Local)
		assert.True(t, record.hasGrants())
		assert.True(t, linksIncludeGlobalManagement(record.Policies))
		assert.Nil(t, record.ExpirationTime, "a token with no expiry never expires")
		assert.False(t, record.CreateTime.IsZero())
	})

	t.Run("anonymous token", func(t *testing.T) {
		record := byDescription["Anonymous Token"]
		assert.Equal(t, anonymousTokenAccessorID, record.AccessorID)
		// the fixture grants the anonymous token the read-only built-in, which
		// is the state a check must catch
		assert.True(t, record.hasGrants())
		assert.False(t, linksIncludeGlobalManagement(record.Policies))
		require.Len(t, record.Policies, 1)
		assert.Equal(t, "builtin/global-read-only", record.Policies[0].Name)
	})

	t.Run("expiring token", func(t *testing.T) {
		record := byDescription["app token"]
		require.NotNil(t, record.ExpirationTime)
		assert.True(t, record.ExpirationTime.After(record.CreateTime))
		require.Len(t, record.Policies, 1)
		require.Len(t, record.Roles, 1)
		assert.Equal(t, "web-role", record.Roles[0].Name)
	})
}

// The list endpoint hands the secret half of every token to a caller holding a
// management token. Nothing that reaches the schema may carry it, so the
// normalized record is swept for the fixture's secrets by reflection rather
// than by remembering to check each field.
func TestTokenRecordCarriesNoSecret(t *testing.T) {
	// Synthetic: testdata/acl-tokens.json and acl-token-anonymous.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	var entries []*consulapi.ACLTokenListEntry
	loadFixture(t, "acl-tokens.json", &entries)

	secrets := []string{}
	for _, entry := range entries {
		require.NotEmpty(t, entry.SecretID, "the fixture must actually contain a secret")
		if entry.SecretID != "anonymous" {
			secrets = append(secrets, entry.SecretID)
		}
	}
	require.NotEmpty(t, secrets)

	for _, entry := range entries {
		rendered := renderRecord(t, tokenRecordFromListEntry(entry))
		for _, secret := range secrets {
			assert.NotContains(t, rendered, secret,
				"the token secret must never reach the schema")
		}
	}

	var single consulapi.ACLToken
	loadFixture(t, "acl-token-anonymous.json", &single)
	rendered := renderRecord(t, tokenRecordFromToken(&single))
	for _, secret := range secrets {
		assert.NotContains(t, rendered, secret)
	}

	// the record type must not grow a secret-carrying field later either
	fields := reflect.TypeOf(aclTokenRecord{})
	for i := 0; i < fields.NumField(); i++ {
		name := strings.ToLower(fields.Field(i).Name)
		assert.NotContains(t, name, "secret",
			"aclTokenRecord must not carry a secret field")
	}
}

func renderRecord(t *testing.T, record aclTokenRecord) string {
	t.Helper()
	encoded, err := json.Marshal(record)
	require.NoError(t, err)
	return string(encoded)
}

func TestTokenRecordFromTokenMatchesListEntry(t *testing.T) {
	// Synthetic: testdata/acl-tokens.json and acl-token-anonymous.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	// the two endpoints return different types for the same token, and the
	// resource maps both through one record, so they must agree
	var single consulapi.ACLToken
	loadFixture(t, "acl-token-anonymous.json", &single)

	var entries []*consulapi.ACLTokenListEntry
	loadFixture(t, "acl-tokens.json", &entries)

	var listed *consulapi.ACLTokenListEntry
	for _, entry := range entries {
		if entry.AccessorID == anonymousTokenAccessorID {
			listed = entry
		}
	}
	require.NotNil(t, listed)

	fromSingle := tokenRecordFromToken(&single)
	fromList := tokenRecordFromListEntry(listed)

	assert.Equal(t, fromList.AccessorID, fromSingle.AccessorID)
	assert.Equal(t, fromList.Description, fromSingle.Description)
	assert.Equal(t, fromList.Local, fromSingle.Local)
	assert.Equal(t, len(fromList.Policies), len(fromSingle.Policies))
	assert.Equal(t, fromList.hasGrants(), fromSingle.hasGrants())
}

func TestTokenRecordFromNil(t *testing.T) {
	// Synthetic: absent token.
	assert.Equal(t, aclTokenRecord{}, tokenRecordFromListEntry(nil))
	assert.Equal(t, aclTokenRecord{}, tokenRecordFromToken(nil))
	assert.False(t, tokenRecordFromToken(nil).hasGrants())
}

func TestHasGrants(t *testing.T) {
	// Synthetic: one grant of each kind; no target showed these.
	assert.False(t, aclTokenRecord{}.hasGrants(), "a token granting nothing authorizes nothing")

	tests := map[string]aclTokenRecord{
		"policy":           {Policies: []*consulapi.ACLLink{{Name: "p"}}},
		"role":             {Roles: []*consulapi.ACLLink{{Name: "r"}}},
		"service identity": {ServiceIdentities: []*consulapi.ACLServiceIdentity{{ServiceName: "web"}}},
		"node identity":    {NodeIdentities: []*consulapi.ACLNodeIdentity{{NodeName: "n"}}},
		"templated policy": {TemplatedPolicies: []*consulapi.ACLTemplatedPolicy{{TemplateName: "builtin/service"}}},
	}
	for name, record := range tests {
		t.Run(name, func(t *testing.T) {
			assert.True(t, record.hasGrants())
		})
	}
}

func TestPolicyListFixture(t *testing.T) {
	// Synthetic: testdata/acl-policies.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	var entries []*consulapi.ACLPolicyListEntry
	loadFixture(t, "acl-policies.json", &entries)
	require.Len(t, entries, 2)

	byName := map[string]*consulapi.ACLPolicyListEntry{}
	for _, entry := range entries {
		byName[entry.Name] = entry
	}

	unrestricted := byName[globalManagementPolicyName]
	require.NotNil(t, unrestricted)
	assert.Equal(t, globalManagementPolicyID, unrestricted.ID)
	assert.True(t, isGlobalManagementPolicy(unrestricted.ID, unrestricted.Name))

	readOnly := byName["builtin/global-read-only"]
	require.NotNil(t, readOnly)
	assert.False(t, isGlobalManagementPolicy(readOnly.ID, readOnly.Name))

	// the list endpoint carries no rules, which is why the schema reads them
	// through a separate call rather than reporting an empty document. This is
	// asserted against the fixture payload, not against the SDK type, because
	// the type having no such field proves nothing about what the agent sent.
	raw, err := os.ReadFile(filepath.Join("testdata", "acl-policies.json"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "\"Rules\"")
}

func TestRoleListFixture(t *testing.T) {
	// Synthetic: testdata/acl-roles.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	var roles []*consulapi.ACLRole
	loadFixture(t, "acl-roles.json", &roles)
	require.Len(t, roles, 1)

	role := roles[0]
	assert.Equal(t, "web-role", role.Name)
	require.Len(t, role.Policies, 1)
	assert.Equal(t, "web-read", role.Policies[0].Name)

	identities := serviceIdentityDicts(role.ServiceIdentities)
	require.Len(t, identities, 1)
	assert.Equal(t, "web", identities[0].(map[string]any)["serviceName"])
}

func TestIdentityDicts(t *testing.T) {
	// Synthetic: identities with and without optional blocks, plus nil entries.
	t.Run("service identities", func(t *testing.T) {
		got := serviceIdentityDicts([]*consulapi.ACLServiceIdentity{
			{ServiceName: "web", Datacenters: []string{"dc1", "dc2"}},
			nil,
			{ServiceName: "db"},
		})
		require.Len(t, got, 2, "nil entries are skipped, not rendered as blanks")
		assert.Equal(t, "web", got[0].(map[string]any)["serviceName"])
		assert.Equal(t, []any{"dc1", "dc2"}, got[0].(map[string]any)["datacenters"])
		// an identity valid everywhere renders an empty list, not null
		assert.Equal(t, []any{}, got[1].(map[string]any)["datacenters"])
	})

	t.Run("node identities", func(t *testing.T) {
		got := nodeIdentityDicts([]*consulapi.ACLNodeIdentity{
			{NodeName: "node-1", Datacenter: "dc1"},
			nil,
		})
		require.Len(t, got, 1)
		assert.Equal(t, "node-1", got[0].(map[string]any)["nodeName"])
		assert.Equal(t, "dc1", got[0].(map[string]any)["datacenter"])
	})

	t.Run("templated policies", func(t *testing.T) {
		got := templatedPolicyDicts([]*consulapi.ACLTemplatedPolicy{
			{
				TemplateName:      "builtin/service",
				TemplateVariables: &consulapi.ACLTemplatedPolicyVariables{Name: "web"},
			},
			// the variables block is optional and must not panic when absent
			{TemplateName: "builtin/dns"},
			nil,
		})
		require.Len(t, got, 2)
		assert.Equal(t, map[string]any{"name": "web"}, got[0].(map[string]any)["templateVariables"])
		assert.Equal(t, map[string]any{}, got[1].(map[string]any)["templateVariables"])
	})

	t.Run("empty input renders an empty list", func(t *testing.T) {
		assert.Equal(t, []any{}, serviceIdentityDicts(nil))
		assert.Equal(t, []any{}, nodeIdentityDicts(nil))
		assert.Equal(t, []any{}, templatedPolicyDicts(nil))
	})
}

func TestNullableTime(t *testing.T) {
	// Synthetic: zero and set timestamps.
	// the zero time must stay null rather than rendering as a date in year one
	assert.Nil(t, nullableTime(time.Time{}))

	moment := time.Date(2026, 8, 19, 13, 4, 0, 0, time.UTC)
	got := nullableTime(moment)
	require.NotNil(t, got)
	assert.Equal(t, moment, *got)
}

func TestAclObjectID(t *testing.T) {
	// Synthetic: links resolved by identifier and links carrying only a name.
	scope := aclScopeKey{partition: "default", namespace: "team-a"}
	assert.Equal(t, "aaaa", aclObjectID("aaaa", scope, "web-read"), "the identifier wins")

	a := aclObjectID("", scope, "web-read")
	b := aclObjectID("", scope, "db-read")
	assert.NotEqual(t, "", a, "a name-only link must not share the empty key")
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, aclObjectID("", aclScopeKey{partition: "default", namespace: "team-b"}, "web-read"),
		"one name in two namespaces is two policies")
}

func TestLookupByScopedName(t *testing.T) {
	// Synthetic: Enterprise namespaces linking a policy in their own namespace
	// and one in the default namespace.
	teamA := aclScopeKey{partition: "default", namespace: "team-a"}
	byName := map[string]string{
		aclNameKey(teamA, "web-read"): "team-a/web-read",
		aclNameKey(aclScopeKey{partition: "default", namespace: "default"}, "shared"): "default/shared",
		aclNameKey(aclScopeKey{}, "ce-policy"):                                        "ce-policy",
	}

	got, ok := lookupByScopedName(byName, teamA, "web-read")
	assert.True(t, ok)
	assert.Equal(t, "team-a/web-read", got)

	got, ok = lookupByScopedName(byName, teamA, "shared")
	assert.True(t, ok, "the default namespace is searched second")
	assert.Equal(t, "default/shared", got)

	_, ok = lookupByScopedName(byName, aclScopeKey{partition: "eu", namespace: "team-a"}, "shared")
	assert.False(t, ok, "another partition's default namespace is not searched")

	got, ok = lookupByScopedName(byName, aclScopeKey{}, "ce-policy")
	assert.True(t, ok, "Community Edition has no scope at all")
	assert.Equal(t, "ce-policy", got)
}

func TestSelectACLObject(t *testing.T) {
	// Synthetic: one name defined in two Enterprise namespaces.
	candidates := []aclNamed[string]{
		{id: "1", name: "web-read", value: "first"},
		{id: "2", name: "web-read", value: "second"},
		{id: "3", name: "db-read", value: "third"},
	}

	got, err := selectACLObject(candidates, "2", "")
	require.NoError(t, err)
	assert.Equal(t, "second", got)

	got, err = selectACLObject(candidates, "", "db-read")
	require.NoError(t, err)
	assert.Equal(t, "third", got)

	_, err = selectACLObject(candidates, "", "web-read")
	assert.ErrorContains(t, err, "several namespaces", "an ambiguous name is refused, not answered with the first")

	_, err = selectACLObject(candidates, "9", "")
	assert.ErrorContains(t, err, "not found")

	_, err = selectACLObject(candidates, "1", "db-read")
	assert.ErrorContains(t, err, "not found", "an id and a name that disagree match nothing")

	_, err = selectACLObject(candidates, "", "missing")
	assert.ErrorContains(t, err, "not found")
}

func TestRolesGrantGlobalManagement(t *testing.T) {
	// Synthetic: a token holding the unrestricted policy only through a role;
	// no target showed this.
	role := func(policies ...*consulapi.ACLLink) *mqlConsulAclRole {
		return &mqlConsulAclRole{mqlConsulAclRoleInternal: mqlConsulAclRoleInternal{cachedPolicyLinks: policies}}
	}
	admin := role(&consulapi.ACLLink{ID: globalManagementPolicyID, Name: globalManagementPolicyName})
	reader := role(&consulapi.ACLLink{ID: "bbbb", Name: "web-read"})

	byID := map[string]*mqlConsulAclRole{"r-admin": admin, "r-reader": reader}
	byName := map[string]*mqlConsulAclRole{
		aclNameKey(aclScopeKey{}, "admins"):  admin,
		aclNameKey(aclScopeKey{}, "readers"): reader,
	}

	assert.True(t, rolesGrantGlobalManagement([]*consulapi.ACLLink{{ID: "r-admin"}}, aclScopeKey{}, byID, byName))
	assert.True(t, rolesGrantGlobalManagement([]*consulapi.ACLLink{{Name: "admins"}}, aclScopeKey{}, byID, byName),
		"a role linked by name only")
	assert.False(t, rolesGrantGlobalManagement([]*consulapi.ACLLink{{ID: "r-reader"}, nil}, aclScopeKey{}, byID, byName))
	assert.False(t, rolesGrantGlobalManagement([]*consulapi.ACLLink{{ID: "r-gone", Name: "gone"}}, aclScopeKey{}, byID, byName),
		"a role missing from the inventory grants nothing readable")
	assert.False(t, rolesGrantGlobalManagement(nil, aclScopeKey{}, byID, byName))
}

func TestTokenRecordAuthMethodKey(t *testing.T) {
	// Synthetic: an Enterprise token minted by an auth method in another
	// namespace than the token.
	assert.Equal(t, "", aclTokenRecord{}.authMethodKey(), "a token created directly has no auth method")

	sameNamespace := aclTokenRecord{AuthMethod: "jwt", Namespace: "team-a", Partition: "default"}
	assert.Equal(t, authMethodID("default", "team-a", "jwt"), sameNamespace.authMethodKey())

	otherNamespace := aclTokenRecord{AuthMethod: "jwt", Namespace: "team-a", Partition: "default", AuthMethodNamespace: "default"}
	assert.Equal(t, authMethodID("default", "default", "jwt"), otherNamespace.authMethodKey())
}

func TestBuildACLReverseIndex(t *testing.T) {
	// Synthetic: tokens linking policies and roles by id and by name, a role
	// linking a policy, a duplicated link, and a link to a deleted policy; no
	// target showed this.
	policy := func(id string) *mqlConsulAclPolicy { return &mqlConsulAclPolicy{__id: id} }
	read, write := policy("p-read"), policy("p-write")
	policyByID := map[string]*mqlConsulAclPolicy{"p-read": read, "p-write": write}
	policyByName := map[string]*mqlConsulAclPolicy{
		aclNameKey(aclScopeKey{}, "read"):  read,
		aclNameKey(aclScopeKey{}, "write"): write,
	}

	ops := &mqlConsulAclRole{__id: "r-ops", mqlConsulAclRoleInternal: mqlConsulAclRoleInternal{
		cachedPolicyLinks: []*consulapi.ACLLink{{Name: "write"}},
	}}
	unused := &mqlConsulAclRole{__id: "r-unused"}
	roleByID := map[string]*mqlConsulAclRole{"r-ops": ops, "r-unused": unused}
	roleByName := map[string]*mqlConsulAclRole{aclNameKey(aclScopeKey{}, "ops"): ops}

	token := func(id string, policies, roles []*consulapi.ACLLink) *mqlConsulAclToken {
		return &mqlConsulAclToken{__id: id, mqlConsulAclTokenInternal: mqlConsulAclTokenInternal{
			cachedPolicyLinks: policies, cachedRoleLinks: roles,
		}}
	}
	t1 := token("t1", []*consulapi.ACLLink{{ID: "p-read"}, {ID: "p-read"}, {ID: "p-gone", Name: "gone"}}, nil)
	t2 := token("t2", []*consulapi.ACLLink{{Name: "read"}}, []*consulapi.ACLLink{{Name: "ops"}})
	t3 := token("t3", nil, []*consulapi.ACLLink{{ID: "r-ops"}, nil})

	idx := buildACLReverseIndex(
		[]*mqlConsulAclToken{t1, t2, t3},
		[]*mqlConsulAclRole{ops, unused},
		policyByID, policyByName, roleByID, roleByName,
	)

	assert.Equal(t, []any{t1, t2}, idx.policyTokens["p-read"], "linked by id and by name, listed once")
	assert.Empty(t, idx.policyTokens["p-write"], "reached only through a role, not directly")
	assert.Equal(t, []any{ops}, idx.policyRoles["p-write"])
	assert.Equal(t, []any{t2, t3}, idx.roleTokens["r-ops"])
	assert.Empty(t, idx.roleTokens["r-unused"], "a role no token uses")
}

func TestMatchLink(t *testing.T) {
	// Synthetic: a link with a stale id but a valid name, and an empty link.
	a := &mqlConsulAclPolicy{__id: "a"}
	byID := map[string]*mqlConsulAclPolicy{"a": a}
	byName := map[string]*mqlConsulAclPolicy{aclNameKey(aclScopeKey{}, "alpha"): a}

	got, ok := matchLink(byID, byName, aclScopeKey{}, &consulapi.ACLLink{ID: "stale", Name: "alpha"})
	assert.True(t, ok)
	assert.Same(t, a, got)
	_, ok = matchLink(byID, byName, aclScopeKey{}, &consulapi.ACLLink{})
	assert.False(t, ok)
	_, ok = matchLink(byID, byName, aclScopeKey{}, nil)
	assert.False(t, ok)
}
