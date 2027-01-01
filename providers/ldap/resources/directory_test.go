// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func testUser(dn, uid, policyDN string) *mqlLdapUser {
	u := &mqlLdapUser{}
	u.Dn = plugin.TValue[string]{Data: dn, State: plugin.StateIsSet}
	u.Uid = plugin.TValue[string]{Data: uid, State: plugin.StateIsSet}
	u.normDN = normalizeDN(dn)
	u.policyDN = normalizeDN(policyDN)
	return u
}

func testGroup(dn string, memberDNs, memberUIDs []string) *mqlLdapGroup {
	g := &mqlLdapGroup{}
	g.GidNumber = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	g.Dn = plugin.TValue[string]{Data: dn, State: plugin.StateIsSet}
	g.normDN = normalizeDN(dn)
	g.memberDNs = memberDNs
	g.memberUIDs = memberUIDs
	return g
}

func testPolicy(dn string, isDefault bool) *mqlLdapPasswordPolicy {
	p := &mqlLdapPasswordPolicy{}
	p.Dn = plugin.TValue[string]{Data: dn, State: plugin.StateIsSet}
	p.IsDefault = plugin.TValue[bool]{Data: isDefault, State: plugin.StateIsSet}
	p.normDN = normalizeDN(dn)
	return p
}

// Measured: the OpenLDAP slapd 2.6.10 test directory, 2026-12-18: admins
// names alice and a deleted entry, staff nests admins with uniqueMember, and
// the posixGroup unix lists uids.
func TestBuildIndex(t *testing.T) {
	alice := testUser("uid=alice,ou=people,dc=example,dc=org", "alice", "")
	bob := testUser("uid=bob,ou=people,dc=example,dc=org", "bob", "")
	svc := testUser("uid=svc-backup,ou=people,dc=example,dc=org", "svc-backup", "cn=service-accounts,ou=policies,dc=example,dc=org")

	admins := testGroup("cn=admins,ou=groups,dc=example,dc=org",
		[]string{"uid=alice,ou=people,dc=example,dc=org", "uid=deleted,ou=people,dc=example,dc=org"}, nil)
	staff := testGroup("cn=staff,ou=groups,dc=example,dc=org",
		[]string{"UID=bob,OU=people,DC=example,DC=org", "cn=admins,ou=groups,dc=example,dc=org"}, nil)
	unix := testGroup("cn=unix,ou=groups,dc=example,dc=org", nil, []string{"alice", "svc-backup", "ghost"})

	idx := buildIndex([]*mqlLdapUser{alice, bob, svc}, []*mqlLdapGroup{admins, staff, unix})

	assert.Equal(t, []*mqlLdapUser{alice}, idx.members[admins.normDN].users)
	assert.Equal(t, []string{"uid=deleted,ou=people,dc=example,dc=org"}, idx.members[admins.normDN].unresolved)

	assert.Equal(t, []*mqlLdapUser{bob}, idx.members[staff.normDN].users, "DNs match regardless of case")
	assert.Equal(t, []*mqlLdapGroup{admins}, idx.members[staff.normDN].groups)
	assert.Empty(t, idx.members[staff.normDN].unresolved)

	assert.Equal(t, []*mqlLdapUser{alice, svc}, idx.members[unix.normDN].users)
	assert.Equal(t, []string{"ghost"}, idx.members[unix.normDN].unresolved)

	assert.Equal(t, []*mqlLdapGroup{admins, unix}, idx.groupsOfUser[alice.normDN])
	assert.Equal(t, []*mqlLdapGroup{staff}, idx.groupsOfUser[bob.normDN])
}

// Synthetic: a user listed both by DN and by memberUid in one group counts
// once; no target showed this.
func TestBuildIndexEdgeCases(t *testing.T) {
	alice := testUser("uid=alice,dc=x", "alice", "")
	both := testGroup("cn=both,dc=x", []string{"uid=alice,dc=x"}, []string{"alice"})

	idx := buildIndex([]*mqlLdapUser{alice}, []*mqlLdapGroup{both})
	require.Len(t, idx.members[both.normDN].users, 1)
	assert.Len(t, idx.groupsOfUser[alice.normDN], 1)
}

// Measured: OpenLDAP 2.6.13, 2026-12-22: a group that names one entry with both
// member and uniqueMember, and a posixGroup that names a user by the second of
// two uid values.
func TestBuildIndexRepeatedMembers(t *testing.T) {
	alice := testUser("uid=alice,dc=x", "alice", "")
	alice.uids = []string{"asmith", "bob"}
	bob := testUser("uid=bob,dc=x", "bob", "")
	ops := testGroup("cn=ops,dc=x", nil, []string{"asmith", "bob"})
	both := testGroup("cn=both,dc=x", []string{"cn=ops,dc=x", "uid=gone,dc=x", "cn=ops,dc=x", "uid=gone,dc=x"}, nil)

	idx := buildIndex([]*mqlLdapUser{alice, bob}, []*mqlLdapGroup{ops, both})
	assert.Equal(t, []*mqlLdapGroup{ops}, idx.members[both.normDN].groups)
	assert.Equal(t, []string{"uid=gone,dc=x"}, idx.members[both.normDN].unresolved)
	// Synthetic: another user's first uid wins over alice's third.
	assert.Equal(t, []*mqlLdapUser{alice, bob}, idx.members[ops.normDN].users)
	assert.Empty(t, idx.members[ops.normDN].unresolved)
}

// Measured: OpenLDAP 2.6.13 with a ppolicy overlay on one of two databases,
// 2026-12-22. Synthetic: the frontend overlay.
func TestPolicyIndexPerDatabase(t *testing.T) {
	overlay := func(db, def string) *ldap.Entry {
		return ldap.NewEntry("olcOverlay={0}ppolicy,"+db, map[string][]string{
			"objectClass": {"olcOverlayConfig", "olcPPolicyConfig"}, "olcPPolicyDefault": {def},
		})
	}
	const db1, frontend = "olcDatabase={2}mdb,cn=config", "olcDatabase={-1}frontend,cn=config"
	config := []*ldap.Entry{
		ldap.NewEntry(frontend, map[string][]string{"objectClass": {"olcDatabaseConfig", "olcFrontendConfig"}}),
		ldap.NewEntry(db1, map[string][]string{"objectClass": {"olcDatabaseConfig"}, "olcSuffix": {"dc=example,dc=org"}}),
		ldap.NewEntry("olcDatabase={3}mdb,cn=config", map[string][]string{"objectClass": {"olcDatabaseConfig"}, "olcSuffix": {"dc=second,dc=net"}}),
		overlay(db1, "cn=default,dc=example,dc=org"),
	}
	def := testPolicy("cn=default,dc=example,dc=org", true)
	site := testPolicy("cn=site,dc=example,dc=org", true)
	pi := newPolicyIndex([]*mqlLdapPasswordPolicy{def, site}, nil, nil)

	pi.defaults = applyOpenLDAPConfig(nil, config)
	p, err := pi.effective("", "uid=alice,ou=people,dc=example,dc=org")
	require.NoError(t, err)
	assert.Same(t, def, p)
	p, err = pi.effective("", "uid=zed,dc=second,dc=net")
	require.NoError(t, err)
	assert.Nil(t, p, "the second database has no ppolicy overlay")

	pi.defaults = applyOpenLDAPConfig(nil, append(config, overlay(frontend, "cn=site,dc=example,dc=org")))
	p, err = pi.effective("", "uid=zed,dc=second,dc=net")
	require.NoError(t, err)
	assert.Same(t, site, p)
}

// Synthetic: POSIX groups matched by gidNumber and Active Directory groups by
// SID, in another letter case than the user's; no target showed these.
func TestPrimaryGroup(t *testing.T) {
	setGID := func(g *mqlLdapGroup, gid int64) *mqlLdapGroup {
		g.GidNumber = plugin.TValue[int64]{Data: gid, State: plugin.StateIsSet}
		return g
	}
	staff := setGID(testGroup("cn=staff,dc=x", nil, nil), 100)
	other := setGID(testGroup("cn=other-staff,dc=x", nil, nil), 100)
	noGID := testGroup("cn=nogid,dc=x", nil, nil)
	domainUsers := testGroup("CN=Domain Users,CN=Users,DC=x", nil, nil)
	domainUsers.sid = "S-1-5-21-1-2-3-513"

	idx := buildIndex(nil, []*mqlLdapGroup{noGID, staff, other, domainUsers})

	posix := testUser("uid=alice,dc=x", "alice", "")
	posix.GidNumber = plugin.TValue[int64]{Data: 100, State: plugin.StateIsSet}
	assert.Same(t, staff, idx.primaryGroup(posix), "the first group with the gidNumber wins")

	posix.GidNumber = plugin.TValue[int64]{Data: 0, State: plugin.StateIsSet}
	assert.Nil(t, idx.primaryGroup(posix), "gidNumber 0 names no group here")

	posix.GidNumber = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	assert.Nil(t, idx.primaryGroup(posix), "no gidNumber")

	ad := testUser("CN=carol,DC=x", "carol", "")
	ad.primaryGroupSID = "s-1-5-21-1-2-3-513"
	assert.Same(t, domainUsers, idx.primaryGroup(ad))
	ad.primaryGroupSID = "S-1-5-21-1-2-3-512"
	assert.Nil(t, idx.primaryGroup(ad), "Domain Admins is not under the base DN")
}

// Synthetic: policy resolution for a named policy, the default, an unreadable
// named policy and an unreadable default; no target showed the refusals.
func TestPolicyIndex(t *testing.T) {
	def := testPolicy("cn=default,ou=policies,dc=example,dc=org", true)
	service := testPolicy("cn=service-accounts,ou=policies,dc=example,dc=org", false)
	pi := newPolicyIndex([]*mqlLdapPasswordPolicy{def, service}, nil, nil)

	p, err := pi.effective("", "")
	require.NoError(t, err)
	assert.Same(t, def, p)
	p, err = pi.effective(normalizeDN("CN=service-accounts,OU=policies,DC=example,DC=org"), "")
	require.NoError(t, err)
	assert.Same(t, service, p)

	_, err = pi.effective(normalizeDN("cn=unreadable,dc=x"), "")
	assert.ErrorIs(t, err, llx.ErrNotFound, "a named policy the credentials cannot read is an error, not null")

	// No default policy exists: null.
	p, err = newPolicyIndex([]*mqlLdapPasswordPolicy{service}, nil, nil).effective("", "")
	require.NoError(t, err)
	assert.Nil(t, p)

	// The configuration backend refused: the reason, not null.
	refused := llx.Forbidden(errors.New("insufficient access"))
	_, err = newPolicyIndex([]*mqlLdapPasswordPolicy{service}, refused, nil).effective("", "")
	assert.ErrorIs(t, err, llx.ErrForbidden)

	// A default found elsewhere wins over a refused configuration backend.
	p, err = newPolicyIndex([]*mqlLdapPasswordPolicy{def}, refused, nil).effective("", "")
	require.NoError(t, err)
	assert.Same(t, def, p)
}

// Synthetic: ppolicy lockout durations from
// https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy-11#section-5.2.10;
// no target showed an elapsed lock.
func TestPPolicyLockActive(t *testing.T) {
	lockedAt := mustTime(t, "2026-12-18T10:00:00Z")
	dur := func(n int64) plugin.TValue[int64] {
		return plugin.TValue[int64]{Data: n, State: plugin.StateIsSet}
	}
	assert.True(t, ppolicyLockActive(lockedAt, dur(1800), lockedAt.Add(10*time.Minute)))
	assert.False(t, ppolicyLockActive(lockedAt, dur(1800), lockedAt.Add(31*time.Minute)), "the lockout duration has passed")
	assert.True(t, ppolicyLockActive(lockedAt, dur(0), lockedAt.Add(24*time.Hour)), "0 locks until an administrator unlocks")
	assert.True(t, ppolicyLockActive(lockedAt, plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}, lockedAt.Add(24*time.Hour)),
		"a policy without pwdLockoutDuration locks until an administrator unlocks")
}

// Synthetic: DN lookups in a cached list, in another letter case and for a
// DN the list does not have.
func TestLookupDN(t *testing.T) {
	alice := testUser("uid=alice,ou=people,dc=example,dc=org", "alice", "")
	bob := testUser("uid=bob,ou=people,dc=example,dc=org", "bob", "")
	norm := func(u *mqlLdapUser) string { return u.normDN }
	var lock sync.Mutex
	var cache map[string]*mqlLdapUser

	got, err := lookupDN(&lock, &cache, "ldap.user", []any{alice, bob}, "UID=Bob, OU=People, DC=example, DC=org", norm)
	require.NoError(t, err)
	assert.Same(t, bob, got)

	_, err = lookupDN(&lock, &cache, "ldap.user", []any{alice, bob}, "uid=carol,ou=people,dc=example,dc=org", norm)
	assert.ErrorContains(t, err, "not found")

	// The map is built once: a later call reads it, not the list.
	got, err = lookupDN(&lock, &cache, "ldap.user", nil, "uid=alice,ou=people,dc=example,dc=org", norm)
	require.NoError(t, err)
	assert.Same(t, alice, got)
}

// Synthetic: users filed under every DN above them, including a DN with an
// escaped comma; no target showed this.
func TestBucketByAncestor(t *testing.T) {
	alice := testUser("uid=alice,ou=people,dc=example,dc=org", "alice", "")
	bob := testUser("uid=bob,ou=admins,ou=people,dc=example,dc=org", "bob", "")
	doe := testUser(`cn=Doe\, John,ou=Sales\, EMEA,dc=example,dc=org`, "doe", "")
	b := bucketByAncestor([]any{alice, bob, doe}, func(u *mqlLdapUser) string { return u.Dn.Data })

	assert.Equal(t, []*mqlLdapUser{alice, bob}, b["ou=people,dc=example,dc=org"])
	assert.Equal(t, []*mqlLdapUser{bob}, b["ou=admins,ou=people,dc=example,dc=org"])
	assert.Equal(t, []*mqlLdapUser{alice, bob, doe}, b["dc=example,dc=org"])
	assert.Equal(t, []*mqlLdapUser{doe}, b[normalizeDN(`ou=Sales\, EMEA,dc=example,dc=org`)])
	assert.Empty(t, b[alice.normDN], "an entry is not below itself")
}

// Synthetic: nested groups with a cycle (admins in staff, staff in admins)
// and a second path to the same group; no target showed the cycle.
func TestTransitiveMembership(t *testing.T) {
	alice := testUser("uid=alice,dc=x", "alice", "")
	bob := testUser("uid=bob,dc=x", "bob", "")
	carol := testUser("uid=carol,dc=x", "carol", "")

	admins := testGroup("cn=admins,dc=x", []string{"uid=alice,dc=x", "cn=staff,dc=x"}, nil)
	staff := testGroup("cn=staff,dc=x", []string{"uid=bob,dc=x", "cn=admins,dc=x"}, nil)
	everyone := testGroup("cn=everyone,dc=x", []string{"cn=staff,dc=x", "cn=admins,dc=x", "uid=carol,dc=x"}, nil)
	lonely := testGroup("cn=lonely,dc=x", nil, nil)

	idx := buildIndex([]*mqlLdapUser{alice, bob, carol}, []*mqlLdapGroup{admins, staff, everyone, lonely})

	assert.Equal(t, []*mqlLdapUser{alice, bob}, idx.allMembersOfGroup(admins.normDN))
	assert.Equal(t, []*mqlLdapUser{bob, alice}, idx.allMembersOfGroup(staff.normDN))
	assert.Equal(t, []*mqlLdapUser{carol, bob, alice}, idx.allMembersOfGroup(everyone.normDN))
	assert.Empty(t, idx.allMembersOfGroup(lonely.normDN))

	assert.Equal(t, []*mqlLdapGroup{admins, staff, everyone}, idx.allGroupsOfUser(alice.normDN))
	assert.Equal(t, []*mqlLdapGroup{everyone}, idx.allGroupsOfUser(carol.normDN))
	assert.Empty(t, idx.allGroupsOfUser(normalizeDN("uid=nobody,dc=x")))
}

// Synthetic: a server with two naming contexts, of which one or both refuse
// the search; no target showed this.
func TestSearchNamingContextsRefused(t *testing.T) {
	refusal := connection.ClassifyError(ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("no")))
	policy := ldap.NewEntry("cn=default,dc=a", nil)

	found, refused, err := searchNamingContexts([]string{"dc=a", "dc=b"}, func(base string) ([]*ldap.Entry, error) {
		if base == "dc=b" {
			return nil, refusal
		}
		return []*ldap.Entry{policy, policy}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []*ldap.Entry{policy}, found, "the readable context is kept, each entry once")
	assert.ErrorIs(t, refused, llx.ErrForbidden)

	found, refused, err = searchNamingContexts([]string{"dc=a"}, func(string) ([]*ldap.Entry, error) { return nil, nil })
	require.NoError(t, err)
	assert.Empty(t, found)
	assert.NoError(t, refused, "a server without policies refused nothing")

	_, _, err = searchNamingContexts([]string{"dc=a"}, func(string) ([]*ldap.Entry, error) { return nil, errors.New("reset") })
	assert.Error(t, err)
}

// Synthetic: a server that refuses the search for policies in all naming
// contexts; no target showed this.
func TestPolicyListRefused(t *testing.T) {
	refusal := llx.Forbidden(errors.New("insufficient access"))
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	root, err := directory(runtime)
	require.NoError(t, err)

	list, err := root.policyList(nil, nil, refusal)
	assert.ErrorIs(t, err, llx.ErrForbidden, "unknown policies are neither null nor an empty list")
	assert.Nil(t, list)

	list, err = root.policyList(nil, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, list, "a server without policies refused nothing")
}

// Synthetic: a server that refuses the search for policies in some naming
// contexts, and the others hold no default; no target showed this.
func TestUserPasswordPolicyRefused(t *testing.T) {
	refusal := llx.Forbidden(errors.New("insufficient access"))
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	root, err := directory(runtime)
	require.NoError(t, err)
	list, err := root.policyList([]policyRecord{{DN: "cn=service-accounts,dc=a", Kind: PolicyKindPPolicy}}, nil, refusal)
	require.NoError(t, err)
	require.Len(t, list, 1, "the readable policy is kept")
	root.PasswordPolicies.Data = list
	root.PasswordPolicies.State |= plugin.StateIsSet

	user := testUser("uid=alice,dc=a", "alice", "")
	user.MqlRuntime = runtime
	_, err = user.passwordPolicy()
	assert.ErrorIs(t, err, llx.ErrForbidden, "the policy is unknown, not none")
}

// Measured: OpenLDAP 2.6.13 answers a bind DN without access to cn=config with
// noSuchObject, so any ppolicy entry can be the default, 2026-12-22.
func TestPolicyListConfigHidden(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	root, err := directory(runtime)
	require.NoError(t, err)
	list, err := root.policyList([]policyRecord{{DN: "cn=default,dc=a", Kind: PolicyKindPPolicy}}, errConfigHidden, nil)
	require.NoError(t, err)
	assert.True(t, list[0].(*mqlLdapPasswordPolicy).IsDefault.IsNull(), "unknown, not false")
	root.PasswordPolicies.Data = list
	root.PasswordPolicies.State |= plugin.StateIsSet

	user := testUser("uid=alice,dc=a", "alice", "")
	user.MqlRuntime = runtime
	_, err = user.passwordPolicy()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

// policyRuntime returns a runtime whose directory holds the given users and
// policies.
func policyRuntime(t *testing.T, records []policyRecord, defaultErr, refused error, users ...*mqlLdapUser) (*plugin.Runtime, []any) {
	t.Helper()
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	root, err := directory(runtime)
	require.NoError(t, err)
	policies, err := root.policyList(records, defaultErr, refused)
	require.NoError(t, err)
	root.PasswordPolicies.Data = policies
	root.PasswordPolicies.State |= plugin.StateIsSet
	for _, u := range users {
		u.MqlRuntime = runtime
		root.Users.Data = append(root.Users.Data, u)
	}
	root.Users.State |= plugin.StateIsSet
	return runtime, policies
}

// Synthetic: an account with a timed lock whose policy is readable, hidden,
// refused and absent; no target showed these.
func TestUserLockedNeedsPolicy(t *testing.T) {
	longAgo := time.Now().Add(-24 * time.Hour)
	halfHour := int64(1800)
	def := policyRecord{DN: "cn=default,dc=a", Kind: PolicyKindPPolicy, IsDefault: true, LockoutDuration: &halfHour}
	other := policyRecord{DN: "cn=service,dc=a", Kind: PolicyKindPPolicy}
	lockedUser := func(policyDN string) *mqlLdapUser {
		u := testUser("uid=alice,dc=a", "alice", "")
		u.ppolicyLockedAt = &longAgo
		u.policyDN = policyDN
		return u
	}

	u := lockedUser("")
	policyRuntime(t, []policyRecord{def}, nil, nil, u)
	locked, err := u.locked()
	require.NoError(t, err)
	assert.False(t, locked, "the lockout duration has passed")

	u = lockedUser("")
	policyRuntime(t, []policyRecord{other}, errConfigHidden, nil, u)
	_, err = u.locked()
	assert.ErrorIs(t, err, llx.ErrForbidden, "whether the lock has ended is unknown, not true")

	u = lockedUser(normalizeDN("cn=hidden,dc=a"))
	policyRuntime(t, []policyRecord{def}, nil, nil, u)
	_, err = u.locked()
	assert.ErrorIs(t, err, llx.ErrNotFound, "the named policy is not readable")

	u = lockedUser("")
	policyRuntime(t, []policyRecord{other}, nil, nil, u)
	locked, err = u.locked()
	require.NoError(t, err)
	assert.True(t, locked, "without a policy the lock has no end")
}

// Synthetic: one user without a policy of their own and one naming a policy,
// on a server that hides or refuses the default; no target showed these.
func TestPasswordPolicyUsersUnknownDefault(t *testing.T) {
	service := policyRecord{DN: "cn=service,dc=a", Kind: PolicyKindPPolicy}
	users := func() []*mqlLdapUser {
		bot := testUser("uid=bot,dc=a", "bot", "")
		bot.policyDN = normalizeDN(service.DN)
		return []*mqlLdapUser{testUser("uid=alice,dc=a", "alice", ""), bot}
	}

	_, policies := policyRuntime(t, []policyRecord{service}, errConfigHidden, nil, users()...)
	_, err := policies[0].(*mqlLdapPasswordPolicy).users()
	assert.ErrorIs(t, err, llx.ErrForbidden, "alice belongs to this policy if it is the default")

	// The configuration is readable and names a default in a naming context
	// that refused the search, so this policy is not the default.
	refusal := llx.Forbidden(errors.New("insufficient access"))
	_, policies = policyRuntime(t, []policyRecord{service}, nil, refusal, users()...)
	got, err := policies[0].(*mqlLdapPasswordPolicy).users()
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "uid=bot,dc=a", got[0].(*mqlLdapUser).Dn.Data)
}
