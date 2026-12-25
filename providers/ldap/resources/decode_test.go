// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, s)
	require.NoError(t, err)
	return ts
}

// Measured: Samba 4.19.5 AD DC (Ubuntu 24.04), 2026-12-18, read with
// ldapsearch over LDAPS. carol was locked by four failed binds, dave was
// disabled with samba-tool, svc-sql has a non-expiring password and a PSO
// applied through its group.
func TestDecodeUserActiveDirectory(t *testing.T) {
	now := mustTime(t, "2026-12-18T07:00:00Z")

	carol := decodeUser(ldap.NewEntry("CN=carol,OU=Engineering,DC=corp,DC=example,DC=test", map[string][]string{
		"objectClass":                         {"top", "person", "organizationalPerson", "user"},
		"whenCreated":                         {"20261218062024.0Z"},
		"sAMAccountName":                      {"carol"},
		"userPrincipalName":                   {"carol@corp.example.test"},
		"pwdLastSet":                          {"134420484247011530"},
		"userAccountControl":                  {"512"},
		"accountExpires":                      {"134446404250000000"},
		"lockoutTime":                         {"134420484316352870"},
		"msDS-User-Account-Control-Computed":  {"16"},
		"msDS-UserPasswordExpiryTimeComputed": {"134456772247011530"},
	}), now)
	assert.Equal(t, "carol", carol.UID)
	assert.False(t, *carol.Disabled)
	assert.True(t, *carol.Locked)
	require.NotNil(t, carol.LockedAt)
	assert.Equal(t, mustTime(t, "2026-12-18T06:20:31.635287Z"), *carol.LockedAt)
	require.NotNil(t, carol.PasswordChangedAt)
	assert.Equal(t, mustTime(t, "2026-12-18T06:20:24.701153Z"), *carol.PasswordChangedAt)
	require.NotNil(t, carol.PasswordExpiresAt)
	assert.Equal(t, mustTime(t, "2027-01-29T06:20:24.701153Z"), *carol.PasswordExpiresAt)
	require.NotNil(t, carol.AccountExpiresAt)
	assert.Equal(t, mustTime(t, "2027-01-17T06:20:25Z"), *carol.AccountExpiresAt)
	require.NotNil(t, carol.PasswordNeverExpires)
	assert.False(t, *carol.PasswordNeverExpires)
	require.NotNil(t, carol.CreatedAt)
	assert.Equal(t, mustTime(t, "2026-12-18T06:20:24Z"), *carol.CreatedAt)
	assert.Empty(t, carol.PolicyDN)

	dave := decodeUser(ldap.NewEntry("CN=dave,CN=Users,DC=corp,DC=example,DC=test", map[string][]string{
		"sAMAccountName":                      {"dave"},
		"accountExpires":                      {"9223372036854775807"},
		"pwdLastSet":                          {"134420484248824490"},
		"userAccountControl":                  {"514"},
		"msDS-User-Account-Control-Computed":  {"0"},
		"msDS-UserPasswordExpiryTimeComputed": {"134456772248824490"},
	}), now)
	assert.True(t, *dave.Disabled)
	assert.False(t, *dave.Locked)
	assert.Nil(t, dave.LockedAt)
	assert.Nil(t, dave.AccountExpiresAt, "accountExpires of the maximum int64 means never")

	svc := decodeUser(ldap.NewEntry("CN=svc-sql,CN=Users,DC=corp,DC=example,DC=test", map[string][]string{
		"sAMAccountName":                      {"svc-sql"},
		"pwdLastSet":                          {"134420484250472970"},
		"userAccountControl":                  {"66048"},
		"accountExpires":                      {"0"},
		"msDS-User-Account-Control-Computed":  {"0"},
		"msDS-ResultantPSO":                   {"CN=StrictSvc,CN=Password Settings Container,CN=System,DC=corp,DC=example,DC=test"},
		"msDS-UserPasswordExpiryTimeComputed": {"9223372036854775807"},
	}), now)
	require.NotNil(t, svc.PasswordNeverExpires)
	assert.True(t, *svc.PasswordNeverExpires)
	assert.Nil(t, svc.PasswordExpiresAt)
	assert.Nil(t, svc.AccountExpiresAt, "accountExpires of 0 means never")
	assert.Equal(t, "CN=StrictSvc,CN=Password Settings Container,CN=System,DC=corp,DC=example,DC=test", svc.PolicyDN)

	guest := decodeUser(ldap.NewEntry("CN=Guest,CN=Users,DC=corp,DC=example,DC=test", map[string][]string{
		"sAMAccountName":     {"Guest"},
		"userAccountControl": {"66082"},
		"pwdLastSet":         {"0"},
	}), now)
	assert.True(t, *guest.Disabled)
	require.NotNil(t, guest.PasswordNotRequired)
	assert.True(t, *guest.PasswordNotRequired)
	assert.True(t, *guest.MustChangePassword, "pwdLastSet 0 forces a change")
	assert.Nil(t, guest.PasswordChangedAt)

	admin := decodeUser(ldap.NewEntry("CN=Administrator,CN=Users,DC=corp,DC=example,DC=test", map[string][]string{
		"sAMAccountName":     {"Administrator"},
		"userAccountControl": {"512"},
		"lastLogonTimestamp": {"134420484245292460"},
	}), now)
	require.NotNil(t, admin.LastLoginAt)
	assert.Equal(t, mustTime(t, "2026-12-18T06:20:24.529246Z"), *admin.LastLoginAt)
}

// Synthetic: a server that does not compute msDS-User-Account-Control-Computed
// falls back to lockoutTime; no target showed this.
// https://learn.microsoft.com/en-us/windows/win32/adschema/a-lockouttime
func TestDecodeUserActiveDirectoryLockoutTimeFallback(t *testing.T) {
	u := decodeUser(ldap.NewEntry("CN=x,DC=corp", map[string][]string{
		"userAccountControl": {"512"},
		"lockoutTime":        {"134420484316352870"},
	}), time.Now())
	assert.True(t, *u.Locked)

	u = decodeUser(ldap.NewEntry("CN=x,DC=corp", map[string][]string{
		"userAccountControl": {"512"},
		"lockoutTime":        {"0"},
	}), time.Now())
	assert.False(t, *u.Locked)
}

func TestDecodeUserActiveDirectoryUnreadable(t *testing.T) {
	// Measured: a Samba 4.22 account whose userAccountControl an access control
	// entry denies to the bind DN, 2026-12-22.
	u := decodeUser(ldap.NewEntry("CN=alice,DC=x", map[string][]string{
		"objectClass":    {"top", "person", "organizationalPerson", "user"},
		"sAMAccountName": {"alice"},
		"cn":             {"alice"},
	}), time.Now())
	assert.Nil(t, u.Disabled)
	assert.Nil(t, u.Locked)
	assert.Nil(t, u.MustChangePassword)

	// Measured: a Samba account with a uid of its own signs in as
	// sAMAccountName, 2026-12-22.
	u = decodeUser(ldap.NewEntry("CN=judy,DC=x", map[string][]string{
		"sAMAccountName": {"judy"}, "uid": {"judy.unix"}, "userAccountControl": {"512"},
	}), time.Now())
	assert.Equal(t, "judy", u.UID)
}

// Measured: OpenLDAP slapd 2.6.10 with the ppolicy overlay (Ubuntu 24.04),
// 2026-12-18. bob was locked by an administrator with pwdAccountLockedTime
// 000001010000Z; svc-backup names its own policy.
func TestDecodeUserOpenLDAP(t *testing.T) {
	now := mustTime(t, "2026-12-18T07:00:00Z")

	bob := decodeUser(ldap.NewEntry("uid=bob,ou=people,dc=example,dc=org", map[string][]string{
		"objectClass":          {"inetOrgPerson"},
		"uid":                  {"bob"},
		"cn":                   {"Bob Builder"},
		"mail":                 {"bob@example.org"},
		"pwdChangedTime":       {"20261218061818Z"},
		"createTimestamp":      {"20261218061818Z"},
		"pwdAccountLockedTime": {"000001010000Z"},
	}), now)
	assert.Equal(t, "bob", bob.UID)
	assert.True(t, *bob.Disabled)
	assert.True(t, *bob.Locked)
	assert.Nil(t, bob.LockedAt, "the permanent lock sentinel is not a time")
	assert.Nil(t, bob.PPolicyLockedAt, "the permanent lock does not end with the lockout duration")
	assert.Nil(t, bob.PasswordNeverExpires, "Active Directory only")
	require.NotNil(t, bob.PasswordChangedAt)
	assert.Equal(t, mustTime(t, "2026-12-18T06:18:18Z"), *bob.PasswordChangedAt)
	assert.Nil(t, bob.UIDNumber)

	svc := decodeUser(ldap.NewEntry("uid=svc-backup,ou=people,dc=example,dc=org", map[string][]string{
		"objectClass":       {"inetOrgPerson", "posixAccount"},
		"uid":               {"svc-backup"},
		"uidNumber":         {"0"},
		"gidNumber":         {"0"},
		"homeDirectory":     {"/var/backups"},
		"pwdPolicySubentry": {"cn=service-accounts,ou=policies,dc=example,dc=org"},
	}), now)
	require.NotNil(t, svc.UIDNumber)
	assert.Equal(t, int64(0), *svc.UIDNumber, "uid 0 must read as 0, not null")
	assert.False(t, *svc.Disabled)
	assert.False(t, *svc.Locked)
	assert.Equal(t, "cn=service-accounts,ou=policies,dc=example,dc=org", svc.PolicyDN)
	assert.Nil(t, svc.PasswordChangedAt)
}

// Synthetic: ppolicy temporary lockout, pwdReset and pwdEndTime, from
// https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy-11#section-5.3
// and shadowExpire from RFC 2307; no target showed these.
func TestDecodeUserOpenLDAPSynthetic(t *testing.T) {
	u := decodeUser(ldap.NewEntry("uid=x,dc=example,dc=org", map[string][]string{
		"pwdAccountLockedTime": {"20261218100000Z"},
		"pwdReset":             {"TRUE"},
		"pwdEndTime":           {"20270101000000Z"},
		"pwdLastSuccess":       {"20261217120000Z"},
	}), time.Now())
	assert.True(t, *u.Locked)
	assert.False(t, *u.Disabled, "a timed lock is not an administrative disable")
	require.NotNil(t, u.LockedAt)
	assert.Equal(t, mustTime(t, "2026-12-18T10:00:00Z"), *u.LockedAt)
	require.NotNil(t, u.PPolicyLockedAt, "a timed lock ends with the policy's lockout duration")
	assert.Equal(t, *u.LockedAt, *u.PPolicyLockedAt)
	assert.True(t, *u.MustChangePassword)
	require.NotNil(t, u.AccountExpiresAt)
	assert.Equal(t, mustTime(t, "2027-01-01T00:00:00Z"), *u.AccountExpiresAt)
	require.NotNil(t, u.LastLoginAt)

	u = decodeUser(ldap.NewEntry("uid=x,dc=example,dc=org", map[string][]string{
		"shadowExpire": {"20454"},
	}), time.Now())
	require.NotNil(t, u.AccountExpiresAt)
	assert.Equal(t, mustTime(t, "2026-01-01T00:00:00Z"), *u.AccountExpiresAt)

	u = decodeUser(ldap.NewEntry("uid=x,dc=example,dc=org", map[string][]string{
		"shadowExpire": {"-1"},
	}), time.Now())
	assert.Nil(t, u.AccountExpiresAt)
}

// Measured: 389 Directory Server 2.4.6 (quay.io/389ds/dirsrv), 2026-12-18.
// erin was locked by three failed binds; frank has nsAccountLock TRUE.
func TestDecodeUser389(t *testing.T) {
	now := mustTime(t, "2026-12-18T06:30:00Z")

	erin := decodeUser(ldap.NewEntry("uid=erin,ou=people,dc=example,dc=com", map[string][]string{
		"uid":                 {"erin"},
		"accountUnlockTime":   {"20261218072052Z"},
		"passwordRetryCount":  {"3"},
		"retryCountResetTime": {"20261218063052Z"},
		"createTimestamp":     {"20261218062051Z"},
	}), now)
	assert.True(t, *erin.Locked)
	assert.False(t, *erin.Disabled)

	// After the unlock time the account is no longer locked.
	later := decodeUser(ldap.NewEntry("uid=erin,ou=people,dc=example,dc=com", map[string][]string{
		"accountUnlockTime": {"20261218072052Z"},
	}), mustTime(t, "2026-12-18T08:00:00Z"))
	assert.False(t, *later.Locked)

	frank := decodeUser(ldap.NewEntry("uid=frank,ou=people,dc=example,dc=com", map[string][]string{
		"uid":             {"frank"},
		"nsAccountLock":   {"TRUE"},
		"createTimestamp": {"20261218062051Z"},
	}), now)
	assert.True(t, *frank.Disabled)
	assert.False(t, *frank.Locked)

	gina := decodeUser(ldap.NewEntry("uid=gina,ou=groups,dc=example,dc=com", map[string][]string{
		"pwdpolicysubentry": {`cn=cn\3DnsPwPolicyEntry_subtree\2Cou\3Dgroups\2Cdc\3Dexample\2Cdc\3Dcom,cn=nsPwPolicyContainer,ou=groups,dc=example,dc=com`},
	}), now)
	assert.Equal(t, `cn=cn\3DnsPwPolicyEntry_subtree\2Cou\3Dgroups\2Cdc\3Dexample\2Cdc\3Dcom,cn=nsPwPolicyContainer,ou=groups,dc=example,dc=com`, gina.PolicyDN)
}

// Synthetic: the 389 Directory Server passwordExpirationTime sentinels, from
// https://www.port389.org/docs/389ds/design/password-policy-design.html; no
// target showed these.
func TestDecodeUser389PasswordExpiration(t *testing.T) {
	u := decodeUser(ldap.NewEntry("uid=x", map[string][]string{"passwordExpirationTime": {"19700101000000Z"}}), time.Now())
	assert.True(t, *u.MustChangePassword)
	assert.Nil(t, u.PasswordExpiresAt)

	u = decodeUser(ldap.NewEntry("uid=x", map[string][]string{"passwordExpirationTime": {"20380119031407Z"}}), time.Now())
	assert.False(t, *u.MustChangePassword)
	assert.Nil(t, u.PasswordExpiresAt, "the 2038 sentinel means never")

	u = decodeUser(ldap.NewEntry("uid=x", map[string][]string{"passwordExpirationTime": {"20270316062051Z"}}), time.Now())
	require.NotNil(t, u.PasswordExpiresAt)
	assert.Equal(t, mustTime(t, "2027-03-16T06:20:51Z"), *u.PasswordExpiresAt)

	u = decodeUser(ldap.NewEntry("uid=x", map[string][]string{"accountUnlockTime": {"19700101000000Z"}}), time.Now())
	assert.True(t, *u.Locked, "an unlock time of the epoch never unlocks")
}

// Measured: OpenLDAP slapd 2.6.10 groups, 2026-12-18.
func TestDecodeGroup(t *testing.T) {
	e := ldap.NewEntry("cn=staff,ou=groups,dc=example,dc=org", map[string][]string{
		"objectClass":  {"groupOfUniqueNames"},
		"cn":           {"staff"},
		"uniqueMember": {"uid=bob,ou=people,dc=example,dc=org", "cn=admins,ou=groups,dc=example,dc=org"},
	})
	g := decodeGroup(e, attrs(e, "member"))
	assert.Equal(t, []string{"uid=bob,ou=people,dc=example,dc=org", "cn=admins,ou=groups,dc=example,dc=org"}, g.MemberDNs)

	e = ldap.NewEntry("cn=unix,ou=groups,dc=example,dc=org", map[string][]string{
		"objectClass": {"posixGroup"},
		"cn":          {"unix"},
		"gidNumber":   {"1001"},
		"memberUid":   {"alice", "svc-backup"},
	})
	g = decodeGroup(e, nil)
	assert.Equal(t, []string{"alice", "svc-backup"}, g.MemberUIDs)
	require.NotNil(t, g.GIDNumber)
	assert.Equal(t, int64(1001), *g.GIDNumber)
	assert.Empty(t, g.MemberDNs)
}

// Synthetic: uniqueMember with the optional unique identifier, from
// https://datatracker.ietf.org/doc/html/rfc4517#section-3.3.21; no target
// showed this.
func TestDecodeGroupUniqueMemberUID(t *testing.T) {
	e := ldap.NewEntry("cn=g,dc=x", map[string][]string{
		"uniqueMember": {"uid=a,dc=x#'0101'B"},
	})
	assert.Equal(t, []string{"uid=a,dc=x"}, decodeGroup(e, nil).MemberDNs)
}

// Synthetic: Active Directory ranged retrieval of member, from
// https://learn.microsoft.com/en-us/windows/win32/adsi/attribute-range-retrieval;
// no target showed this (Samba returned every value at once).
func TestRangedAttribute(t *testing.T) {
	first := &ldap.Entry{DN: "CN=big", Attributes: []*ldap.EntryAttribute{
		{Name: "member;range=0-1499", Values: []string{"CN=a", "CN=b"}},
	}}
	values, next, ranged := rangedAttribute(first, "member")
	assert.True(t, ranged)
	assert.Equal(t, []string{"CN=a", "CN=b"}, values)
	assert.Equal(t, 1500, next)

	last := &ldap.Entry{DN: "CN=big", Attributes: []*ldap.EntryAttribute{
		{Name: "member;range=1500-*", Values: []string{"CN=c"}},
	}}
	values, next, ranged = rangedAttribute(last, "member")
	assert.True(t, ranged)
	assert.Equal(t, []string{"CN=c"}, values)
	assert.Equal(t, -1, next)

	plain := ldap.NewEntry("CN=small", map[string][]string{"member": {"CN=a"}})
	values, next, ranged = rangedAttribute(plain, "member")
	assert.False(t, ranged)
	assert.Equal(t, []string{"CN=a"}, values)
	assert.Equal(t, -1, next)
}

// Measured: OpenLDAP slapd 2.6.10 ppolicy entries, 2026-12-18.
func TestDecodePPolicy(t *testing.T) {
	p := decodePPolicy(ldap.NewEntry("cn=default,ou=policies,dc=example,dc=org", map[string][]string{
		"objectClass":             {"pwdPolicy", "device"},
		"cn":                      {"default"},
		"pwdMinLength":            {"8"},
		"pwdMaxAge":               {"7776000"},
		"pwdMinAge":               {"0"},
		"pwdInHistory":            {"5"},
		"pwdCheckQuality":         {"1"},
		"pwdLockout":              {"TRUE"},
		"pwdMaxFailure":           {"5"},
		"pwdLockoutDuration":      {"900"},
		"pwdFailureCountInterval": {"300"},
		"pwdMustChange":           {"TRUE"},
		"pwdAllowUserChange":      {"TRUE"},
		"pwdSafeModify":           {"FALSE"},
		"pwdExpireWarning":        {"604800"},
		"pwdGraceAuthNLimit":      {"2"},
	}))
	assert.Equal(t, PolicyKindPPolicy, p.Kind)
	assert.Equal(t, int64(8), *p.MinLength)
	assert.Equal(t, int64(7776000), *p.MaxAge)
	assert.Equal(t, int64(0), *p.MinAge)
	assert.Equal(t, int64(5), *p.InHistory)
	assert.Equal(t, int64(1), *p.CheckQuality)
	assert.True(t, *p.Lockout)
	assert.Equal(t, int64(5), *p.MaxFailure)
	assert.Equal(t, int64(900), *p.LockoutDuration)
	assert.Equal(t, int64(300), *p.FailureCountInterval)
	assert.True(t, *p.MustChange)
	assert.True(t, *p.AllowUserChange)
	assert.False(t, *p.SafeModify)
	assert.Equal(t, int64(604800), *p.ExpireWarning)
	assert.Equal(t, int64(2), *p.GraceAuthNLimit)
	assert.Nil(t, p.MaxIdle, "absent attributes stay null")
	assert.Nil(t, p.ComplexityEnabled)
	assert.False(t, p.IsDefault)
}

// Measured: 389 Directory Server 2.4.6 global policy (cn=config) after
// `dsconf pwpolicy set`, 2026-12-18.
func TestDecode389Policy(t *testing.T) {
	p := decode389Policy(ldap.NewEntry("cn=config", map[string][]string{
		"passwordMinLength":         {"10"},
		"passwordMaxAge":            {"7776000"},
		"passwordExp":               {"on"},
		"passwordLockout":           {"on"},
		"passwordMaxFailure":        {"3"},
		"passwordStorageScheme":     {"PBKDF2-SHA512"},
		"passwordLockoutDuration":   {"3600"},
		"passwordUnlock":            {"on"},
		"passwordChange":            {"on"},
		"passwordMustChange":        {"on"},
		"passwordInHistory":         {"6"},
		"passwordHistory":           {"off"},
		"passwordCheckSyntax":       {"off"},
		"passwordResetFailureCount": {"600"},
		"passwordWarning":           {"86400"},
		"passwordGraceLimit":        {"0"},
		"passwordMinAge":            {"0"},
	}), "global")
	assert.Equal(t, PolicyKind389, p.Kind)
	assert.Equal(t, int64(0), *p.MinLength, "passwordCheckSyntax off does not enforce passwordMinLength")
	assert.Equal(t, int64(7776000), *p.MaxAge)
	assert.Equal(t, int64(0), *p.InHistory, "passwordHistory off disables the history count")
	assert.True(t, *p.Lockout)
	assert.Equal(t, int64(3), *p.MaxFailure)
	assert.Equal(t, int64(3600), *p.LockoutDuration)
	assert.Equal(t, int64(600), *p.FailureCountInterval)
	assert.True(t, *p.MustChange)
	assert.True(t, *p.AllowUserChange)
	assert.False(t, *p.ComplexityEnabled)
	assert.Equal(t, "PBKDF2-SHA512", p.StorageScheme)

	// Measured: the subtree policy created with `dsconf localpwp`, which
	// only sets passwordMinLength.
	local := decode389Policy(ldap.NewEntry("cn=cn\\3DnsPwPolicyEntry_subtree,cn=nsPwPolicyContainer,ou=groups,dc=example,dc=com", map[string][]string{
		"objectClass":       {"top", "ldapsubentry", "passwordpolicy"},
		"passwordMinLength": {"16"},
	}), "local")
	assert.Equal(t, int64(0), *local.MinLength, "passwordCheckSyntax defaults to off")
	assert.Equal(t, int64(0), *local.MaxAge, "passwordExp defaults to off")
	assert.False(t, *local.Lockout)
	assert.True(t, *local.AllowUserChange, "passwordChange defaults to on")
}

// Synthetic: passwordExp on with passwordUnlock off locks until an
// administrator unlocks, from
// https://www.port389.org/docs/389ds/design/password-policy-design.html; no
// target showed this.
func TestDecode389PolicyNoUnlock(t *testing.T) {
	p := decode389Policy(ldap.NewEntry("cn=config", map[string][]string{
		"passwordLockout":         {"on"},
		"passwordUnlock":          {"off"},
		"passwordLockoutDuration": {"3600"},
		"passwordHistory":         {"on"},
		"passwordInHistory":       {"6"},
	}), "global")
	assert.Equal(t, int64(0), *p.LockoutDuration)
	assert.Equal(t, int64(6), *p.InHistory)
}

// Synthetic: passwordCheckSyntax on enforces passwordMinLength, from
// https://www.port389.org/docs/389ds/design/password-policy-design.html; no
// target showed this.
func TestDecode389PolicySyntaxCheck(t *testing.T) {
	p := decode389Policy(ldap.NewEntry("cn=config", map[string][]string{
		"passwordCheckSyntax": {"on"},
		"passwordMinLength":   {"12"},
	}), "global")
	assert.Equal(t, int64(12), *p.MinLength)
	assert.True(t, *p.ComplexityEnabled)

	p = decode389Policy(ldap.NewEntry("cn=config", map[string][]string{
		"passwordCheckSyntax": {"on"},
	}), "global")
	assert.Nil(t, p.MinLength, "syntax checking on without a minimum length")
}

// Measured: Samba 4.19.5 AD DC domain head and the StrictSvc PSO, 2026-12-18.
func TestDecodeADPolicies(t *testing.T) {
	d := decodeADDomainPolicy(ldap.NewEntry("DC=corp,DC=example,DC=test", map[string][]string{
		"objectClass":              {"top", "domain", "domainDNS"},
		"name":                     {"corp"},
		"lockoutDuration":          {"-18000000000"},
		"lockOutObservationWindow": {"-18000000000"},
		"maxPwdAge":                {"-36288000000000"},
		"minPwdAge":                {"-864000000000"},
		"minPwdLength":             {"7"},
		"pwdProperties":            {"1"},
		"pwdHistoryLength":         {"24"},
		"lockoutThreshold":         {"3"},
	}))
	assert.Equal(t, PolicyKindADDomain, d.Kind)
	assert.Equal(t, "corp.example.test", d.Name)
	assert.True(t, d.IsDefault)
	assert.Equal(t, int64(7), *d.MinLength)
	assert.Equal(t, int64(42*86400), *d.MaxAge)
	assert.Equal(t, int64(86400), *d.MinAge)
	assert.Equal(t, int64(24), *d.InHistory)
	assert.True(t, *d.ComplexityEnabled)
	assert.False(t, *d.ReversibleEncryptionEnabled)
	assert.True(t, *d.Lockout)
	assert.Equal(t, int64(3), *d.MaxFailure)
	assert.Equal(t, int64(1800), *d.LockoutDuration)
	assert.Equal(t, int64(1800), *d.FailureCountInterval)

	pso := decodeADPSO(ldap.NewEntry("CN=StrictSvc,CN=Password Settings Container,CN=System,DC=corp,DC=example,DC=test", map[string][]string{
		"objectClass":                              {"msDS-PasswordSettings"},
		"cn":                                       {"StrictSvc"},
		"msDS-MaximumPasswordAge":                  {"-9223372036854775808"},
		"msDS-MinimumPasswordAge":                  {"-864000000000"},
		"msDS-MinimumPasswordLength":               {"24"},
		"msDS-PasswordHistoryLength":               {"12"},
		"msDS-PasswordComplexityEnabled":           {"TRUE"},
		"msDS-PasswordReversibleEncryptionEnabled": {"FALSE"},
		"msDS-LockoutObservationWindow":            {"-18000000000"},
		"msDS-LockoutDuration":                     {"-18000000000"},
		"msDS-LockoutThreshold":                    {"3"},
		"msDS-PasswordSettingsPrecedence":          {"10"},
	}))
	assert.Equal(t, PolicyKindADPSO, pso.Kind)
	assert.Equal(t, int64(0), *pso.MaxAge, "the minimum int64 means never")
	assert.Equal(t, int64(24), *pso.MinLength)
	assert.Equal(t, int64(10), *pso.Precedence)
	assert.True(t, *pso.ComplexityEnabled)
	assert.False(t, pso.IsDefault)
}

// Synthetic: a domain with lockout off and reversible encryption on, from
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6fe60a9e-0bb3-4c7a-b6fb-9b0cbdd3c2c1;
// no target showed this.
func TestDecodeADDomainPolicySynthetic(t *testing.T) {
	d := decodeADDomainPolicy(ldap.NewEntry("DC=x", map[string][]string{
		"pwdProperties":    {"17"},
		"lockoutThreshold": {"0"},
	}))
	assert.False(t, *d.Lockout)
	assert.True(t, *d.ReversibleEncryptionEnabled)
	assert.True(t, *d.ComplexityEnabled)
	assert.Nil(t, d.MinLength)
}

// Synthetic: object class lists of each policy kind, mixed case as servers
// return them, and an entry that is no policy.
func TestPolicyKind(t *testing.T) {
	assert.Equal(t, PolicyKindPPolicy, policyKind(ldap.NewEntry("cn=a", map[string][]string{"objectClass": {"pwdPolicy", "device"}})))
	assert.Equal(t, PolicyKind389, policyKind(ldap.NewEntry("cn=a", map[string][]string{"objectClass": {"top", "ldapsubentry", "passwordpolicy"}})))
	assert.Equal(t, PolicyKindADPSO, policyKind(ldap.NewEntry("cn=a", map[string][]string{"objectClass": {"msDS-PasswordSettings"}})))
	assert.Equal(t, "", policyKind(ldap.NewEntry("cn=a", map[string][]string{"objectClass": {"person"}})))
}

// openLDAPConfigEntries are the databases of Debian trixie's slapd package
// configuration, as an openLDAPConfigFilter search returns them, plus extra.
func openLDAPConfigEntries(extra ...*ldap.Entry) []*ldap.Entry {
	return append([]*ldap.Entry{
		ldap.NewEntry("olcDatabase={-1}frontend,cn=config", map[string][]string{
			"objectClass": {"olcDatabaseConfig", "olcFrontendConfig"},
		}),
		ldap.NewEntry("olcDatabase={0}config,cn=config", map[string][]string{
			"objectClass": {"olcDatabaseConfig"},
		}),
		ldap.NewEntry("olcDatabase={1}mdb,cn=config", map[string][]string{
			"objectClass": {"olcDatabaseConfig", "olcMdbConfig"},
			"olcSuffix":   {"dc=example,dc=org"},
		}),
	}, extra...)
}

// Measured: OpenLDAP slapd 2.6.10+dfsg-1 (Debian trixie), 2026-12-18, the
// cn=config entries of the cep mondoo-ldap-security test bed read with
// ldapsearch over ldapi:///. With the ppolicy overlay and
// olcPPolicyHashCleartext TRUE, an entry added with a clear-text
// userPassword was stored as {SSHA}...; without the overlay, as written
// (slapcat). Password Modify with no olcPasswordHash stored {SSHA}..., and
// with the argon2 module and olcPasswordHash {ARGON2}, {ARGON2}$argon2id$....
func TestApplyOpenLDAPConfig(t *testing.T) {
	policy := func(dn string) []policyRecord {
		return []policyRecord{{DN: dn, Name: "p", Kind: PolicyKindPPolicy}}
	}

	// The pass state: an overlay that names the default and hashes clear text.
	pass := policy("cn=default,ou=policies,dc=example,dc=org")
	applyOpenLDAPConfig(pass, openLDAPConfigEntries(
		ldap.NewEntry("olcOverlay={0}ppolicy,olcDatabase={1}mdb,cn=config", map[string][]string{
			"objectClass":             {"olcOverlayConfig", "olcPPolicyConfig"},
			"olcPPolicyDefault":       {"cn=default,ou=policies,dc=example,dc=org"},
			"olcPPolicyHashCleartext": {"TRUE"},
		})))
	assert.True(t, pass[0].IsDefault)
	require.NotNil(t, pass[0].ReversibleEncryptionEnabled)
	assert.False(t, *pass[0].ReversibleEncryptionEnabled)
	assert.Equal(t, "SSHA", pass[0].StorageScheme, "slapd hashes with {SSHA} when olcPasswordHash is not set")

	// The fail state: the ppolicy module loaded, no overlay on the database.
	fail := policy("cn=weak,ou=policies,dc=example,dc=org")
	applyOpenLDAPConfig(fail, openLDAPConfigEntries())
	assert.False(t, fail[0].IsDefault)
	require.NotNil(t, fail[0].ReversibleEncryptionEnabled)
	assert.True(t, *fail[0].ReversibleEncryptionEnabled, "no overlay: clear text is stored as written")
	assert.Equal(t, "SSHA", fail[0].StorageScheme)

	// The frontend's olcPasswordHash, set to {ARGON2}.
	argon := policy("cn=default,ou=policies,dc=example,dc=org")
	entries := openLDAPConfigEntries()
	entries[0] = ldap.NewEntry("olcDatabase={-1}frontend,cn=config", map[string][]string{
		"objectClass":     {"olcDatabaseConfig", "olcFrontendConfig"},
		"olcPasswordHash": {"{ARGON2}"},
	})
	applyOpenLDAPConfig(argon, entries)
	assert.Equal(t, "ARGON2", argon[0].StorageScheme)
}

// Synthetic: cases no test bed state showed.
func TestApplyOpenLDAPConfigSynthetic(t *testing.T) {
	// An overlay without olcPPolicyHashCleartext: slapo-ppolicy's default is
	// FALSE, so clear text is stored as written.
	r := []policyRecord{{DN: "cn=default,ou=policies,dc=example,dc=org", Kind: PolicyKindPPolicy}}
	applyOpenLDAPConfig(r, openLDAPConfigEntries(
		ldap.NewEntry("olcOverlay={0}ppolicy,olcDatabase={1}mdb,cn=config", map[string][]string{
			"objectClass": {"olcOverlayConfig", "olcPPolicyConfig"},
		})))
	require.NotNil(t, r[0].ReversibleEncryptionEnabled)
	assert.True(t, *r[0].ReversibleEncryptionEnabled)

	// An overlay on another database does not cover this one.
	r = []policyRecord{{DN: "cn=default,ou=policies,dc=example,dc=org", Kind: PolicyKindPPolicy}}
	applyOpenLDAPConfig(r, openLDAPConfigEntries(
		ldap.NewEntry("olcDatabase={2}mdb,cn=config", map[string][]string{
			"objectClass": {"olcDatabaseConfig", "olcMdbConfig"},
			"olcSuffix":   {"dc=other,dc=org"},
		}),
		ldap.NewEntry("olcOverlay={0}ppolicy,olcDatabase={2}mdb,cn=config", map[string][]string{
			"objectClass":             {"olcOverlayConfig", "olcPPolicyConfig"},
			"olcPPolicyHashCleartext": {"TRUE"},
		})))
	require.NotNil(t, r[0].ReversibleEncryptionEnabled)
	assert.True(t, *r[0].ReversibleEncryptionEnabled)

	// olcPasswordHash on the global entry, where older configurations kept
	// it, and the frontend without one.
	r = []policyRecord{{DN: "cn=default,ou=policies,dc=example,dc=org", Kind: PolicyKindPPolicy}}
	applyOpenLDAPConfig(r, openLDAPConfigEntries(ldap.NewEntry("cn=config", map[string][]string{
		"objectClass":     {"olcGlobal"},
		"olcPasswordHash": {"{SSHA512}"},
	})))
	assert.Equal(t, "SSHA512", r[0].StorageScheme)

	// Several schemes in one olcPasswordHash: the first hashes new passwords.
	r = []policyRecord{{DN: "cn=default,ou=policies,dc=example,dc=org", Kind: PolicyKindPPolicy}}
	applyOpenLDAPConfig(r, openLDAPConfigEntries(ldap.NewEntry("olcDatabase={-1}frontend,cn=config", map[string][]string{
		"objectClass":     {"olcDatabaseConfig", "olcFrontendConfig"},
		"olcPasswordHash": {"{SSHA} {CRYPT}"},
	})))
	assert.Equal(t, "SSHA", r[0].StorageScheme)

	// A policy outside every database the configuration names, a policy of
	// another kind, and an unreadable configuration (no entries) stay unset.
	r = []policyRecord{
		{DN: "cn=default,ou=policies,dc=elsewhere", Kind: PolicyKindPPolicy},
		{DN: "cn=global,cn=config", Kind: PolicyKind389, StorageScheme: "PBKDF2-SHA512"},
	}
	applyOpenLDAPConfig(r, openLDAPConfigEntries())
	assert.Nil(t, r[0].ReversibleEncryptionEnabled)
	assert.Equal(t, "", r[0].StorageScheme)
	assert.Nil(t, r[1].ReversibleEncryptionEnabled)
	assert.Equal(t, "PBKDF2-SHA512", r[1].StorageScheme)

	r = []policyRecord{{DN: "cn=default,ou=policies,dc=example,dc=org", Kind: PolicyKindPPolicy}}
	applyOpenLDAPConfig(r, nil)
	assert.Nil(t, r[0].ReversibleEncryptionEnabled)
	assert.Equal(t, "", r[0].StorageScheme)
	assert.False(t, r[0].IsDefault)
}

// Synthetic: a domain DN and a DN without DC components.
func TestDNSDomainFromDN(t *testing.T) {
	assert.Equal(t, "corp.example.test", dnsDomainFromDN("DC=corp,DC=example,DC=test"))
	assert.Equal(t, "o=example", dnsDomainFromDN("o=example"))
}

// Synthetic: the well-known SID of the Administrators group and a domain
// SID, encoded as MS-DTYP 2.4.2.2 describes; no target exposed raw bytes in
// a test.
func TestParseSID(t *testing.T) {
	got, ok := parseSID([]byte{0x01, 0x02, 0, 0, 0, 0, 0, 0x05, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0})
	require.True(t, ok)
	assert.Equal(t, "S-1-5-32-544", got)

	domainUser := []byte{0x01, 0x05, 0, 0, 0, 0, 0, 0x05,
		0x15, 0, 0, 0, // 21
		0x01, 0, 0, 0, // 1
		0x02, 0, 0, 0, // 2
		0xff, 0xff, 0xff, 0xff, // 4294967295
		0xe9, 0x03, 0, 0} // 1001
	got, ok = parseSID(domainUser)
	require.True(t, ok)
	assert.Equal(t, "S-1-5-21-1-2-4294967295-1001", got)

	_, ok = parseSID(nil)
	assert.False(t, ok)
	_, ok = parseSID(domainUser[:len(domainUser)-1])
	assert.False(t, ok, "truncated")
	_, ok = parseSID([]byte{0x02, 0, 0, 0, 0, 0, 0, 0x05})
	assert.False(t, ok, "unknown revision")
}

// Synthetic: an Active Directory user whose primaryGroupID is 513 (Domain
// Users) and the group carrying that SID; no target showed these attributes
// in a test.
func TestDecodePrimaryGroupSID(t *testing.T) {
	userSID := []byte{0x01, 0x05, 0, 0, 0, 0, 0, 0x05,
		0x15, 0, 0, 0, 0x01, 0, 0, 0, 0x02, 0, 0, 0, 0x03, 0, 0, 0, 0xe9, 0x03, 0, 0}
	e := ldap.NewEntry("CN=carol,DC=x", map[string][]string{
		"userAccountControl": {"512"},
		"primaryGroupID":     {"513"},
	})
	e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "objectSid", ByteValues: [][]byte{userSID}})
	u := decodeUser(e, time.Now())
	assert.Equal(t, "S-1-5-21-1-2-3-513", u.PrimaryGroupSID)

	groupSID := append(append([]byte{}, userSID[:24]...), 0x01, 0x02, 0, 0)
	g := &ldap.Entry{DN: "CN=Domain Users,DC=x", Attributes: []*ldap.EntryAttribute{
		{Name: "objectSid", ByteValues: [][]byte{groupSID}},
	}}
	assert.Equal(t, "S-1-5-21-1-2-3-513", decodeGroup(g, nil).SID)

	// Without objectSid there is no SID to build on.
	u = decodeUser(ldap.NewEntry("CN=dave,DC=x", map[string][]string{
		"userAccountControl": {"512"},
		"primaryGroupID":     {"513"},
	}), time.Now())
	assert.Empty(t, u.PrimaryGroupSID)
}
