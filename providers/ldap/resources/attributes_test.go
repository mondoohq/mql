// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: attribute names from the RFC 4519, Active Directory, Samba,
// Kerberos, FreeIPA, OpenLDAP and 389 Directory Server schemas; no target
// returned most of them to a test bind.
func TestIsSecretAttribute(t *testing.T) {
	// Every entry of the denylist, in the spelling its schema uses.
	for _, name := range []string{
		"userPassword", "USERPASSWORD", "userPassword;binary", "authPassword", "unixUserPassword",
		"userPKCS12", "pwdHistory", "passwordHistory",
		"unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials",
		"msDS-ManagedPassword", "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword",
		"msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
		"msFVE-RecoveryPassword", "msFVE-KeyPackage", "msTPM-OwnerInformation", "msTPM-OwnInformationTemp",
		"trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
		"currentValue", "priorValue", "msPKI-AccountCredentials", "msPKI-DPAPIMasterKeys",
		"msSFU30Password",
		"sambaNTPassword", "sambaLMPassword", "sambaPasswordHistory",
		"krbPrincipalKey", "krbMKey", "krbPwdHistory", "krbExtraData",
		"ipaNTHash", "ipatokenOTPkey", "ipaSecretKey",
		"olcRootPW", "olcSyncrepl", "olcDbIDAssertBind", "olcDbIDAssertPasswd", "olcDbACLBind",
		"olcDbACLPasswd", "olcDbACL-Passwd", "olcDbIDAssert-Passwd",
		"nsslapd-rootpw", "nsSymmetricKey", "nsds5ReplicaCredentials", "nsds5ReplicaBootstrapCredentials",
		"nsMultiplexorCredentials", "nsds5ReplicaBootstrapBindCredentials",
	} {
		assert.True(t, isSecretAttribute(name), name)
	}
	for _, name := range []string{
		"uid", "pwdAttribute", "pwdChangedTime", "passwordStorageScheme", "pwdPolicySubentry",
		"userAccountControl", "pwdLastSet", "msDS-ResultantPSO", "userCertificate;binary",
		"ipaNTSecurityIdentifier", "krbLastPwdChange", "krbPasswordExpiration",
	} {
		assert.False(t, isSecretAttribute(name), name)
	}
}

// Measured: the attribute names an admin bind to OpenLDAP slapd 2.6.10
// reads for uid=alice (`ldapsearch ... '*' '+'`), 2026-12-18. The password
// hash is replaced here by a placeholder.
func TestEntryAttributes(t *testing.T) {
	e := ldap.NewEntry("uid=alice,ou=people,dc=example,dc=org", map[string][]string{
		"objectClass":    {"inetOrgPerson", "posixAccount"},
		"uid":            {"alice"},
		"userPassword":   {"{SSHA}placeholder"},
		"pwdChangedTime": {"20261218061818Z"},
		"memberOf":       {"cn=admins,ou=groups,dc=example,dc=org"},
	})
	got := entryAttributes(e)
	assert.NotContains(t, got, "userPassword")
	assert.Equal(t, []any{"alice"}, got["uid"])
	assert.Equal(t, []any{"inetOrgPerson", "posixAccount"}, got["objectClass"])
	assert.Equal(t, []any{"20261218061818Z"}, got["pwdChangedTime"])
}

// Measured: attribute names and value forms of the OpenLDAP 2.6.13 access log
// after a password change and a compare, 2026-12-22. The hashes are replaced.
func TestEntryAttributesAccessLog(t *testing.T) {
	e := ldap.NewEntry("reqStart=20261223075927.000001Z,cn=log", map[string][]string{
		"reqMod":       {"userPassword:= {SSHA}placeholder", "mail:= bob@example.org"},
		"reqOld":       {"userPassword: {SSHA}placeholder", "pwdChangedTime: 20261223075725Z"},
		"reqAssertion": {"userPassword=placeholder"},
		"reqType":      {"modify"},
	})
	assert.Equal(t, map[string]any{
		"reqMod":       []any{"mail:= bob@example.org"},
		"reqOld":       []any{"pwdChangedTime: 20261223075725Z"},
		"reqAssertion": []any{},
		"reqType":      []any{"modify"},
	}, entryAttributes(e))
}

// Synthetic: a binary objectSid value, from
// https://learn.microsoft.com/en-us/windows/win32/adschema/a-objectsid; no
// target exposed raw bytes in a test.
func TestEntryAttributesBinary(t *testing.T) {
	e := &ldap.Entry{DN: "CN=x", Attributes: []*ldap.EntryAttribute{
		{Name: "objectSid", ByteValues: [][]byte{{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xff, 0xfe}}},
	}}
	got := entryAttributes(e)
	assert.Equal(t, []any{"AQEAAAAAAAX//g=="}, got["objectSid"])
}

func TestParseGeneralizedTime(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		// Measured: OpenLDAP createTimestamp and Samba whenCreated, 2026-12-18.
		{"20261218061818Z", "2026-12-18T06:18:18Z", true},
		{"20261218062024.0Z", "2026-12-18T06:20:24Z", true},
		// Synthetic: forms from RFC 4517 section 3.3.13.
		{"202612180618Z", "2026-12-18T06:18:00Z", true},
		{"2026121806Z", "2026-12-18T06:00:00Z", true},
		{"20261218061818.5Z", "2026-12-18T06:18:18.5Z", true},
		{"20261218081818+0200", "2026-12-18T06:18:18Z", true},
		{"20261218011818-0500", "2026-12-18T06:18:18Z", true},
		{"20261218061818", "", false},
		{"garbage", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := parseGeneralizedTime(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		if c.ok {
			assert.Equal(t, mustTime(t, c.want), got, c.in)
		}
	}
}

func TestFileTimePtr(t *testing.T) {
	// Measured: Samba pwdLastSet of Administrator, 2026-12-18.
	got := fileTimePtr("134420483982013280")
	require.NotNil(t, got)
	assert.Equal(t, mustTime(t, "2026-12-18T06:19:58.201328Z"), *got)

	// Measured: accountExpires of a Samba 4.22 account set to expire in 2999,
	// 2026-12-22. It is past the range of a time.Duration.
	got = fileTimePtr("441166176000000000")
	require.NotNil(t, got)
	assert.Equal(t, mustTime(t, "2999-01-01T00:00:00Z"), *got)

	// Synthetic: the "not set" and "never" sentinels and malformed values.
	assert.Nil(t, fileTimePtr("0"))
	assert.Nil(t, fileTimePtr("9223372036854775807"))
	assert.Nil(t, fileTimePtr(""))
	assert.Nil(t, fileTimePtr("x"))
}

func TestADIntervalSeconds(t *testing.T) {
	// Measured: Samba maxPwdAge and lockoutDuration, 2026-12-18.
	assert.Equal(t, int64(3628800), *adIntervalSeconds("-36288000000000"))
	assert.Equal(t, int64(1800), *adIntervalSeconds("-18000000000"))
	// Synthetic: the "never" sentinel, zero and an empty value.
	assert.Equal(t, int64(0), *adIntervalSeconds("-9223372036854775808"))
	assert.Equal(t, int64(0), *adIntervalSeconds("0"))
	assert.Nil(t, adIntervalSeconds(""))
}

func TestNormalizeDN(t *testing.T) {
	// Synthetic: case and spacing variants of one DN.
	assert.Equal(t, "cn=carol,ou=engineering,dc=corp,dc=example,dc=test",
		normalizeDN("CN=carol,OU=Engineering,DC=corp,DC=example,DC=test"))
	assert.Equal(t, normalizeDN("uid=alice, ou=people, dc=example, dc=org"),
		normalizeDN("UID=Alice,OU=People,DC=Example,DC=Org"))
	// Measured: the 389 Directory Server subtree policy DN, whose RDN value
	// escapes a whole DN.
	assert.Equal(t, normalizeDN(`cn=cn\3DnsPwPolicyEntry_subtree\2Cou\3Dgroups\2Cdc\3Dexample\2Cdc\3Dcom,cn=nsPwPolicyContainer,ou=groups,dc=example,dc=com`),
		normalizeDN(`cn=cn\=nsPwPolicyEntry_subtree\,ou\=groups\,dc\=example\,dc\=com,cn=nsPwPolicyContainer,ou=groups,dc=example,dc=com`))
	// Measured: two entries of an OpenLDAP 2.6.13 directory that differ only in
	// the escaping, and a multi-valued RDN in both orders, 2026-12-22.
	assert.NotEqual(t, normalizeDN(`cn=a\2Cou\3Dpeople,dc=example,dc=org`),
		normalizeDN("cn=a,ou=people,dc=example,dc=org"))
	assert.Equal(t, normalizeDN("cn=Mv+uid=mv,ou=people,dc=example,dc=org"),
		normalizeDN("uid=mv+cn=Mv,ou=people,dc=example,dc=org"))
	// Synthetic: empty and unparseable values.
	assert.Equal(t, "", normalizeDN(""))
	assert.Equal(t, "not a dn", normalizeDN("Not A DN"))
}

func TestDetectProduct(t *testing.T) {
	cases := []struct {
		name  string
		attrs map[string][]string
		want  string
	}{
		// Measured: root DSE of each server, 2026-12-18.
		{"OpenLDAP 2.6.10", map[string][]string{"objectClass": {"top", "OpenLDAProotDSE"}}, ProductOpenLDAP},
		{"389 DS 2.4.6", map[string][]string{"vendorName": {"389 Project"}, "vendorVersion": {"389-Directory/2.4.6 B2024.212.0000"}}, Product389},
		{"Samba 4.19.5", map[string][]string{
			"vendorName":            {"Samba Team (https://www.samba.org)"},
			"supportedCapabilities": {"1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670"},
		}, ProductSambaAD},
		// Synthetic: Windows Server publishes the AD capability and no vendor
		// name, https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3ed61e6c-cfdc-487a-a43e-d3cc68d5b4c9
		{"Windows AD", map[string][]string{"supportedCapabilities": {"1.2.840.113556.1.4.800"}}, ProductActiveDirectory},
		// Synthetic: the Red Hat build of 389 Directory Server.
		{"Red Hat DS", map[string][]string{"vendorName": {"Red Hat, Inc."}, "vendorVersion": {"Red Hat-Directory/12.4"}}, ProductRedHatDS},
		// Synthetic: an unknown vendor, and a root DSE with nothing to go by.
		{"other", map[string][]string{"vendorName": {"Example Corp"}}, "Example Corp"},
		{"nothing", map[string][]string{}, ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, detectProduct(ldap.NewEntry("", c.attrs)), c.name)
	}
	assert.Equal(t, "", detectProduct(nil))
}

func TestUniqueFold(t *testing.T) {
	// Measured: Samba lists 1.2.840.113556.1.4.1413 four times.
	assert.Equal(t, []string{"1.2.840.113556.1.4.1413", "1.2.840.113556.1.4.528"},
		uniqueFold([]string{"1.2.840.113556.1.4.1413", "1.2.840.113556.1.4.1413", "1.2.840.113556.1.4.528", "1.2.840.113556.1.4.1413"}))
}

// Synthetic: LDAP booleans and 389 Directory Server switches, and values
// that are neither.
func TestParseBoolPtr(t *testing.T) {
	assert.True(t, *parseBoolPtr("TRUE"))
	assert.True(t, *parseBoolPtr("on"))
	assert.False(t, *parseBoolPtr("FALSE"))
	assert.False(t, *parseBoolPtr("off"))
	assert.Nil(t, parseBoolPtr(""))
	assert.Nil(t, parseBoolPtr("maybe"))
}

// Synthetic: the trimmed copy drops password material and shares no memory
// with the entry, so the entry can be released.
func TestTrimAttributes(t *testing.T) {
	e := ldap.NewEntry("uid=alice,dc=x", map[string][]string{
		"uid":          {"alice"},
		"userPassword": {"{SSHA}placeholder"},
	})
	trimmed := trimAttributes(e)
	require.Len(t, trimmed, 1)
	assert.Equal(t, "uid", trimmed[0].Name)
	assert.Nil(t, trimmed[0].Values, "only the raw values are kept")

	for _, a := range e.Attributes {
		if a.Name == "uid" {
			a.ByteValues[0][0] = 'X' // the entry's buffer is reused
		}
	}
	assert.Equal(t, map[string]any{"uid": []any{"alice"}}, attributesDict(trimmed))
}

// Synthetic: ancestors of a DN, nearest first, with an escaped comma and a
// value that is not a DN.
func TestAncestorDNs(t *testing.T) {
	assert.Equal(t, []string{"ou=people,dc=example,dc=org", "dc=example,dc=org", "dc=org"},
		ancestorDNs("UID=alice, OU=People, DC=example, DC=org"))
	assert.Equal(t, []string{normalizeDN(`ou=Sales\, EMEA,dc=x`), "dc=x"}, ancestorDNs(`cn=a,ou=Sales\, EMEA,dc=x`))
	assert.Nil(t, ancestorDNs("dc=org"))
	assert.Nil(t, ancestorDNs("not a dn"))
}
