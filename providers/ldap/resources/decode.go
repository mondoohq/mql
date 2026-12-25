// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/binary"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// userAttributes are the attributes read for ldap.user. Each server ignores
// the names it does not know. The constructed Active Directory attributes
// must be named to be returned.
var userAttributes = []string{
	"objectClass", "uid", "sAMAccountName", "cn", "displayName", "mail", "userPrincipalName",
	"uidNumber", "gidNumber", "homeDirectory", "loginShell",
	"createTimestamp", "modifyTimestamp", "whenCreated", "whenChanged",
	// Active Directory
	"objectSid", "primaryGroupID",
	"userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime", "pwdLastSet",
	"accountExpires", "lastLogonTimestamp", "msDS-UserPasswordExpiryTimeComputed", "msDS-ResultantPSO",
	// ppolicy (OpenLDAP) and shadow
	"pwdChangedTime", "pwdAccountLockedTime", "pwdReset", "pwdPolicySubentry", "pwdLastSuccess",
	"authTimestamp", "pwdEndTime", "shadowExpire",
	// 389 Directory Server
	"nsAccountLock", "accountUnlockTime", "passwordExpirationTime", "pwdUpdateTime", "lastLoginTime",
}

// userAccountControl flags (MS-ADTS 2.2.16).
const (
	uacAccountDisable     = 0x0002
	uacLockout            = 0x0010
	uacPasswdNotRequired  = 0x0020
	uacDontExpirePassword = 0x10000
)

// ppolicyPermanentLock is the pwdAccountLockedTime value that locks an
// account until an administrator unlocks it.
const ppolicyPermanentLock = "000001010000Z"

// ds389Epoch is the 389 Directory Server value for "immediately": a
// passwordExpirationTime that forces a change, or an accountUnlockTime that
// never unlocks on its own.
const ds389Epoch = "19700101000000Z"

// ds389NeverExpires is the passwordExpirationTime 389 Directory Server writes
// when a password does not expire.
const ds389NeverExpires = "20380119031407Z"

type userRecord struct {
	DN  string
	UID string
	// OtherUIDs are the uid values after the first.
	OtherUIDs         []string
	Name              string
	DisplayName       string
	Email             string
	UserPrincipalName string
	ObjectClasses     []string
	UIDNumber         *int64
	GIDNumber         *int64
	HomeDirectory     string
	LoginShell        string
	// Disabled, Locked and MustChangePassword are nil when an Active Directory
	// account's flags are not readable with these credentials.
	Disabled             *bool
	Locked               *bool
	LockedAt             *time.Time
	PasswordChangedAt    *time.Time
	PasswordExpiresAt    *time.Time
	MustChangePassword   *bool
	PasswordNeverExpires *bool
	PasswordNotRequired  *bool
	AccountExpiresAt     *time.Time
	LastLoginAt          *time.Time
	CreatedAt            *time.Time
	ModifiedAt           *time.Time
	// PolicyDN is the explicit policy (pwdPolicySubentry or
	// msDS-ResultantPSO), empty when the default applies.
	PolicyDN string
	// PrimaryGroupSID is the SID of the Active Directory primary group: the
	// domain part of objectSid followed by primaryGroupID.
	PrimaryGroupSID string
	// PPolicyLockedAt is a ppolicy pwdAccountLockedTime other than the
	// permanent lock. The lock ends when the policy's lockout duration has
	// passed, which only the policy can tell.
	PPolicyLockedAt *time.Time
}

func decodeUser(e *ldap.Entry, now time.Time) userRecord {
	u := userRecord{
		DN:                e.DN,
		UID:               firstAttr(e, "sAMAccountName", "uid"),
		Name:              attr(e, "cn"),
		DisplayName:       attr(e, "displayName"),
		Email:             attr(e, "mail"),
		UserPrincipalName: attr(e, "userPrincipalName"),
		ObjectClasses:     attrs(e, "objectClass"),
		UIDNumber:         parseIntPtr(attr(e, "uidNumber")),
		GIDNumber:         parseIntPtr(attr(e, "gidNumber")),
		HomeDirectory:     attr(e, "homeDirectory"),
		LoginShell:        attr(e, "loginShell"),
		CreatedAt:         firstTime(e, "createTimestamp", "whenCreated"),
		ModifiedAt:        firstTime(e, "modifyTimestamp", "whenChanged"),
		PolicyDN:          firstAttr(e, "pwdPolicySubentry", "msDS-ResultantPSO"),
	}

	if uids := attrs(e, "uid"); len(uids) > 1 {
		u.OtherUIDs = uids[1:]
	}

	// Active Directory. An access control entry can hide any attribute from the
	// bind DN, so a flag whose attribute is absent is unknown.
	uac := parseIntPtr(attr(e, "userAccountControl"))
	if uac != nil || attr(e, "sAMAccountName") != "" {
		if rid := attr(e, "primaryGroupID"); rid != "" {
			if sid, ok := parseSID(e.GetEqualFoldRawAttributeValue("objectSid")); ok {
				if i := strings.LastIndexByte(sid, '-'); i > 0 {
					u.PrimaryGroupSID = sid[:i] + "-" + rid
				}
			}
		}
		if uac != nil {
			u.Disabled = boolPtr(*uac&uacAccountDisable != 0)
			u.PasswordNeverExpires = boolPtr(*uac&uacDontExpirePassword != 0)
			u.PasswordNotRequired = boolPtr(*uac&uacPasswdNotRequired != 0)
		}
		if computed := parseIntPtr(attr(e, "msDS-User-Account-Control-Computed")); computed != nil {
			u.Locked = boolPtr(*computed&uacLockout != 0)
		} else if lt := parseIntPtr(attr(e, "lockoutTime")); lt != nil {
			u.Locked = boolPtr(*lt > 0)
		} else if uac != nil {
			// An account that was never locked has no lockoutTime.
			u.Locked = boolPtr(false)
		}
		if u.Locked != nil && *u.Locked {
			u.LockedAt = fileTimePtr(attr(e, "lockoutTime"))
		}
		if pls := attr(e, "pwdLastSet"); pls != "" {
			u.MustChangePassword = boolPtr(pls == "0")
			u.PasswordChangedAt = fileTimePtr(pls)
		}
		u.AccountExpiresAt = fileTimePtr(attr(e, "accountExpires"))
		u.LastLoginAt = fileTimePtr(attr(e, "lastLogonTimestamp"))
		u.PasswordExpiresAt = fileTimePtr(attr(e, "msDS-UserPasswordExpiryTimeComputed"))
		return u
	}

	disabled, isLocked, mustChange := false, false, false

	// ppolicy (OpenLDAP)
	if locked := attr(e, "pwdAccountLockedTime"); locked != "" {
		isLocked = true
		if locked == ppolicyPermanentLock {
			disabled = true
		} else {
			u.LockedAt = generalizedTimePtr(locked)
			u.PPolicyLockedAt = u.LockedAt
		}
	}
	if b := parseBoolPtr(attr(e, "pwdReset")); b != nil && *b {
		mustChange = true
	}

	// 389 Directory Server
	if b := parseBoolPtr(attr(e, "nsAccountLock")); b != nil && *b {
		disabled = true
	}
	if unlock := attr(e, "accountUnlockTime"); unlock != "" {
		if unlock == ds389Epoch {
			isLocked = true
		} else if t, ok := parseGeneralizedTime(unlock); ok && t.After(now) {
			isLocked = true
		}
	}
	switch exp := attr(e, "passwordExpirationTime"); exp {
	case "", ds389NeverExpires:
	case ds389Epoch:
		mustChange = true
	default:
		u.PasswordExpiresAt = generalizedTimePtr(exp)
	}
	u.Disabled, u.Locked, u.MustChangePassword = &disabled, &isLocked, &mustChange

	u.PasswordChangedAt = firstTime(e, "pwdChangedTime", "pwdUpdateTime")
	u.LastLoginAt = firstTime(e, "pwdLastSuccess", "authTimestamp", "lastLoginTime")
	u.AccountExpiresAt = generalizedTimePtr(attr(e, "pwdEndTime"))
	if u.AccountExpiresAt == nil {
		if days := parseIntPtr(attr(e, "shadowExpire")); days != nil && *days > 0 {
			t := time.Unix(*days*86400, 0).UTC()
			u.AccountExpiresAt = &t
		}
	}
	return u
}

func firstTime(e *ldap.Entry, names ...string) *time.Time {
	for _, n := range names {
		if t := generalizedTimePtr(attr(e, n)); t != nil {
			return t
		}
	}
	return nil
}

// groupAttributes are the attributes read for ldap.group.
var groupAttributes = []string{
	"objectClass", "cn", "description", "gidNumber", "objectSid", "member", "uniqueMember", "memberUid",
	"createTimestamp", "whenCreated",
}

const groupFilter = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=groupOfMembers)(objectClass=posixGroup)(objectClass=group))"

type groupRecord struct {
	DN            string
	Name          string
	Description   string
	ObjectClasses []string
	GIDNumber     *int64
	// SID is the Active Directory objectSid in its string form.
	SID       string
	CreatedAt *time.Time
	// MemberDNs are the member and uniqueMember values.
	MemberDNs []string
	// MemberUIDs are the memberUid values of a posixGroup.
	MemberUIDs []string
}

func decodeGroup(e *ldap.Entry, members []string) groupRecord {
	g := groupRecord{
		DN:            e.DN,
		Name:          attr(e, "cn"),
		Description:   attr(e, "description"),
		ObjectClasses: attrs(e, "objectClass"),
		GIDNumber:     parseIntPtr(attr(e, "gidNumber")),
		CreatedAt:     firstTime(e, "createTimestamp", "whenCreated"),
		MemberUIDs:    attrs(e, "memberUid"),
	}
	if sid, ok := parseSID(e.GetEqualFoldRawAttributeValue("objectSid")); ok {
		g.SID = sid
	}
	for _, m := range members {
		g.MemberDNs = append(g.MemberDNs, memberDN(m))
	}
	for _, m := range attrs(e, "uniqueMember") {
		g.MemberDNs = append(g.MemberDNs, memberDN(m))
	}
	return g
}

// rangedAttribute finds an Active Directory ranged attribute such as
// `member;range=0-1499`, which a server returns instead of `member` when the
// attribute has more values than its MaxValRange. It returns the values and
// the next range start, or -1 when the last range (`member;range=1500-*`) or
// a plain attribute was returned.
func rangedAttribute(e *ldap.Entry, name string) (values []string, next int, ranged bool) {
	prefix := strings.ToLower(name) + ";range="
	for _, a := range e.Attributes {
		lname := strings.ToLower(a.Name)
		if !strings.HasPrefix(lname, prefix) {
			continue
		}
		spec := lname[len(prefix):]
		dash := strings.IndexByte(spec, '-')
		if dash < 0 {
			return a.Values, -1, true
		}
		end := spec[dash+1:]
		if end == "*" {
			return a.Values, -1, true
		}
		n := parseIntPtr(end)
		if n == nil {
			return a.Values, -1, true
		}
		return a.Values, int(*n) + 1, true
	}
	return attrs(e, name), -1, false
}

// ouAttributes are the attributes read for ldap.organizationalUnit.
var ouAttributes = []string{"ou", "description", "createTimestamp", "whenCreated"}

// Password policy kinds.
const (
	PolicyKindPPolicy  = "ppolicy"
	PolicyKind389      = "389ds"
	PolicyKindADDomain = "activeDirectoryDomain"
	PolicyKindADPSO    = "activeDirectoryPso"
)

// policyRecord holds a password policy in ppolicy terms. Durations are
// seconds.
type policyRecord struct {
	DN                          string
	Name                        string
	Kind                        string
	IsDefault                   bool
	MinLength                   *int64
	MaxAge                      *int64
	MinAge                      *int64
	InHistory                   *int64
	CheckQuality                *int64
	ComplexityEnabled           *bool
	Lockout                     *bool
	MaxFailure                  *int64
	LockoutDuration             *int64
	FailureCountInterval        *int64
	MustChange                  *bool
	AllowUserChange             *bool
	SafeModify                  *bool
	ExpireWarning               *int64
	GraceAuthNLimit             *int64
	MaxIdle                     *int64
	ReversibleEncryptionEnabled *bool
	StorageScheme               string
	Precedence                  *int64
}

// ppolicyAttributes are read for ppolicy entries (pwdPolicy).
var ppolicyAttributes = []string{
	"objectClass", "cn",
	"pwdMinLength", "pwdMaxAge", "pwdMinAge", "pwdInHistory", "pwdCheckQuality", "pwdLockout",
	"pwdMaxFailure", "pwdLockoutDuration", "pwdFailureCountInterval", "pwdMustChange",
	"pwdAllowUserChange", "pwdSafeModify", "pwdExpireWarning", "pwdGraceAuthNLimit", "pwdMaxIdle",
}

// ds389PolicyAttributes are read for 389 Directory Server policies. They are
// requested apart from the ppolicy names: 389 Directory Server treats names
// such as pwdMinLength as aliases of passwordMinLength and returns a value
// under the first alias the request lists.
var ds389PolicyAttributes = []string{
	"objectClass", "cn",
	"passwordMinLength", "passwordMaxAge", "passwordExp", "passwordMinAge", "passwordInHistory",
	"passwordHistory", "passwordCheckSyntax", "passwordLockout", "passwordMaxFailure",
	"passwordLockoutDuration", "passwordUnlock", "passwordResetFailureCount", "passwordMustChange",
	"passwordChange", "passwordWarning", "passwordGraceLimit", "passwordStorageScheme",
}

// adPSOAttributes are read for Active Directory password settings objects.
var adPSOAttributes = []string{
	"objectClass", "cn",
	"msDS-MinimumPasswordLength", "msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
	"msDS-PasswordHistoryLength", "msDS-PasswordComplexityEnabled",
	"msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutThreshold", "msDS-LockoutDuration",
	"msDS-LockoutObservationWindow", "msDS-PasswordSettingsPrecedence",
}

// adDomainPolicyAttributes are read from the Active Directory domain head.
var adDomainPolicyAttributes = []string{
	"objectClass", "name", "minPwdLength", "maxPwdAge", "minPwdAge", "pwdHistoryLength",
	"pwdProperties", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
}

// pwdProperties flags (MS-ADTS 3.1.1.4.5.27).
const (
	pwdPropComplex        = 0x1
	pwdPropStoreCleartext = 0x10
)

// ppolicyFilter finds ppolicy entries.
const ppolicyFilter = "(objectClass=pwdPolicy)"

// ds389PolicyFilter finds 389 Directory Server local policies, which live in
// LDAP subentries that a search returns only when the filter names
// ldapSubEntry.
const ds389PolicyFilter = "(|(objectClass=passwordPolicy)(&(objectClass=ldapSubEntry)(objectClass=passwordPolicy)))"

// policyKind tells which kind of policy an entry is, or "" for none.
func policyKind(e *ldap.Entry) string {
	oc := attrs(e, "objectClass")
	switch {
	case containsFold(oc, "msDS-PasswordSettings"):
		return PolicyKindADPSO
	case containsFold(oc, "pwdPolicy"):
		return PolicyKindPPolicy
	case containsFold(oc, "passwordPolicy"):
		return PolicyKind389
	}
	return ""
}

func decodePPolicy(e *ldap.Entry) policyRecord {
	return policyRecord{
		DN:                   e.DN,
		Name:                 attr(e, "cn"),
		Kind:                 PolicyKindPPolicy,
		MinLength:            parseIntPtr(attr(e, "pwdMinLength")),
		MaxAge:               parseIntPtr(attr(e, "pwdMaxAge")),
		MinAge:               parseIntPtr(attr(e, "pwdMinAge")),
		InHistory:            parseIntPtr(attr(e, "pwdInHistory")),
		CheckQuality:         parseIntPtr(attr(e, "pwdCheckQuality")),
		Lockout:              parseBoolPtr(attr(e, "pwdLockout")),
		MaxFailure:           parseIntPtr(attr(e, "pwdMaxFailure")),
		LockoutDuration:      parseIntPtr(attr(e, "pwdLockoutDuration")),
		FailureCountInterval: parseIntPtr(attr(e, "pwdFailureCountInterval")),
		MustChange:           parseBoolPtr(attr(e, "pwdMustChange")),
		AllowUserChange:      parseBoolPtr(attr(e, "pwdAllowUserChange")),
		SafeModify:           parseBoolPtr(attr(e, "pwdSafeModify")),
		ExpireWarning:        parseIntPtr(attr(e, "pwdExpireWarning")),
		GraceAuthNLimit:      parseIntPtr(attr(e, "pwdGraceAuthNLimit")),
		MaxIdle:              parseIntPtr(attr(e, "pwdMaxIdle")),
	}
}

// decode389Policy reads a 389 Directory Server policy. The switches
// passwordCheckSyntax, passwordExp, passwordHistory, passwordLockout and
// passwordUnlock gate their numbers and default to off, off, off, off and on:
// a minimum length, age, history or lockout count that is set while its
// switch is off has no effect, so it is reported as 0 (or lockout false).
// passwordMinLength is part of syntax checking and is enforced only with
// passwordCheckSyntax on.
//
// A local policy is read as its entry sets it. The server does not fill an
// unset local value from the global policy, except for the syntax settings
// when nsslapd-pwpolicy-inherit-global is on, which this does not read.
func decode389Policy(e *ldap.Entry, name string) policyRecord {
	on := func(attrName string, dflt bool) bool {
		if b := parseBoolPtr(attr(e, attrName)); b != nil {
			return *b
		}
		return dflt
	}
	p := policyRecord{
		DN:                   e.DN,
		Name:                 name,
		Kind:                 PolicyKind389,
		MinAge:               parseIntPtr(attr(e, "passwordMinAge")),
		ComplexityEnabled:    boolPtr(on("passwordCheckSyntax", false)),
		Lockout:              boolPtr(on("passwordLockout", false)),
		MaxFailure:           parseIntPtr(attr(e, "passwordMaxFailure")),
		FailureCountInterval: parseIntPtr(attr(e, "passwordResetFailureCount")),
		MustChange:           boolPtr(on("passwordMustChange", false)),
		AllowUserChange:      boolPtr(on("passwordChange", true)),
		ExpireWarning:        parseIntPtr(attr(e, "passwordWarning")),
		GraceAuthNLimit:      parseIntPtr(attr(e, "passwordGraceLimit")),
		StorageScheme:        attr(e, "passwordStorageScheme"),
	}
	if on("passwordCheckSyntax", false) {
		p.MinLength = parseIntPtr(attr(e, "passwordMinLength"))
	} else {
		p.MinLength = int64Ptr(0)
	}
	if on("passwordExp", false) {
		p.MaxAge = parseIntPtr(attr(e, "passwordMaxAge"))
	} else {
		p.MaxAge = int64Ptr(0)
	}
	if on("passwordHistory", false) {
		p.InHistory = parseIntPtr(attr(e, "passwordInHistory"))
	} else {
		p.InHistory = int64Ptr(0)
	}
	if on("passwordUnlock", true) {
		p.LockoutDuration = parseIntPtr(attr(e, "passwordLockoutDuration"))
	} else {
		p.LockoutDuration = int64Ptr(0)
	}
	return p
}

func decodeADDomainPolicy(e *ldap.Entry) policyRecord {
	p := policyRecord{
		DN:                   e.DN,
		Name:                 dnsDomainFromDN(e.DN),
		Kind:                 PolicyKindADDomain,
		IsDefault:            true,
		MinLength:            parseIntPtr(attr(e, "minPwdLength")),
		MaxAge:               adIntervalSeconds(attr(e, "maxPwdAge")),
		MinAge:               adIntervalSeconds(attr(e, "minPwdAge")),
		InHistory:            parseIntPtr(attr(e, "pwdHistoryLength")),
		MaxFailure:           parseIntPtr(attr(e, "lockoutThreshold")),
		LockoutDuration:      adIntervalSeconds(attr(e, "lockoutDuration")),
		FailureCountInterval: adIntervalSeconds(attr(e, "lockOutObservationWindow")),
	}
	if p.MaxFailure != nil {
		p.Lockout = boolPtr(*p.MaxFailure > 0)
	}
	if props := parseIntPtr(attr(e, "pwdProperties")); props != nil {
		p.ComplexityEnabled = boolPtr(*props&pwdPropComplex != 0)
		p.ReversibleEncryptionEnabled = boolPtr(*props&pwdPropStoreCleartext != 0)
	}
	return p
}

func decodeADPSO(e *ldap.Entry) policyRecord {
	p := policyRecord{
		DN:                          e.DN,
		Name:                        attr(e, "cn"),
		Kind:                        PolicyKindADPSO,
		MinLength:                   parseIntPtr(attr(e, "msDS-MinimumPasswordLength")),
		MaxAge:                      adIntervalSeconds(attr(e, "msDS-MaximumPasswordAge")),
		MinAge:                      adIntervalSeconds(attr(e, "msDS-MinimumPasswordAge")),
		InHistory:                   parseIntPtr(attr(e, "msDS-PasswordHistoryLength")),
		ComplexityEnabled:           parseBoolPtr(attr(e, "msDS-PasswordComplexityEnabled")),
		ReversibleEncryptionEnabled: parseBoolPtr(attr(e, "msDS-PasswordReversibleEncryptionEnabled")),
		MaxFailure:                  parseIntPtr(attr(e, "msDS-LockoutThreshold")),
		LockoutDuration:             adIntervalSeconds(attr(e, "msDS-LockoutDuration")),
		FailureCountInterval:        adIntervalSeconds(attr(e, "msDS-LockoutObservationWindow")),
		Precedence:                  parseIntPtr(attr(e, "msDS-PasswordSettingsPrecedence")),
	}
	if p.MaxFailure != nil {
		p.Lockout = boolPtr(*p.MaxFailure > 0)
	}
	return p
}

// openLDAPConfigFilter finds the entries of OpenLDAP's configuration backend
// (cn=config) that say how ppolicy policies apply and how passwords are
// stored: the global entry, the databases (the frontend among them) and the
// ppolicy overlays.
const openLDAPConfigFilter = "(|(objectClass=olcGlobal)(objectClass=olcDatabaseConfig)(objectClass=olcPPolicyConfig))"

// openLDAPConfigAttributes are read from those entries.
var openLDAPConfigAttributes = []string{
	"objectClass", "olcSuffix", "olcPasswordHash", "olcPPolicyDefault", "olcPPolicyHashCleartext",
}

// openLDAPDefaultPasswordHash is the scheme slapd hashes new passwords with
// when olcPasswordHash is not set (slapd-config(5)).
const openLDAPDefaultPasswordHash = "SSHA"

// applyOpenLDAPConfig sets what OpenLDAP's configuration backend says about
// the ppolicy policies in records, from the entries of an
// openLDAPConfigFilter search:
//
//   - IsDefault for the policy a ppolicy overlay names in olcPPolicyDefault.
//   - StorageScheme, the scheme slapd hashes new passwords with: the
//     frontend's olcPasswordHash (or the global entry's, where older
//     configurations keep it) without its braces, SSHA when neither sets it.
//   - ReversibleEncryptionEnabled, true unless the ppolicy overlay of the
//     policy's database hashes passwords that clients write in the clear
//     (olcPPolicyHashCleartext TRUE). Without it slapd stores such a password
//     as it was written.
//
// The last two are set only for a ppolicy policy inside a database the
// entries describe, so an unreadable configuration leaves them unset.
//
// The result maps the normalized suffix of every database to the normalized DN
// of its default policy. The DN is empty for a database without a default. An
// overlay on the frontend serves every database that has none of its own.
func applyOpenLDAPConfig(records []policyRecord, config []*ldap.Entry) map[string]string {
	scheme, globalScheme := "", ""
	suffixes := map[string]string{}    // normalized suffix -> database DN
	hashCleartext := map[string]bool{} // database DN -> ppolicy hashes clear text
	defaults := map[string]string{}    // database DN -> default policy DN
	frontend := ""
	hasDatabase := false
	for _, e := range config {
		oc := attrs(e, "objectClass")
		switch {
		case containsFold(oc, "olcPPolicyConfig"):
			def := normalizeDN(attr(e, "olcPPolicyDefault"))
			if def != "" {
				for i := range records {
					if normalizeDN(records[i].DN) == def {
						records[i].IsDefault = true
					}
				}
			}
			if parents := ancestorDNs(e.DN); len(parents) > 0 {
				defaults[parents[0]] = def
				on := parseBoolPtr(attr(e, "olcPPolicyHashCleartext"))
				hashCleartext[parents[0]] = hashCleartext[parents[0]] || (on != nil && *on)
			}
		case containsFold(oc, "olcDatabaseConfig"):
			hasDatabase = true
			if containsFold(oc, "olcFrontendConfig") {
				scheme = attr(e, "olcPasswordHash")
				frontend = normalizeDN(e.DN)
			}
			for _, s := range attrs(e, "olcSuffix") {
				suffixes[normalizeDN(s)] = normalizeDN(e.DN)
			}
		case containsFold(oc, "olcGlobal"):
			globalScheme = attr(e, "olcPasswordHash")
		}
	}
	if !hasDatabase {
		return nil
	}
	defaultBySuffix := make(map[string]string, len(suffixes))
	for suffix, db := range suffixes {
		def, ok := defaults[db]
		if !ok {
			def = defaults[frontend]
		}
		defaultBySuffix[suffix] = def
	}
	if scheme == "" {
		scheme = globalScheme
	}
	// olcPasswordHash may list several schemes ("{SSHA} {CRYPT}"); slapd
	// hashes new passwords with the first.
	if fields := strings.Fields(scheme); len(fields) > 0 {
		scheme = fields[0]
	}
	scheme = strings.Trim(scheme, "{}")
	if scheme == "" {
		scheme = openLDAPDefaultPasswordHash
	}

	for i := range records {
		if records[i].Kind != PolicyKindPPolicy {
			continue
		}
		db, ok := nearestSuffix(suffixes, records[i].DN)
		if !ok {
			continue
		}
		records[i].StorageScheme = scheme
		records[i].ReversibleEncryptionEnabled = boolPtr(!hashCleartext[db])
	}
	return defaultBySuffix
}

// nearestSuffix returns the value of the longest suffix that holds dn.
func nearestSuffix(suffixes map[string]string, dn string) (string, bool) {
	if v, ok := suffixes[normalizeDN(dn)]; ok {
		return v, true
	}
	for _, candidate := range ancestorDNs(dn) {
		if v, ok := suffixes[candidate]; ok {
			return v, true
		}
	}
	return "", false
}

// dnsDomainFromDN turns DC=corp,DC=example,DC=com into corp.example.com.
// A DN with no DC components is returned unchanged.
func dnsDomainFromDN(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return dn
	}
	var parts []string
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "dc") {
				parts = append(parts, a.Value)
			}
		}
	}
	if len(parts) == 0 {
		return dn
	}
	return strings.Join(parts, ".")
}

// parseSID turns a binary security identifier (MS-DTYP 2.4.2.2) into its
// string form, S-1-5-21-....
func parseSID(b []byte) (string, bool) {
	if len(b) < 8 || b[0] != 1 {
		return "", false
	}
	count := int(b[1])
	if len(b) != 8+4*count {
		return "", false
	}
	var authority uint64
	for _, v := range b[2:8] {
		authority = authority<<8 | uint64(v)
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(authority, 10))
	for i := 0; i < count; i++ {
		sub := binary.LittleEndian.Uint32(b[8+4*i:])
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(sub), 10))
	}
	return sb.String(), true
}
