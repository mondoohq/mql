// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/connection"
	"go.mondoo.com/mql/types"
)

const (
	adUserFilter    = "(&(objectCategory=person)(objectClass=user))"
	ldapUserFilter  = "(|(objectClass=person)(objectClass=posixAccount))"
	ouFilter        = "(objectClass=organizationalUnit)"
	adMemberMaxPage = 100
)

// users

type mqlLdapUserInternal struct {
	normDN          string
	policyDN        string
	primaryGroupSID string
	// uids are the uid values after the first.
	uids []string
	// ppolicyLockedAt is a timed ppolicy lock, which ends when the policy's
	// lockout duration has passed.
	ppolicyLockedAt *time.Time
}

func (r *mqlLdap) users() ([]any, error) {
	conn := ldapConn(r.MqlRuntime)
	filter := ldapUserFilter
	if isActiveDirectory(r.product()) {
		filter = adUserFilter
	}
	now := time.Now()
	res := []any{}
	// Each page is decoded as it arrives; the raw entries are not kept.
	err := conn.SearchEach(conn.BaseDN(), ldap.ScopeWholeSubtree, filter, userAttributes, 0, func(e *ldap.Entry) error {
		u := decodeUser(e, now)
		args := map[string]*llx.RawData{
			"__id":                 llx.StringData(normalizeDN(u.DN)),
			"dn":                   llx.StringData(u.DN),
			"uid":                  llx.StringData(u.UID),
			"name":                 llx.StringData(u.Name),
			"displayName":          llx.StringData(u.DisplayName),
			"email":                llx.StringData(u.Email),
			"userPrincipalName":    llx.StringData(u.UserPrincipalName),
			"objectClasses":        llx.ArrayData(stringsToAny(u.ObjectClasses), types.String),
			"uidNumber":            llx.IntDataPtr(u.UIDNumber),
			"gidNumber":            llx.IntDataPtr(u.GIDNumber),
			"homeDirectory":        llx.StringData(u.HomeDirectory),
			"loginShell":           llx.StringData(u.LoginShell),
			"disabled":             llx.BoolDataPtr(u.Disabled),
			"locked":               llx.BoolDataPtr(u.Locked),
			"lockedAt":             llx.TimeDataPtr(u.LockedAt),
			"passwordChangedAt":    llx.TimeDataPtr(u.PasswordChangedAt),
			"passwordExpiresAt":    llx.TimeDataPtr(u.PasswordExpiresAt),
			"mustChangePassword":   llx.BoolDataPtr(u.MustChangePassword),
			"passwordNeverExpires": llx.BoolDataPtr(u.PasswordNeverExpires),
			"passwordNotRequired":  llx.BoolDataPtr(u.PasswordNotRequired),
			"accountExpiresAt":     llx.TimeDataPtr(u.AccountExpiresAt),
			"lastLoginAt":          llx.TimeDataPtr(u.LastLoginAt),
			"createdAt":            llx.TimeDataPtr(u.CreatedAt),
			"modifiedAt":           llx.TimeDataPtr(u.ModifiedAt),
		}
		// A timed ppolicy lock needs the policy, so locked() computes it.
		if u.PPolicyLockedAt != nil {
			delete(args, "locked")
		}
		obj, err := CreateResource(r.MqlRuntime, "ldap.user", args)
		if err != nil {
			return err
		}
		user := obj.(*mqlLdapUser)
		user.normDN = normalizeDN(u.DN)
		user.policyDN = normalizeDN(u.PolicyDN)
		user.uids = u.OtherUIDs
		user.primaryGroupSID = u.PrimaryGroupSID
		user.ppolicyLockedAt = u.PPolicyLockedAt
		res = append(res, user)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (r *mqlLdapUser) id() (string, error) {
	return normalizeDN(r.Dn.Data), nil
}

// dnArg returns the dn argument of an init.
func dnArg(resource string, args map[string]*llx.RawData) (string, error) {
	raw, ok := args["dn"]
	if !ok {
		return "", fmt.Errorf("%s needs a dn", resource)
	}
	dn, ok := raw.Value.(string)
	if !ok || dn == "" {
		return "", fmt.Errorf("%s needs a dn", resource)
	}
	return dn, nil
}

// lookupDN returns the resource whose DN matches from a map that is built
// once, under lock, from the cached list. A miss is a not-found error.
func lookupDN[T plugin.Resource](lock *sync.Mutex, cache *map[string]T, resource string, list []any, dn string, normDN func(T) string) (T, error) {
	lock.Lock()
	if *cache == nil {
		m := make(map[string]T, len(list))
		for _, item := range list {
			if v, ok := item.(T); ok {
				if _, dup := m[normDN(v)]; !dup {
					m[normDN(v)] = v
				}
			}
		}
		*cache = m
	}
	v, ok := (*cache)[normalizeDN(dn)]
	lock.Unlock()
	if !ok {
		var zero T
		return zero, fmt.Errorf("%s with dn %q not found", resource, dn)
	}
	return v, nil
}

func initLdapUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	dn, err := dnArg("ldap.user", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := directory(runtime)
	if err != nil {
		return nil, nil, err
	}
	users := root.GetUsers()
	if users.Error != nil {
		return nil, nil, users.Error
	}
	u, err := lookupDN(&root.lookupLock, &root.usersByDN, "ldap.user", users.Data, dn, func(u *mqlLdapUser) string { return u.normDN })
	if err != nil {
		return nil, nil, err
	}
	return nil, u, nil
}

func (r *mqlLdapUser) locked() (bool, error) {
	// Only a timed ppolicy lock reaches here; every other user has locked
	// set at creation.
	if r.ppolicyLockedAt == nil {
		return false, nil
	}
	pi, err := loadPolicies(r.MqlRuntime)
	if err != nil {
		return true, nil
	}
	p, err := pi.effective(r.policyDN, r.Dn.Data)
	if err != nil || p == nil {
		return true, nil
	}
	return ppolicyLockActive(*r.ppolicyLockedAt, p.LockoutDurationSeconds, time.Now()), nil
}

// ppolicyLockActive reports whether a ppolicy lock recorded at lockedAt is
// still in force. A lockout duration of 0 or none locks until an
// administrator unlocks the account.
func ppolicyLockActive(lockedAt time.Time, duration plugin.TValue[int64], now time.Time) bool {
	if !duration.IsSet() || duration.IsNull() || duration.Data <= 0 {
		return true
	}
	return now.Before(lockedAt.Add(time.Duration(duration.Data) * time.Second))
}

func (r *mqlLdapUser) primaryGroup() (*mqlLdapGroup, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if g := idx.primaryGroup(r); g != nil {
		return g, nil
	}
	r.PrimaryGroup.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlLdapUser) groups() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, g := range idx.groupsOfUser[r.normDN] {
		res = append(res, g)
	}
	return res, nil
}

func (r *mqlLdapUser) allGroups() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, g := range idx.allGroupsOfUser(r.normDN) {
		res = append(res, g)
	}
	return res, nil
}

func (r *mqlLdapUser) passwordPolicy() (*mqlLdapPasswordPolicy, error) {
	pi, err := loadPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := pi.effective(r.policyDN, r.Dn.Data)
	if err != nil {
		optIn := (pi.refused != nil && errors.Is(err, pi.refused)) || errors.Is(err, errConfigHidden)
		if !optIn || plugin.StructuredErrors() {
			return nil, err
		}
		log.Warn().Err(err).Str("user", r.Dn.Data).Msg("ldap> the password policy in effect is unknown")
	}
	if p != nil {
		return p, nil
	}
	r.PasswordPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// groups

type mqlLdapGroupInternal struct {
	normDN     string
	sid        string
	memberDNs  []string
	memberUIDs []string
}

func (r *mqlLdap) groups() ([]any, error) {
	conn := ldapConn(r.MqlRuntime)
	res := []any{}
	// Each page is decoded as it arrives; the raw entries are not kept.
	err := conn.SearchEach(conn.BaseDN(), ldap.ScopeWholeSubtree, groupFilter, groupAttributes, 0, func(e *ldap.Entry) error {
		members, err := memberValues(conn, e)
		if err != nil {
			return err
		}
		g := decodeGroup(e, members)
		obj, err := CreateResource(r.MqlRuntime, "ldap.group", map[string]*llx.RawData{
			"__id":          llx.StringData(normalizeDN(g.DN)),
			"dn":            llx.StringData(g.DN),
			"name":          llx.StringData(g.Name),
			"description":   llx.StringData(g.Description),
			"objectClasses": llx.ArrayData(stringsToAny(g.ObjectClasses), types.String),
			"gidNumber":     llx.IntDataPtr(g.GIDNumber),
			"createdAt":     llx.TimeDataPtr(g.CreatedAt),
		})
		if err != nil {
			return err
		}
		group := obj.(*mqlLdapGroup)
		group.normDN = normalizeDN(g.DN)
		group.sid = g.SID
		group.memberDNs = g.MemberDNs
		group.memberUIDs = g.MemberUIDs
		res = append(res, group)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// memberValues returns the member values of a group entry. Active Directory
// returns a large member attribute in ranges (member;range=0-1499); the
// remaining ranges are read with base searches of the group.
func memberValues(conn *connection.LdapConnection, e *ldap.Entry) ([]string, error) {
	values, next, _ := rangedAttribute(e, "member")
	for i := 0; next >= 0; i++ {
		if i >= adMemberMaxPage {
			return nil, fmt.Errorf("group %s: member ranges did not end after %d requests", e.DN, adMemberMaxPage)
		}
		page, err := conn.Search(e.DN, ldap.ScopeBaseObject, "(objectClass=*)",
			[]string{"member;range=" + strconv.Itoa(next) + "-*"})
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		var more []string
		var ranged bool
		more, next, ranged = rangedAttribute(page[0], "member")
		if !ranged {
			break
		}
		values = append(values, more...)
	}
	return values, nil
}

func (r *mqlLdapGroup) id() (string, error) {
	return normalizeDN(r.Dn.Data), nil
}

func initLdapGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	dn, err := dnArg("ldap.group", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := directory(runtime)
	if err != nil {
		return nil, nil, err
	}
	groups := root.GetGroups()
	if groups.Error != nil {
		return nil, nil, groups.Error
	}
	g, err := lookupDN(&root.lookupLock, &root.groupsByDN, "ldap.group", groups.Data, dn, func(g *mqlLdapGroup) string { return g.normDN })
	if err != nil {
		return nil, nil, err
	}
	return nil, g, nil
}

func (r *mqlLdapGroup) members() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, u := range idx.members[r.normDN].users {
		res = append(res, u)
	}
	return res, nil
}

func (r *mqlLdapGroup) memberGroups() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, g := range idx.members[r.normDN].groups {
		res = append(res, g)
	}
	return res, nil
}

func (r *mqlLdapGroup) allMembers() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, u := range idx.allMembersOfGroup(r.normDN) {
		res = append(res, u)
	}
	return res, nil
}

func (r *mqlLdapGroup) unresolvedMembers() ([]any, error) {
	idx, err := loadIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return stringsToAny(idx.members[r.normDN].unresolved), nil
}

// organizational units

type mqlLdapOrganizationalUnitInternal struct {
	normDN string
	// ancestors are the normalized DNs above the unit, nearest first.
	ancestors []string
}

func (r *mqlLdap) organizationalUnits() ([]any, error) {
	conn := ldapConn(r.MqlRuntime)
	res := []any{}
	err := conn.SearchEach(conn.BaseDN(), ldap.ScopeWholeSubtree, ouFilter, ouAttributes, 0, func(e *ldap.Entry) error {
		obj, err := CreateResource(r.MqlRuntime, "ldap.organizationalUnit", map[string]*llx.RawData{
			"__id":        llx.StringData(normalizeDN(e.DN)),
			"dn":          llx.StringData(e.DN),
			"name":        llx.StringData(attr(e, "ou")),
			"description": llx.StringData(attr(e, "description")),
			"createdAt":   llx.TimeDataPtr(firstTime(e, "createTimestamp", "whenCreated")),
		})
		if err != nil {
			return err
		}
		ou := obj.(*mqlLdapOrganizationalUnit)
		ou.normDN = normalizeDN(e.DN)
		ou.ancestors = ancestorDNs(e.DN)
		res = append(res, ou)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (r *mqlLdapOrganizationalUnit) id() (string, error) {
	return normalizeDN(r.Dn.Data), nil
}

func initLdapOrganizationalUnit(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	dn, err := dnArg("ldap.organizationalUnit", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := directory(runtime)
	if err != nil {
		return nil, nil, err
	}
	ous := root.GetOrganizationalUnits()
	if ous.Error != nil {
		return nil, nil, ous.Error
	}
	ou, err := lookupDN(&root.lookupLock, &root.ousByDN, "ldap.organizationalUnit", ous.Data, dn, func(o *mqlLdapOrganizationalUnit) string { return o.normDN })
	if err != nil {
		return nil, nil, err
	}
	return nil, ou, nil
}

func (r *mqlLdapOrganizationalUnit) parent() (*mqlLdapOrganizationalUnit, error) {
	root, err := directory(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ous := root.GetOrganizationalUnits()
	if ous.Error != nil {
		return nil, ous.Error
	}
	for _, dn := range r.ancestors {
		if p, err := lookupDN(&root.lookupLock, &root.ousByDN, "ldap.organizationalUnit", ous.Data, dn,
			func(o *mqlLdapOrganizationalUnit) string { return o.normDN }); err == nil {
			return p, nil
		}
	}
	r.Parent.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlLdapOrganizationalUnit) users() ([]any, error) {
	root, err := directory(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users := root.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	root.lookupLock.Lock()
	if root.usersBelow == nil {
		root.usersBelow = bucketByAncestor(users.Data, func(u *mqlLdapUser) string { return u.Dn.Data })
	}
	below := root.usersBelow[r.normDN]
	root.lookupLock.Unlock()
	res := make([]any, 0, len(below))
	for _, u := range below {
		res = append(res, u)
	}
	return res, nil
}

func (r *mqlLdapOrganizationalUnit) groups() ([]any, error) {
	root, err := directory(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := root.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	root.lookupLock.Lock()
	if root.groupsBelow == nil {
		root.groupsBelow = bucketByAncestor(groups.Data, func(g *mqlLdapGroup) string { return g.Dn.Data })
	}
	below := root.groupsBelow[r.normDN]
	root.lookupLock.Unlock()
	res := make([]any, 0, len(below))
	for _, g := range below {
		res = append(res, g)
	}
	return res, nil
}

// bucketByAncestor files each resource under every DN above it, so the
// entries below a unit are one map read. The list order is kept.
func bucketByAncestor[T plugin.Resource](list []any, dn func(T) string) map[string][]T {
	res := map[string][]T{}
	for _, item := range list {
		v, ok := item.(T)
		if !ok {
			continue
		}
		for _, a := range ancestorDNs(dn(v)) {
			res[a] = append(res[a], v)
		}
	}
	return res
}

// password policies

type mqlLdapPasswordPolicyInternal struct {
	normDN string
}

func (r *mqlLdap) passwordPolicies() ([]any, error) {
	conn := ldapConn(r.MqlRuntime)
	records, defaults, defaultErr, refused, err := readPolicies(conn, r.product())
	if err != nil {
		return nil, err
	}
	r.policyDefaults = defaults
	return r.policyList(records, defaultErr, refused)
}

// policyList builds the list from what readPolicies found, and keeps why the
// default policy may be unknown for the users it applies to.
func (r *mqlLdap) policyList(records []policyRecord, defaultErr, refused error) ([]any, error) {
	r.policyDefaultErr = defaultErr
	r.policyRefused = refused
	if len(records) == 0 && refused != nil {
		return refusedPolicies(refused, &r.PasswordPolicies)
	}
	res := make([]any, 0, len(records))
	for _, p := range records {
		isDefault := &p.IsDefault
		if defaultErr != nil && !p.IsDefault && p.Kind == PolicyKindPPolicy {
			// Any ppolicy entry can be the default the configuration names.
			isDefault = nil
		}
		obj, err := CreateResource(r.MqlRuntime, "ldap.passwordPolicy", map[string]*llx.RawData{
			"__id":                           llx.StringData(normalizeDN(p.DN)),
			"dn":                             llx.StringData(p.DN),
			"name":                           llx.StringData(p.Name),
			"kind":                           llx.StringData(p.Kind),
			"isDefault":                      llx.BoolDataPtr(isDefault),
			"minLength":                      llx.IntDataPtr(p.MinLength),
			"maxAgeSeconds":                  llx.IntDataPtr(p.MaxAge),
			"minAgeSeconds":                  llx.IntDataPtr(p.MinAge),
			"historyLength":                  llx.IntDataPtr(p.InHistory),
			"checkQuality":                   llx.IntDataPtr(p.CheckQuality),
			"complexityEnabled":              llx.BoolDataPtr(p.ComplexityEnabled),
			"lockoutEnabled":                 llx.BoolDataPtr(p.Lockout),
			"maxFailedAttempts":              llx.IntDataPtr(p.MaxFailure),
			"lockoutDurationSeconds":         llx.IntDataPtr(p.LockoutDuration),
			"failureCountIntervalSeconds":    llx.IntDataPtr(p.FailureCountInterval),
			"mustChangeAfterReset":           llx.BoolDataPtr(p.MustChange),
			"allowUserChange":                llx.BoolDataPtr(p.AllowUserChange),
			"requireCurrentPasswordOnChange": llx.BoolDataPtr(p.SafeModify),
			"expireWarningSeconds":           llx.IntDataPtr(p.ExpireWarning),
			"graceAuthNLimit":                llx.IntDataPtr(p.GraceAuthNLimit),
			"maxIdleSeconds":                 llx.IntDataPtr(p.MaxIdle),
			"reversibleEncryptionEnabled":    llx.BoolDataPtr(p.ReversibleEncryptionEnabled),
			"storageScheme":                  llx.StringData(p.StorageScheme),
			"precedence":                     llx.IntDataPtr(p.Precedence),
		})
		if err != nil {
			return nil, err
		}
		policy := obj.(*mqlLdapPasswordPolicy)
		policy.normDN = normalizeDN(p.DN)
		res = append(res, policy)
	}
	return res, nil
}

// refusedPolicies is the answer when a refused search left no policy to report.
// An empty list would claim that the server has none, so the list is null, or
// the refusal when structured errors are on.
func refusedPolicies(refused error, field *plugin.TValue[[]any]) ([]any, error) {
	if plugin.StructuredErrors() {
		return nil, refused
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// errConfigHidden is why the default policy is unknown on an OpenLDAP server
// that names a configuration backend and then says it does not exist, which is
// how slapd answers a bind DN without the disclose right.
var errConfigHidden = llx.Forbidden(errors.New("the OpenLDAP configuration backend, which names the default password policy, is not readable with these credentials"))

// readPolicies reads every password policy the credentials can see. A
// refused read of the Active Directory policies fails the list. On other
// servers refused is why a naming context could not be searched, and the
// policies of the others are returned. The default policy is marked
// from the configuration backend, which most bind DNs may not read: a refused
// read there returns the policies with defaultErr, the reason the default is
// unknown. defaults is the default policy per database suffix, on servers that
// keep one for each database.
func readPolicies(conn *connection.LdapConnection, product string) (records []policyRecord, defaults map[string]string, defaultErr, refused, err error) {
	root := conn.RootDSE()

	if isActiveDirectory(product) {
		domain := attr(root, "defaultNamingContext")
		if domain == "" {
			domain = conn.BaseDN()
		}
		// The domain head carries the default policy. Any authenticated
		// account may read it, so a refusal is an error.
		heads, err := conn.SearchOptional(domain, ldap.ScopeBaseObject, "(objectClass=domainDNS)", adDomainPolicyAttributes)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		for _, e := range heads {
			records = append(records, decodeADDomainPolicy(e))
		}
		psos, err := conn.Search(domain, ldap.ScopeWholeSubtree, "(objectClass=msDS-PasswordSettings)", adPSOAttributes)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		for _, e := range psos {
			records = append(records, decodeADPSO(e))
		}
		return records, nil, nil, nil, nil
	}

	filter, attributes := ppolicyFilter, ppolicyAttributes
	if is389(product) {
		filter, attributes = ds389PolicyFilter, ds389PolicyAttributes
	}
	bases := attrs(root, "namingContexts")
	if len(bases) == 0 {
		bases = []string{conn.BaseDN()}
	}
	entries, refused, err := searchNamingContexts(bases, func(base string) ([]*ldap.Entry, error) {
		return conn.SearchOptional(base, ldap.ScopeWholeSubtree, filter, attributes)
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for _, e := range entries {
		switch policyKind(e) {
		case PolicyKindPPolicy:
			records = append(records, decodePPolicy(e))
		case PolicyKind389:
			records = append(records, decode389Policy(e, attr(e, "cn")))
		}
	}

	// The ppolicy default (olcPPolicyDefault) and how passwords are stored
	// live in the configuration backend, which most bind DNs cannot read.
	if configContext := attr(root, "configContext"); configContext != "" {
		config, err := conn.SearchOptional(configContext, ldap.ScopeWholeSubtree, openLDAPConfigFilter, openLDAPConfigAttributes)
		switch {
		case err != nil && connection.IsRefusal(err):
			defaultErr = err
		case err != nil:
			return nil, nil, nil, nil, err
		}
		if defaultErr == nil && len(config) == 0 && len(records) > 0 {
			defaultErr = errConfigHidden
		}
		defaults = applyOpenLDAPConfig(records, config)
	}

	// The 389 Directory Server global policy is the cn=config entry itself.
	if is389(product) {
		global, err := conn.SearchOptional("cn=config", ldap.ScopeBaseObject, "(objectClass=*)", ds389PolicyAttributes)
		switch {
		case err != nil && connection.IsRefusal(err):
			defaultErr = err
		case err != nil:
			return nil, nil, nil, nil, err
		}
		for _, e := range global {
			p := decode389Policy(e, "global")
			p.IsDefault = true
			records = append(records, p)
		}
	}
	if len(records) == 0 {
		log.Debug().Msg("no readable password policy")
	}
	return records, defaults, defaultErr, refused, nil
}

// searchNamingContexts runs search on every naming context and returns each
// entry once. One refused context is a partial result (ADR 046 section 8): the
// entries of the others are kept, and refused is the reason.
func searchNamingContexts(bases []string, search func(base string) ([]*ldap.Entry, error)) (entries []*ldap.Entry, refused, err error) {
	seen := map[string]struct{}{}
	for _, base := range bases {
		if base == "" {
			continue
		}
		found, err := search(base)
		if err != nil {
			if connection.IsRefusal(err) {
				log.Warn().Err(err).Str("base", base).Msg("ldap> password policies of a naming context are not readable")
				refused = err
				continue
			}
			return nil, nil, err
		}
		for _, e := range found {
			key := normalizeDN(e.DN)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			entries = append(entries, e)
		}
	}
	return entries, refused, nil
}

func (r *mqlLdapPasswordPolicy) id() (string, error) {
	return normalizeDN(r.Dn.Data), nil
}

func initLdapPasswordPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	dn, err := dnArg("ldap.passwordPolicy", args)
	if err != nil {
		return nil, nil, err
	}
	pi, err := loadPolicies(runtime)
	if err != nil {
		return nil, nil, err
	}
	p, ok := pi.byDN[normalizeDN(dn)]
	if !ok {
		return nil, nil, fmt.Errorf("ldap.passwordPolicy with dn %q not found", dn)
	}
	return nil, p, nil
}

func (r *mqlLdapPasswordPolicy) users() ([]any, error) {
	pi, err := loadPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	root, err := directory(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users := root.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	res := []any{}
	for _, u := range users.Data {
		user := u.(*mqlLdapUser)
		// A user whose policy cannot be resolved is in effect for no policy
		// this list knows.
		if p, err := pi.effective(user.policyDN, user.Dn.Data); err == nil && p == r {
			res = append(res, user)
		}
	}
	return res, nil
}

// policyIndex resolves the password policy in effect for a user.
type policyIndex struct {
	byDN map[string]*mqlLdapPasswordPolicy
	def  *mqlLdapPasswordPolicy
	// defaults is the default policy DN per database suffix. It is nil on a
	// server with one default for every user.
	defaults map[string]string
	// defaultErr says why the default policy is unknown.
	defaultErr error
	// refused is why a naming context could not be searched. It may hold the
	// default policy.
	refused error
}

func newPolicyIndex(policies []*mqlLdapPasswordPolicy, defaultErr, refused error) *policyIndex {
	pi := &policyIndex{byDN: map[string]*mqlLdapPasswordPolicy{}, defaultErr: defaultErr, refused: refused}
	for _, p := range policies {
		pi.byDN[p.normDN] = p
		if p.IsDefault.Data && pi.def == nil {
			pi.def = p
		}
	}
	return pi
}

// effective returns the policy named by policyDN, or when policyDN is empty the
// default policy for userDN. It returns nil without an error when no default policy
// exists, and a not-found error when the named policy is not readable.
func (pi *policyIndex) effective(policyDN, userDN string) (*mqlLdapPasswordPolicy, error) {
	if policyDN != "" {
		if p, ok := pi.byDN[policyDN]; ok {
			return p, nil
		}
		return nil, llx.NotFound(fmt.Errorf("password policy %q is not readable with these credentials", policyDN))
	}
	if pi.def == nil && pi.defaultErr != nil {
		return nil, pi.defaultErr
	}
	if pi.def == nil && pi.refused != nil {
		return nil, pi.refused
	}
	if len(pi.defaults) > 1 {
		def, _ := nearestSuffix(pi.defaults, userDN)
		return pi.byDN[def], nil
	}
	return pi.def, nil
}

// loadPolicies builds the policy index once from the cached policies. A
// refused read of the policies is returned as the error.
func loadPolicies(runtime *plugin.Runtime) (*policyIndex, error) {
	root, err := directory(runtime)
	if err != nil {
		return nil, err
	}
	policies := root.GetPasswordPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	root.policyLock.Lock()
	defer root.policyLock.Unlock()
	if root.policies == nil {
		list := make([]*mqlLdapPasswordPolicy, 0, len(policies.Data))
		for _, p := range policies.Data {
			list = append(list, p.(*mqlLdapPasswordPolicy))
		}
		root.policies = newPolicyIndex(list, root.policyDefaultErr, root.policyRefused)
		root.policies.defaults = root.policyDefaults
	}
	return root.policies, nil
}

// the index that resolves references between users, groups and policies

type groupMembers struct {
	users      []*mqlLdapUser
	groups     []*mqlLdapGroup
	unresolved []string
}

type directoryIndex struct {
	members map[string]*groupMembers
	// parentGroups lists, per group, the groups that name it as a member.
	parentGroups map[string][]*mqlLdapGroup
	groupsOfUser map[string][]*mqlLdapGroup
	groupsByGID  map[int64]*mqlLdapGroup
	groupsBySID  map[string]*mqlLdapGroup
}

// primaryGroup resolves a user's primary group: by SID on Active Directory,
// otherwise by gidNumber.
func (idx *directoryIndex) primaryGroup(u *mqlLdapUser) *mqlLdapGroup {
	if u.primaryGroupSID != "" {
		return idx.groupsBySID[strings.ToUpper(u.primaryGroupSID)]
	}
	if u.GidNumber.IsSet() && !u.GidNumber.IsNull() {
		return idx.groupsByGID[u.GidNumber.Data]
	}
	return nil
}

// loadIndex builds the index once, from the cached users and groups.
func loadIndex(runtime *plugin.Runtime) (*directoryIndex, error) {
	root, err := directory(runtime)
	if err != nil {
		return nil, err
	}
	root.indexLock.Lock()
	defer root.indexLock.Unlock()
	if root.index != nil {
		return root.index, nil
	}

	usersData := root.GetUsers()
	if usersData.Error != nil {
		return nil, usersData.Error
	}
	groupsData := root.GetGroups()
	if groupsData.Error != nil {
		return nil, groupsData.Error
	}

	users := make([]*mqlLdapUser, 0, len(usersData.Data))
	for _, u := range usersData.Data {
		users = append(users, u.(*mqlLdapUser))
	}
	groups := make([]*mqlLdapGroup, 0, len(groupsData.Data))
	for _, g := range groupsData.Data {
		groups = append(groups, g.(*mqlLdapGroup))
	}
	root.index = buildIndex(users, groups)
	return root.index, nil
}

func buildIndex(users []*mqlLdapUser, groups []*mqlLdapGroup) *directoryIndex {
	idx := &directoryIndex{
		members:      map[string]*groupMembers{},
		parentGroups: map[string][]*mqlLdapGroup{},
		groupsOfUser: map[string][]*mqlLdapGroup{},
		groupsByGID:  map[int64]*mqlLdapGroup{},
		groupsBySID:  map[string]*mqlLdapGroup{},
	}
	usersByDN := make(map[string]*mqlLdapUser, len(users))
	usersByUID := make(map[string]*mqlLdapUser, len(users))
	for _, u := range users {
		usersByDN[u.normDN] = u
		if u.Uid.Data != "" {
			usersByUID[u.Uid.Data] = u
		}
	}
	// A memberUid can name any uid value. The first uid of another user wins.
	for _, u := range users {
		for _, uid := range u.uids {
			if _, ok := usersByUID[uid]; !ok {
				usersByUID[uid] = u
			}
		}
	}
	groupsByDN := make(map[string]*mqlLdapGroup, len(groups))
	for _, g := range groups {
		groupsByDN[g.normDN] = g
		// The first group with a gidNumber or SID wins.
		if g.GidNumber.IsSet() && !g.GidNumber.IsNull() {
			if _, ok := idx.groupsByGID[g.GidNumber.Data]; !ok {
				idx.groupsByGID[g.GidNumber.Data] = g
			}
		}
		if g.sid != "" {
			if _, ok := idx.groupsBySID[strings.ToUpper(g.sid)]; !ok {
				idx.groupsBySID[strings.ToUpper(g.sid)] = g
			}
		}
	}

	for _, g := range groups {
		m := &groupMembers{}
		seenUsers := map[string]struct{}{}
		addUser := func(u *mqlLdapUser) {
			if _, ok := seenUsers[u.normDN]; ok {
				return
			}
			seenUsers[u.normDN] = struct{}{}
			m.users = append(m.users, u)
			idx.groupsOfUser[u.normDN] = append(idx.groupsOfUser[u.normDN], g)
		}
		// One entry can be named by both member and uniqueMember.
		seenDNs := map[string]struct{}{}
		for _, raw := range g.memberDNs {
			dn := normalizeDN(raw)
			if _, ok := seenDNs[dn]; ok {
				continue
			}
			seenDNs[dn] = struct{}{}
			if u, ok := usersByDN[dn]; ok {
				addUser(u)
			} else if sub, ok := groupsByDN[dn]; ok {
				m.groups = append(m.groups, sub)
				idx.parentGroups[sub.normDN] = append(idx.parentGroups[sub.normDN], g)
			} else {
				m.unresolved = append(m.unresolved, raw)
			}
		}
		for _, uid := range g.memberUIDs {
			if u, ok := usersByUID[uid]; ok {
				addUser(u)
			} else {
				m.unresolved = append(m.unresolved, uid)
			}
		}
		idx.members[g.normDN] = m
	}
	return idx
}

// allGroupsOfUser returns the user's direct groups and every group that
// contains one of them, breadth first. Cycles end at a group already seen.
func (idx *directoryIndex) allGroupsOfUser(userDN string) []*mqlLdapGroup {
	queue := append([]*mqlLdapGroup(nil), idx.groupsOfUser[userDN]...)
	seen := make(map[string]struct{}, len(queue))
	var res []*mqlLdapGroup
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		if _, ok := seen[g.normDN]; ok {
			continue
		}
		seen[g.normDN] = struct{}{}
		res = append(res, g)
		queue = append(queue, idx.parentGroups[g.normDN]...)
	}
	return res
}

// allMembersOfGroup returns the users of a group and of every group nested
// in it, breadth first, each user once. Cycles end at a group already seen.
func (idx *directoryIndex) allMembersOfGroup(groupDN string) []*mqlLdapUser {
	queue := []string{groupDN}
	seenGroups := map[string]struct{}{}
	seenUsers := map[string]struct{}{}
	var res []*mqlLdapUser
	for len(queue) > 0 {
		dn := queue[0]
		queue = queue[1:]
		if _, ok := seenGroups[dn]; ok {
			continue
		}
		seenGroups[dn] = struct{}{}
		m := idx.members[dn]
		if m == nil {
			continue
		}
		for _, u := range m.users {
			if _, ok := seenUsers[u.normDN]; !ok {
				seenUsers[u.normDN] = struct{}{}
				res = append(res, u)
			}
		}
		for _, sub := range m.groups {
			queue = append(queue, sub.normDN)
		}
	}
	return res
}
