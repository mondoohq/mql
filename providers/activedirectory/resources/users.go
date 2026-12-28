// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/activedirectory/connection"
	"go.mondoo.com/mql/types"
)

// userObjectFilter matches every object the activedirectory.user resource
// represents: ordinary user accounts and Group Managed Service Accounts.
const userObjectFilter = "(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount))"

// extractOU returns the OU path from a DN by removing the object's own RDN.
func extractOU(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++ // the next character is escaped and belongs to the RDN
		case ',':
			return dn[i+1:]
		}
	}
	return ""
}

func (a *mqlActivedirectoryUser) id() (string, error) {
	return a.DistinguishedName.Data, nil
}

func (a *mqlActivedirectory) users() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	baseDN := conn.BaseDN()

	filter := userObjectFilter
	attrs := []string{
		"sAMAccountName",
		"userPrincipalName",
		"displayName",
		"distinguishedName",
		"objectSid",
		"userAccountControl",
		"adminCount",
		"servicePrincipalName",
		"pwdLastSet",
		"lastLogonTimestamp",
		"whenCreated",
		"description",
		"mail",
		"memberOf",
		"primaryGroupID",
		"sIDHistory",
		"msDS-AllowedToDelegateTo",
		"objectClass",
	}

	entries, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 0, false,
		filter,
		attrs,
		nil,
	))
	if err != nil {
		return nil, fmt.Errorf("failed to query users: %w", err)
	}

	now := time.Now().UTC()
	res := make([]any, 0, len(entries))
	for _, entry := range entries {
		samAccountName := connection.GetStringAttr(entry, "sAMAccountName")
		dn := connection.GetStringAttr(entry, "distinguishedName")
		upn := connection.GetStringAttr(entry, "userPrincipalName")
		displayName := connection.GetStringAttr(entry, "displayName")

		sid, err := connection.DecodeSID(connection.GetBinaryAttr(entry, "objectSid"))
		if err != nil {
			log.Warn().Err(err).Str("user", dn).Msg("failed to decode user SID")
			sid = ""
		}

		// UAC flags. A scan account that may not read userAccountControl gets
		// no value; the flags are then null, not "enabled with no flags".
		uac := parseUAC(entry.GetAttributeValue("userAccountControl"))

		adminCount := entry.GetAttributeValue("adminCount") == "1"

		// SPNs and kerberoastable check
		spns := connection.GetStringSliceAttr(entry, "servicePrincipalName")
		kerberoastable := kerberoastableData(uac, spns, samAccountName)

		// Timestamps
		pwdLastSet := connection.FileTimeToTime(parseInt64Attr(entry.GetAttributeValue("pwdLastSet")))
		lastLogon := connection.FileTimeToTime(parseInt64Attr(entry.GetAttributeValue("lastLogonTimestamp")))
		whenCreated := parseADGeneralizedTime(entry.GetAttributeValue("whenCreated"))

		// Computed age fields
		// Null when the password was never set, must be changed at the next
		// logon (pwdLastSet 0), or pwdLastSet is not readable.
		passwordAgeDays := llx.NilData
		if !pwdLastSet.IsZero() {
			passwordAgeDays = llx.IntData(int64(now.Sub(pwdLastSet).Hours() / 24))
		}

		var daysSinceLastLogon int64 = -1
		if !lastLogon.IsZero() {
			daysSinceLastLogon = int64(now.Sub(lastLogon).Hours() / 24)
		}

		isStale := daysSinceLastLogon >= 0 && daysSinceLastLogon > 90

		// Group memberships as []interface{} for llx
		memberOfSlice := connection.GetStringSliceAttr(entry, "memberOf")
		memberOfIface := make([]any, len(memberOfSlice))
		for i, m := range memberOfSlice {
			memberOfIface[i] = m
		}

		// Primary group membership never appears in memberOf, so expose the
		// RID directly for rules that assert on it.
		primaryGroupID := parseInt64Attr(entry.GetAttributeValue("primaryGroupID"))

		email := entry.GetAttributeValue("mail")
		description := entry.GetAttributeValue("description")
		ouPath := extractOU(dn)

		// SID History — binary multi-value attribute, decode each raw value.
		sidHistory := decodeSIDHistory(entry)

		// Constrained delegation targets
		constrainedTargets := connection.GetStringSliceAttr(entry, "msDS-AllowedToDelegateTo")

		// Detect Group Managed Service Accounts by objectClass.
		objectClasses := connection.GetStringSliceAttr(entry, "objectClass")
		isGMSA := false
		for _, oc := range objectClasses {
			if strings.EqualFold(oc, "msDS-GroupManagedServiceAccount") {
				isGMSA = true
				break
			}
		}

		// Convert string slices to []interface{} for llx array data
		spnIface := make([]any, len(spns))
		for i, s := range spns {
			spnIface[i] = s
		}
		sidHistIface := make([]any, len(sidHistory))
		for i, s := range sidHistory {
			sidHistIface[i] = s
		}
		constrainedIface := make([]any, len(constrainedTargets))
		for i, s := range constrainedTargets {
			constrainedIface[i] = s
		}

		resource, err := CreateResource(a.MqlRuntime, "activedirectory.user",
			map[string]*llx.RawData{
				"sAMAccountName":                llx.StringData(samAccountName),
				"userPrincipalName":             llx.StringData(upn),
				"displayName":                   llx.StringData(displayName),
				"distinguishedName":             llx.StringData(dn),
				"sid":                           llx.StringData(sid),
				"enabled":                       uacEnabledData(uac),
				"passwordNeverExpires":          uacFlagData(uac, UACDontExpirePassword),
				"passwordNotRequired":           uacFlagData(uac, UACPasswordNotRequired),
				"kerberosPreAuthNotRequired":    uacFlagData(uac, UACDontRequirePreauth),
				"sensitiveAndCannotBeDelegated": uacFlagData(uac, UACNotDelegated),
				"useDesKeyOnly":                 uacFlagData(uac, UACUseDesKeyOnly),
				"reversibleEncryption":          uacFlagData(uac, UACEncryptedTextPwdAllowed),
				"userAccountControl":            llx.IntDataPtr(uac),
				"adminCount":                    llx.BoolData(adminCount),
				"servicePrincipalNames":         llx.ArrayData(spnIface, types.String),
				"kerberoastable":                kerberoastable,
				"pwdLastSet":                    timeData(pwdLastSet),
				"lastLogonTimestamp":            timeData(lastLogon),
				"whenCreated":                   timeData(whenCreated),
				"passwordAgeDays":               passwordAgeDays,
				"daysSinceLastLogon":            llx.IntData(daysSinceLastLogon),
				"isStale":                       llx.BoolData(isStale),
				"memberOf":                      llx.ArrayData(memberOfIface, types.String),
				"primaryGroupId":                llx.IntData(primaryGroupID),
				"description":                   llx.StringData(description),
				"email":                         llx.StringData(email),
				"ouPath":                        llx.StringData(ouPath),
				"sidHistory":                    llx.ArrayData(sidHistIface, types.String),
				"constrainedDelegationTargets":  llx.ArrayData(constrainedIface, types.String),
				"isGMSA":                        llx.BoolData(isGMSA),
			})
		if err != nil {
			return nil, err
		}

		res = append(res, resource)
	}

	return res, nil
}

type userPrivilegeFlags struct {
	protectedUser     bool
	isDomainAdmin     bool
	isEnterpriseAdmin bool
	isSchemaAdmin     bool
	isPrivileged      bool
}

func (a *mqlActivedirectoryUser) privilegeFlags() (userPrivilegeFlags, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	sets, err := buildPrivilegedMembershipSets(conn)
	if err != nil {
		return userPrivilegeFlags{}, err
	}

	userDN := a.DistinguishedName.Data
	return userPrivilegeFlags{
		protectedUser:     sets.ProtectedUsers[userDN],
		isDomainAdmin:     sets.DomainAdmins[userDN],
		isEnterpriseAdmin: sets.EnterpriseAdmins[userDN],
		isSchemaAdmin:     sets.SchemaAdmins[userDN],
		isPrivileged:      sets.AllPrivileged[userDN],
	}, nil
}

func (a *mqlActivedirectoryUser) protectedUser() (bool, error) {
	flags, err := a.privilegeFlags()
	if err != nil {
		return refusedRead(err, &a.ProtectedUser)
	}
	return flags.protectedUser, nil
}

func (a *mqlActivedirectoryUser) isDomainAdmin() (bool, error) {
	flags, err := a.privilegeFlags()
	if err != nil {
		return refusedRead(err, &a.IsDomainAdmin)
	}
	return flags.isDomainAdmin, nil
}

func (a *mqlActivedirectoryUser) isEnterpriseAdmin() (bool, error) {
	flags, err := a.privilegeFlags()
	if err != nil {
		return refusedRead(err, &a.IsEnterpriseAdmin)
	}
	return flags.isEnterpriseAdmin, nil
}

func (a *mqlActivedirectoryUser) isSchemaAdmin() (bool, error) {
	flags, err := a.privilegeFlags()
	if err != nil {
		return refusedRead(err, &a.IsSchemaAdmin)
	}
	return flags.isSchemaAdmin, nil
}

func (a *mqlActivedirectoryUser) isPrivileged() (bool, error) {
	flags, err := a.privilegeFlags()
	if err != nil {
		return refusedRead(err, &a.IsPrivileged)
	}
	return flags.isPrivileged, nil
}

// decodeSIDHistory extracts and decodes the multi-value binary sIDHistory
// attribute from an LDAP entry. Each raw value is a binary SID.
func decodeSIDHistory(entry *ldap.Entry) []string {
	for _, attr := range entry.Attributes {
		if !strings.EqualFold(attr.Name, "sIDHistory") {
			continue
		}
		var sids []string
		for _, raw := range attr.ByteValues {
			sid, err := connection.DecodeSID(raw)
			if err != nil {
				log.Warn().Err(err).Msg("failed to decode sIDHistory value")
				continue
			}
			sids = append(sids, sid)
		}
		return sids
	}
	return nil
}

// kerberoastableData reports whether a user account can be Kerberoasted: it
// is enabled and has an SPN, and it is neither krbtgt nor a computer
// account. An account without an SPN never is; with an SPN and an unknown
// userAccountControl the answer is null.
func kerberoastableData(uac *int64, spns []string, samAccountName string) *llx.RawData {
	if len(spns) == 0 || samAccountName == "krbtgt" || strings.HasSuffix(samAccountName, "$") {
		return llx.BoolFalse
	}
	return uacEnabledData(uac)
}
