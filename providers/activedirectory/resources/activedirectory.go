// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/activedirectory/connection"
)

func initActivedirectory(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(*connection.ActiveDirectoryConnection)
	// Populate fields that are directly available from the connection (no extra LDAP queries).
	if args == nil {
		args = make(map[string]*llx.RawData)
	}
	if _, ok := args["domain"]; !ok {
		args["domain"] = llx.StringData(dnToDomain(conn.BaseDN()))
	}
	if _, ok := args["distinguishedName"]; !ok {
		args["distinguishedName"] = llx.StringData(conn.BaseDN())
	}
	if _, ok := args["domainSid"]; !ok {
		args["domainSid"] = llx.StringData(conn.DomainSID())
	}
	if _, ok := args["functionalLevel"]; !ok {
		args["functionalLevel"] = llx.StringData(conn.DomainFunctionalLevel())
	}
	if _, ok := args["forestFunctionalLevel"]; !ok {
		args["forestFunctionalLevel"] = llx.StringData(conn.ForestFunctionalLevel())
	}
	if _, ok := args["forestName"]; !ok {
		args["forestName"] = llx.StringData(dnToDomain(conn.RootDomainDN()))
	}
	return args, nil, nil
}
func initActivedirectoryDomainPasswordPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	root, err := CreateResource(runtime, ResourceActivedirectory, nil)
	if err != nil {
		return nil, nil, err
	}

	policy, err := root.(*mqlActivedirectory).passwordPolicy()
	if err != nil {
		return nil, nil, err
	}

	return nil, policy, nil
}

func (a *mqlActivedirectory) id() (string, error) {
	return "activedirectory", nil
}

// dnToDomain converts a distinguished name to a DNS domain name.
// DC=corp,DC=example,DC=com → corp.example.com
func dnToDomain(dn string) string {
	parts := strings.Split(dn, ",")
	var labels []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(strings.ToUpper(p), "DC=") {
			labels = append(labels, p[3:])
		}
	}
	return strings.Join(labels, ".")
}

// The following methods are now computed fields (defined with () in .lr):
// netbiosName, lapsEnabled, schemaVersion. The plain fields (domain, distinguishedName,
// domainSid, functionalLevel, forestFunctionalLevel, forestName) are set in init above.

func (a *mqlActivedirectory) netbiosName() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	baseDN := conn.BaseDN()
	configDN := conn.ConfigDN()

	searchBase := "CN=Partitions," + configDN
	filter := fmt.Sprintf("(&(objectClass=crossRef)(nCName=%s))", ldap.EscapeFilter(baseDN))

	result, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases, 0, 0, false,
		filter,
		[]string{"nETBIOSName"},
		nil,
	))
	if err != nil {
		return "", fmt.Errorf("failed to query NetBIOS name: %w", err)
	}

	if len(result) == 0 {
		return "", nil
	}

	return result[0].GetAttributeValue("nETBIOSName"), nil
}

func (a *mqlActivedirectory) lapsEnabled() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	schemaDN := conn.SchemaDN()

	// Search for LAPS schema attributes: legacy ms-Mcs-AdmPwd or new msLAPS-Password.
	filter := "(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))"
	result, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		schemaDN,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases, 0, 0, false,
		filter,
		[]string{"lDAPDisplayName"},
		nil,
	))
	return lapsEnabledResult(result, err, &a.LapsEnabled)
}

// lapsEnabledResult interprets the search for the LAPS schema attributes. A
// failed search says nothing about LAPS, so it is never "not enabled".
func lapsEnabledResult(attributes []*ldap.Entry, err error, field *plugin.TValue[bool]) (bool, error) {
	if err != nil {
		return refusedRead(fmt.Errorf("failed to query the schema for LAPS: %w", err), field)
	}
	return len(attributes) > 0, nil
}

// refusedRead is the return path of a field whose LDAP search failed. When the
// account may not read the object, the field is null, or the classified error
// when structured errors are on. Active Directory answers "no such object" for
// an object the account may not see. Any other failure is returned as is.
func refusedRead[T any](err error, field *plugin.TValue[T]) (T, error) {
	var zero T
	var classified error
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		classified = llx.Forbidden(err)
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		classified = llx.NotFound(err)
	default:
		return zero, err
	}
	if plugin.StructuredErrors() {
		return zero, classified
	}
	log.Warn().Err(err).Msg("activedirectory> the account may not read this setting")
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

func (a *mqlActivedirectory) schemaVersion() (int64, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	schemaDN := conn.SchemaDN()

	result, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		schemaDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{"objectVersion"},
		nil,
	))
	if err != nil {
		return 0, fmt.Errorf("failed to query schema version: %w", err)
	}

	if len(result) == 0 {
		return 0, nil
	}

	v := result[0].GetAttributeValue("objectVersion")
	if v == "" {
		return 0, nil
	}

	var version int64
	_, err = fmt.Sscanf(v, "%d", &version)
	if err != nil {
		return 0, fmt.Errorf("failed to parse schema version %q: %w", v, err)
	}

	return version, nil
}

func (a *mqlActivedirectory) machineAccountQuota() (int64, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	baseDN := conn.BaseDN()

	result, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{"ms-DS-MachineAccountQuota"},
		nil,
	))
	if err != nil {
		return 10, fmt.Errorf("failed to query machine account quota: %w", err)
	}

	if len(result) == 0 {
		return 10, nil // AD default
	}

	v := result[0].GetAttributeValue("ms-DS-MachineAccountQuota")
	if v == "" {
		return 10, nil // AD default
	}

	return parseInt64Attr(v), nil
}

func (a *mqlActivedirectory) recycleBinEnabled() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	configDN := conn.ConfigDN()

	searchBase := "CN=Partitions," + configDN
	result, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=crossRefContainer)",
		[]string{"msDS-EnabledFeature"},
		nil,
	))
	return recycleBinEnabledResult(result, err, &a.RecycleBinEnabled)
}

// recycleBinEnabledResult interprets the read of the Partitions container,
// which every forest has. A failed read, or one that returns no container, says
// nothing about the Recycle Bin.
func recycleBinEnabledResult(containers []*ldap.Entry, err error, field *plugin.TValue[bool]) (bool, error) {
	if err == nil && len(containers) == 0 {
		err = ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("the Partitions container was not returned"))
	}
	if err != nil {
		return refusedRead(fmt.Errorf("failed to read the enabled optional features: %w", err), field)
	}

	// msDS-EnabledFeature is multi-valued. Each value is a DN.
	// The Recycle Bin feature DN contains "CN=Recycle Bin Feature".
	for _, v := range containers[0].GetAttributeValues("msDS-EnabledFeature") {
		if strings.Contains(v, "CN=Recycle Bin Feature") {
			return true, nil
		}
	}

	return false, nil
}

func (a *mqlActivedirectory) ldapSigningRequired() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	required, err := conn.ProbeLDAPSigning()
	if err != nil {
		log.Warn().Err(err).Msg("LDAP signing probe inconclusive")
		return false, err
	}
	return required, nil
}

// ---------------------------------------------------------------------------
// SMB security posture — computed methods backed by port 445 probes
// ---------------------------------------------------------------------------

func (a *mqlActivedirectory) smbSigningRequired() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	result, err := conn.ProbeSMBNegotiate()
	if err != nil {
		return false, err
	}
	return result.SigningRequired, nil
}

func (a *mqlActivedirectory) smbv1Enabled() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	result, err := conn.ProbeSMBNegotiate()
	if err != nil {
		return false, err
	}
	return result.SMBv1Enabled, nil
}

func (a *mqlActivedirectory) smbEncryptionSupported() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	result, err := conn.ProbeSMBNegotiate()
	if err != nil {
		return false, err
	}
	return result.EncryptionSupported, nil
}

func (a *mqlActivedirectory) smbNullSessionAllowed() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	return conn.ProbeSMBNullSession()
}

func (a *mqlActivedirectory) smbGuestAccessAllowed() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	return conn.ProbeSMBGuestAccess()
}

func (a *mqlActivedirectory) smbHighestDialect() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	result, err := conn.ProbeSMBNegotiate()
	if err != nil {
		return "", err
	}
	return connection.DialectString(result.HighestDialect), nil
}

func (a *mqlActivedirectory) ldapChannelBindingRequired() (bool, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	// LdapEnforceChannelBinding: 0=never, 1=when supported, 2=always.
	val, err := conn.ProbeRegistryDWORD(
		2, // msrrp.HKEYLocalMachine (iota: ClassesRoot=0, CurrentUser=1, LocalMachine=2)
		`SYSTEM\CurrentControlSet\Services\NTDS\Parameters`,
		"LdapEnforceChannelBinding",
	)
	required, known, err := channelBindingRequired(val, err)
	if err != nil {
		return false, err
	}
	if !known {
		a.LdapChannelBindingRequired.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return required, nil
}

// channelBindingRequired interprets the result of reading
// LdapEnforceChannelBinding. A missing value means the setting was never
// configured, which Windows treats as not required. A missing
// NTDS\Parameters key means the DC keeps no Windows DC registry, as on a
// Samba AD DC, so the registry cannot answer: known is false.
func channelBindingRequired(val uint32, readErr error) (required bool, known bool, err error) {
	switch {
	case readErr == nil:
		return val == 2, true, nil
	case errors.Is(readErr, connection.ErrRegistryValueNotFound):
		return false, true, nil
	case errors.Is(readErr, connection.ErrRegistryKeyNotFound):
		return false, false, nil
	default:
		return false, false, readErr
	}
}
