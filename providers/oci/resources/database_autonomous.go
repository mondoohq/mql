// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/oracle/oci-go-sdk/v65/database"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// ----- autonomous database connection profiles, tools and operations settings -----
//
// Everything here is read from the ListAutonomousDatabases summary the lister
// already holds, so none of these fields costs a request.

// adbEnumData turns an SDK enum into a string value. The SDK leaves an unset
// enum as "", which would otherwise reach MQL as an empty status rather than
// as null.
func adbEnumData(v string) *llx.RawData {
	if v == "" {
		return llx.NilData
	}
	return llx.StringData(v)
}

// adbEnumValue is adbEnumData for a dict entry, where null is a nil value.
func adbEnumValue(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// adbConnectionProfiles lists the connection string profiles of an Autonomous
// Database. Null when the API reports no profile list: an empty list would
// read as "no one-way TLS profile is offered", which the API did not say.
//
// The profile value is a connect descriptor (host, port, service name and TLS
// settings). It carries no user name, password or wallet content.
func adbConnectionProfiles(cs *database.AutonomousDatabaseConnectionStrings) *llx.RawData {
	if cs == nil || cs.Profiles == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(cs.Profiles))
	for i := range cs.Profiles {
		p := cs.Profiles[i]
		entry := map[string]any{
			"name":              nil,
			"value":             nil,
			"protocol":          adbEnumValue(string(p.Protocol)),
			"tlsAuthentication": adbEnumValue(string(p.TlsAuthentication)),
			"consumerGroup":     adbEnumValue(string(p.ConsumerGroup)),
			"hostFormat":        adbEnumValue(string(p.HostFormat)),
			"sessionMode":       adbEnumValue(string(p.SessionMode)),
			"syntaxFormat":      adbEnumValue(string(p.SyntaxFormat)),
			"isRegional":        nil,
		}
		if p.DisplayName != nil {
			entry["name"] = *p.DisplayName
		}
		if p.Value != nil {
			entry["value"] = *p.Value
		}
		if p.IsRegional != nil {
			entry["isRegional"] = *p.IsRegional
		}
		res = append(res, entry)
	}
	return llx.ArrayData(res, types.Dict)
}

// adbDatabaseTools lists the built-in tools of an Autonomous Database with
// their enabled state. Null when the API reports no tool list. A tool whose
// enabled state the API leaves out keeps a null isEnabled, so it is never
// counted as disabled.
func adbDatabaseTools(tools []database.DatabaseTool) *llx.RawData {
	if tools == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(tools))
	for i := range tools {
		t := tools[i]
		entry := map[string]any{
			"name":                 adbEnumValue(string(t.Name)),
			"isEnabled":            nil,
			"computeCount":         nil,
			"maxIdleTimeInMinutes": nil,
		}
		if t.IsEnabled != nil {
			entry["isEnabled"] = *t.IsEnabled
		}
		if t.ComputeCount != nil {
			entry["computeCount"] = float64(*t.ComputeCount)
		}
		if t.MaxIdleTimeInMinutes != nil {
			entry["maxIdleTimeInMinutes"] = int64(*t.MaxIdleTimeInMinutes)
		}
		res = append(res, entry)
	}
	return llx.ArrayData(res, types.Dict)
}

// adbCustomerContacts lists the email addresses Oracle notifies about an
// Autonomous Database. Null when the API reports no contact list, and an
// empty list when it reports one without any address.
func adbCustomerContacts(contacts []database.CustomerContact) *llx.RawData {
	if contacts == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(contacts))
	for i := range contacts {
		if email := stringValue(contacts[i].Email); email != "" {
			res = append(res, email)
		}
	}
	return llx.ArrayData(res, types.String)
}

func (o *mqlOciDatabaseAutonomousDatabase) appliedSecurityAttributes() ([]any, error) {
	return ociAppliedSecurityAttributes(o.MqlRuntime, o.Id.Data, o.cacheSecurityAttributes)
}
