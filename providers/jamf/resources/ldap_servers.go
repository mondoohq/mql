// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlJamf) ldapServers() ([]any, error) {
	var servers []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := apiGet(r.MqlRuntime)("/api/v1/ldap/servers", &servers); err != nil {
		return nil, classifyListError(err, "Read LDAP Servers")
	}
	res := []any{}
	for _, s := range servers {
		item, err := newMqlJamfLdapServer(r.MqlRuntime, s.ID, s.Name)
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
	return res, nil
}

func newMqlJamfLdapServer(runtime *plugin.Runtime, id int64, name string) (*mqlJamfLdapServer, error) {
	res, err := CreateResource(runtime, "jamf.ldapServer", map[string]*llx.RawData{
		"id":   llx.IntData(id),
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlJamfLdapServer), nil
}

// id includes the name because the Jamf Pro API and the Classic API both
// supply directory services, and nothing documents that they share ids.
func (s *mqlJamfLdapServer) id() (string, error) {
	return "jamf.ldapServer/" + strconv.FormatInt(s.Id.Data, 10) + "/" + s.Name.Data, nil
}

// ldapServerByID resolves a directory service through the cached list, marking
// the field null when the id names none.
func ldapServerByID(runtime *plugin.Runtime, field *plugin.TValue[*mqlJamfLdapServer], ref jamfID) (*mqlJamfLdapServer, error) {
	if id, ok := ref.ref(); ok {
		root, err := jamfRoot(runtime)
		if err != nil {
			return nil, err
		}
		servers := root.GetLdapServers()
		if servers.Error != nil {
			return nil, servers.Error
		}
		for _, s := range servers.Data {
			if server := s.(*mqlJamfLdapServer); server.Id.Data == id {
				return server, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
