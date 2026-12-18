// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/resources/plist"
	"go.mondoo.com/mql/types"
)

const systemExtensionsDbPath = "/Library/SystemExtensions/db.plist"

func (m *mqlMacos) systemExtensions() ([]any, error) {
	res, err := NewResource(m.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(systemExtensionsDbPath),
	})
	if err != nil {
		return nil, err
	}
	f := res.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	// macOS creates the database when the first system extension is
	// activated; without it there are none.
	if !exists.Data {
		return []any{}, nil
	}
	content := f.GetContent()
	if content.Error != nil {
		return nil, content.Error
	}

	extensions, extensionPolicies, err := parseSystemExtensionsDb([]byte(content.Data))
	if err != nil {
		return nil, err
	}

	list := []any{}
	for i := range extensions {
		ex, err := newMacosSystemExtension(m.MqlRuntime, extensions[i], extensionPolicies)
		if err != nil {
			return nil, err
		}
		list = append(list, ex)
	}

	return list, nil
}

// parseSystemExtensionsDb returns the extensions and extension policies of
// /Library/SystemExtensions/db.plist. Entries that are not dicts are skipped.
func parseSystemExtensionsDb(data []byte) ([]map[string]any, []any, error) {
	db, err := plist.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	rawExtensions, _ := db["extensions"].([]any)
	extensionPolicies, _ := db["extensionPolicies"].([]any)
	extensions := make([]map[string]any, 0, len(rawExtensions))
	for i := range rawExtensions {
		if ex, ok := rawExtensions[i].(map[string]any); ok {
			extensions = append(extensions, ex)
		}
	}
	return extensions, extensionPolicies, nil
}

func newMacosSystemExtension(runtime *plugin.Runtime, extension plist.Data, extensionPolicies []any) (*mqlMacosSystemExtension, error) {
	uuid, _ := extension.GetString("uniqueID")
	identifier, _ := extension.GetString("identifier")
	teamID, _ := extension.GetString("teamID")
	isMdmManaged := false
	for i := range extensionPolicies {
		policy, ok := extensionPolicies[i].(map[string]any)
		if !ok {
			continue
		}
		plistPolicy := plist.Data(policy)

		// check if the team id is in allowedTeamIDs list
		allowedTeams := plistPolicy.GetPlistData("allowedTeamIDs")
		for k := range allowedTeams {
			list := allowedTeams[k].([]any)
			for j := range list {
				if list[j].(string) == teamID {
					isMdmManaged = true
					break
				}
			}
		}

		// if it is not in the team id list, check allowedExtensions list
		allowedExtensions := plistPolicy.GetPlistData("allowedExtensions")
		for k := range allowedExtensions {
			list := allowedExtensions[k].([]any)
			for j := range list {
				if list[j].(string) == identifier {
					isMdmManaged = true
					break
				}
			}
		}
	}

	version, _ := extension.GetString("bundleVersion", "CFBundleShortVersionString")
	state, _ := extension.GetString("state")
	categories, _ := extension.GetList("categories")
	bundlePath, _ := extension.GetString("container", "bundlePath")

	pkg, err := CreateResource(runtime, "macos.systemExtension", map[string]*llx.RawData{
		"__id":       llx.StringData(uuid),
		"identifier": llx.StringData(identifier),
		"uuid":       llx.StringData(uuid),
		"version":    llx.StringData(version),
		"categories": llx.ArrayData(convert.SliceAnyToInterface(categories), types.String),
		"state":      llx.StringData(state),
		"teamID":     llx.StringData(teamID),
		"bundlePath": llx.StringData(bundlePath),
		"mdmManaged": llx.BoolData(isMdmManaged),
	})
	if err != nil {
		return nil, err
	}

	s := pkg.(*mqlMacosSystemExtension)
	return s, nil
}

func (m *mqlMacosSystemExtension) enabled() (bool, error) {
	state := m.GetState()
	return strings.Contains(state.Data, "enabled"), nil
}

func (m *mqlMacosSystemExtension) active() (bool, error) {
	state := m.GetState()
	return strings.Contains(state.Data, "activated"), nil
}
