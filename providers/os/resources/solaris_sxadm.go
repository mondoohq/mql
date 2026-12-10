// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

func (s *mqlSolarisSecurityExtensions) id() (string, error) {
	return "solaris.securityExtensions", nil
}

func (s *mqlSolarisSecurityExtensions) list() ([]any, error) {
	if err := requireSolaris(s.MqlRuntime, "solaris.securityExtensions"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(s.MqlRuntime, "sxadm status -p -o "+solarisadmin.SxadmStatusFields)
	if err != nil {
		return nil, err
	}
	exts, err := solarisadmin.ParseSxadmStatus(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(exts))
	for _, e := range exts {
		r, err := CreateResource(s.MqlRuntime, "solaris.securityExtension", securityExtensionArgs(e))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func securityExtensionArgs(e solarisadmin.SecurityExtension) map[string]*llx.RawData {
	var enabled, supported *bool
	switch e.State {
	case "enabled":
		enabled, supported = boolPtr(true), boolPtr(true)
	case "disabled":
		enabled, supported = boolPtr(false), boolPtr(true)
	case "not supported":
		enabled, supported = boolPtr(false), boolPtr(false)
	}
	var configuredEnabled *bool
	if e.ConfiguredState != nil {
		switch *e.ConfiguredState {
		case "enabled":
			configuredEnabled = boolPtr(true)
		case "disabled":
			configuredEnabled = boolPtr(false)
		}
	}
	return map[string]*llx.RawData{
		"name":              llx.StringData(e.Name),
		"status":            llx.StringData(e.Status),
		"enabled":           llx.BoolDataPtr(enabled),
		"supported":         llx.BoolDataPtr(supported),
		"model":             llx.StringDataPtr(e.Model),
		"configuration":     llx.StringDataPtr(e.Configuration),
		"configuredEnabled": llx.BoolDataPtr(configuredEnabled),
		"configuredModel":   llx.StringDataPtr(e.ConfiguredModel),
		"userland":          llx.BoolData(e.Flags.Userland),
		"kernel":            llx.BoolData(e.Flags.Kernel),
		"configurable":      llx.BoolData(e.Flags.Configurable),
		"rebootRequired":    llx.BoolData(e.Flags.RebootRequired),
		"pending":           llx.BoolData(e.Flags.Pending),
	}
}

func boolPtr(b bool) *bool {
	return &b
}

func (e *mqlSolarisSecurityExtension) id() (string, error) {
	return "solaris.securityExtension/" + e.Name.Data, nil
}

func initSolarisSecurityExtension(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	raw := args["name"]
	if raw == nil {
		return nil, nil, errors.New("solaris.securityExtension requires a name")
	}
	name, ok := raw.Value.(string)
	if !ok {
		return nil, nil, errors.New("solaris.securityExtension name must be a string")
	}
	obj, err := CreateResource(runtime, "solaris.securityExtensions", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := obj.(*mqlSolarisSecurityExtensions).GetList()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	// sxadm(8) writes extension names in uppercase, sxadm prints them in lowercase.
	for _, r := range list.Data {
		if ext := r.(*mqlSolarisSecurityExtension); strings.EqualFold(ext.Name.Data, name) {
			return nil, ext, nil
		}
	}
	return nil, nil, fmt.Errorf("solaris.securityExtension with name %q not found", name)
}
