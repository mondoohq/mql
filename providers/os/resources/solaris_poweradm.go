// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

const poweradmListCommand = "/usr/sbin/poweradm list"

func (p *mqlSolarisPoweradm) id() (string, error) {
	return "solaris.poweradm", nil
}

func (p *mqlSolarisPoweradm) properties() ([]any, error) {
	if err := requireSolaris(p.MqlRuntime, "solaris.poweradm"); err != nil {
		return nil, err
	}
	res, err := execSolarisCommand(p.MqlRuntime, poweradmListCommand)
	if err != nil {
		return nil, err
	}
	// The shell exits with 127 when the command does not exist: poweradm
	// comes with the system/kernel/power package, which a minimal install
	// such as the Oracle Cloud image leaves out.
	if res.exit == 127 {
		return nil, llx.NotApplicable(errors.New("poweradm is not installed (package system/kernel/power)"))
	}
	if res.exit != 0 {
		return nil, solarisCommandError(poweradmListCommand, res.exit, res.stderr)
	}
	props, err := solarisadmin.ParsePoweradmList(res.stdout)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	list := make([]any, 0, len(props))
	for _, prop := range props {
		obj, err := CreateResource(p.MqlRuntime, "solaris.poweradm.property", map[string]*llx.RawData{
			"name":     llx.StringData(prop.Name),
			"current":  llx.StringDataPtr(prop.Current),
			"smf":      llx.StringDataPtr(prop.Smf),
			"platform": llx.StringDataPtr(prop.Platform),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, obj)
	}
	return list, nil
}

func (p *mqlSolarisPoweradmProperty) id() (string, error) {
	return "solaris.poweradm.property/" + p.Name.Data, nil
}

func initSolarisPoweradmProperty(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	raw := args["name"]
	if raw == nil {
		return nil, nil, errors.New("solaris.poweradm.property requires a name")
	}
	name, ok := raw.Value.(string)
	if !ok {
		return nil, nil, errors.New("solaris.poweradm.property name must be a string")
	}
	obj, err := CreateResource(runtime, "solaris.poweradm", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	props := obj.(*mqlSolarisPoweradm).GetProperties()
	if props.Error != nil {
		return nil, nil, props.Error
	}
	for _, r := range props.Data {
		if prop := r.(*mqlSolarisPoweradmProperty); prop.Name.Data == name {
			return nil, prop, nil
		}
	}
	return nil, nil, fmt.Errorf("solaris.poweradm.property with name %q not found", name)
}
