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

func (r *mqlSolarisRouteadm) id() (string, error) {
	return "solaris.routeadm", nil
}

func (r *mqlSolarisRouteadm) options() ([]any, error) {
	if err := requireSolaris(r.MqlRuntime, "solaris.routeadm"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(r.MqlRuntime, "routeadm -p")
	if err != nil {
		return nil, err
	}
	opts, err := solarisadmin.ParseRouteadm(out)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(opts))
	for _, o := range opts {
		obj, err := CreateResource(r.MqlRuntime, "solaris.routeadm.option", map[string]*llx.RawData{
			"name":       llx.StringData(o.Name),
			"persistent": llx.StringDataPtr(o.Persistent),
			"default":    llx.StringDataPtr(o.Default),
			"current":    llx.StringDataPtr(o.Current),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (o *mqlSolarisRouteadmOption) id() (string, error) {
	return "solaris.routeadm.option/" + o.Name.Data, nil
}

func initSolarisRouteadmOption(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	raw := args["name"]
	if raw == nil {
		return nil, nil, errors.New("solaris.routeadm.option requires a name")
	}
	name, ok := raw.Value.(string)
	if !ok {
		return nil, nil, errors.New("solaris.routeadm.option name must be a string")
	}
	obj, err := CreateResource(runtime, "solaris.routeadm", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	opts := obj.(*mqlSolarisRouteadm).GetOptions()
	if opts.Error != nil {
		return nil, nil, opts.Error
	}
	for _, r := range opts.Data {
		if opt := r.(*mqlSolarisRouteadmOption); opt.Name.Data == name {
			return nil, opt, nil
		}
	}
	return nil, nil, fmt.Errorf("solaris.routeadm.option with name %q not found", name)
}
