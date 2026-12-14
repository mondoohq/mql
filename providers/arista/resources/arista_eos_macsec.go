// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/arista/resources/eos"
	"go.mondoo.com/mql/types"
)

func (a *mqlAristaEos) macsec() (*mqlAristaEosMacsec, error) {
	rc, err := fetchRunningConfig(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg := eos.ParseMacsecConfig(rc)
	res, err := CreateResource(a.MqlRuntime, "arista.eos.macsec", map[string]*llx.RawData{
		"fipsRestrictions": llx.BoolData(cfg.FipsRestrictions),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAristaEosMacsec), nil
}

func (a *mqlAristaEosMacsec) profiles() ([]any, error) {
	rc, err := fetchRunningConfig(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cfg := eos.ParseMacsecConfig(rc)
	res := make([]any, 0, len(cfg.Profiles))
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		r, err := CreateResource(a.MqlRuntime, "arista.eos.macsec.profile", map[string]*llx.RawData{
			"__id":               llx.StringData("arista.eos.macsec.profile/" + p.Name),
			"name":               llx.StringData(p.Name),
			"cipher":             llx.StringData(p.Cipher),
			"keyNames":           llx.ArrayData(stringSliceToAny(p.KeyNames), types.String),
			"fallbackKeyName":    llx.StringData(p.FallbackKeyName),
			"keySource":          llx.StringData(p.KeySource),
			"keyServerPriority":  llx.IntDataPtr(p.KeyServerPriority),
			"rekeyPeriod":        llx.IntDataPtr(p.RekeyPeriod),
			"includeSci":         llx.BoolData(p.IncludeSci),
			"trafficUnprotected": llx.StringData(p.TrafficUnprotected),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// interfaces resolves the interfaces that bind the profile against the
// device's interface list, which the runtime caches on arista.eos, so every
// profile shares one `show interfaces` call.
func (a *mqlAristaEosMacsecProfile) interfaces() ([]any, error) {
	rc, err := fetchRunningConfig(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	names := eos.MacsecInterfaceBindings(rc)[a.Name.Data]
	res := []any{}
	if len(names) == 0 {
		return res, nil
	}
	bound := make(map[string]struct{}, len(names))
	for _, n := range names {
		bound[n] = struct{}{}
	}

	o, err := CreateResource(a.MqlRuntime, "arista.eos", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	ifaces := o.(*mqlAristaEos).GetInterfaces()
	if ifaces.Error != nil {
		return nil, ifaces.Error
	}
	for _, i := range ifaces.Data {
		iface, ok := i.(*mqlAristaEosInterface)
		if !ok {
			continue
		}
		if _, ok := bound[iface.Name.Data]; ok {
			res = append(res, iface)
		}
	}
	return res, nil
}
