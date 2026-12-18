// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/smbios"
	"go.mondoo.com/mql/types"
)

type mqlMachineInternal struct {
	smbiosInfo plugin.TValue[*smbios.SmBiosInfo]
}

func getbiosinfo(runtime *plugin.Runtime) (*smbios.SmBiosInfo, error) {
	obj, err := CreateResource(runtime, "machine", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	machine := obj.(*mqlMachine)

	if machine.smbiosInfo.State&plugin.StateIsSet != 0 {
		return machine.smbiosInfo.Data, machine.smbiosInfo.Error
	}

	conn := runtime.Connection.(shared.Connection)
	pf := conn.Asset().Platform
	pm, err := smbios.ResolveManager(conn, pf)
	if pm == nil || err != nil {
		return nil, fmt.Errorf("could not detect suitable smbios manager for platform")
	}

	// retrieve smbios info
	biosInfo, err := pm.Info()
	if err != nil || biosInfo == nil {
		if err == nil {
			err = errors.New("could not retrieve smbios info")
		}
		machine.smbiosInfo = plugin.TValue[*smbios.SmBiosInfo]{Error: err, State: plugin.StateIsSet}
		return nil, errors.Wrap(err, "could not retrieve smbios info for platform")
	}

	machine.smbiosInfo = plugin.TValue[*smbios.SmBiosInfo]{Data: biosInfo, State: plugin.StateIsSet}
	return machine.smbiosInfo.Data, machine.smbiosInfo.Error
}

// dmiString returns one SMBIOS value for a machine.* field. On Linux the
// serials and the uuid under /sys/class/dmi/id are root-only, and an
// attribute the scan could not read is an error naming the file
// (Forbidden for a refusal). v13 returned "" for it and still does without
// structured errors. An attribute the firmware does not provide keeps "".
func dmiString(info *smbios.SmBiosInfo, attribute string, value string) *llx.RawData {
	if err, ok := info.ReadErrors[attribute]; ok && plugin.StructuredErrors() {
		return &llx.RawData{Type: types.String, Error: classifyFsError(err)}
	}
	return llx.StringData(value)
}

func initMachineBios(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	biosInfo, err := getbiosinfo(runtime)
	if err != nil {
		return nil, nil, err
	}

	return map[string]*llx.RawData{
		"vendor":      dmiString(biosInfo, "bios_vendor", biosInfo.BIOS.Vendor),
		"version":     dmiString(biosInfo, "bios_version", biosInfo.BIOS.Version),
		"releaseDate": dmiString(biosInfo, "bios_date", biosInfo.BIOS.ReleaseDate),
	}, nil, nil
}

func initMachineSystem(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	biosInfo, err := getbiosinfo(runtime)
	if err != nil {
		return nil, nil, err
	}

	return map[string]*llx.RawData{
		"manufacturer": dmiString(biosInfo, "sys_vendor", biosInfo.SysInfo.Vendor),
		"product":      dmiString(biosInfo, "product_name", biosInfo.SysInfo.Model),
		"version":      dmiString(biosInfo, "product_version", biosInfo.SysInfo.Version),
		"serial":       dmiString(biosInfo, "product_serial", biosInfo.SysInfo.SerialNumber),
		"uuid":         dmiString(biosInfo, "product_uuid", biosInfo.SysInfo.UUID),
		"sku":          dmiString(biosInfo, "product_sku", biosInfo.SysInfo.SKU),
		"family":       dmiString(biosInfo, "product_family", biosInfo.SysInfo.Family),
	}, nil, nil
}

func initMachineBaseboard(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	biosInfo, err := getbiosinfo(runtime)
	if err != nil {
		return nil, nil, err
	}

	return map[string]*llx.RawData{
		"manufacturer": dmiString(biosInfo, "board_vendor", biosInfo.BaseBoardInfo.Vendor),
		"product":      dmiString(biosInfo, "board_name", biosInfo.BaseBoardInfo.Model),
		"version":      dmiString(biosInfo, "board_version", biosInfo.BaseBoardInfo.Version),
		"serial":       dmiString(biosInfo, "board_serial", biosInfo.BaseBoardInfo.SerialNumber),
		"assetTag":     dmiString(biosInfo, "board_asset_tag", biosInfo.BaseBoardInfo.AssetTag),
	}, nil, nil
}

func initMachineChassis(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	biosInfo, err := getbiosinfo(runtime)
	if err != nil {
		return nil, nil, err
	}

	return map[string]*llx.RawData{
		"manufacturer": dmiString(biosInfo, "chassis_vendor", biosInfo.ChassisInfo.Vendor),
		"version":      dmiString(biosInfo, "chassis_version", biosInfo.ChassisInfo.Version),
		"serial":       dmiString(biosInfo, "chassis_serial", biosInfo.ChassisInfo.SerialNumber),
		"assetTag":     dmiString(biosInfo, "chassis_asset_tag", biosInfo.ChassisInfo.AssetTag),
	}, nil, nil
}
