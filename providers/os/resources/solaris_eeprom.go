// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

func (e *mqlSolarisEeprom) id() (string, error) {
	return "solaris.eeprom", nil
}

func (e *mqlSolarisEeprom) variables() (map[string]any, error) {
	if err := requireSolaris(e.MqlRuntime, "solaris.eeprom"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(e.MqlRuntime, "eeprom")
	if err != nil {
		return nil, err
	}
	vars := solarisadmin.ParseEeprom(out)
	res := make(map[string]any, len(vars))
	for k, v := range vars {
		res[k] = v
	}
	return res, nil
}
