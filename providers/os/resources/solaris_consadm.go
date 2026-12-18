// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

func (c *mqlSolarisConsadm) id() (string, error) {
	return "solaris.consadm", nil
}

func (c *mqlSolarisConsadm) devices(command string) ([]any, error) {
	if err := requireSolaris(c.MqlRuntime, "solaris.consadm"); err != nil {
		return nil, err
	}
	out, err := runSolarisCommand(c.MqlRuntime, command)
	if err != nil {
		return nil, err
	}
	return stringsToAny(solarisadmin.ParseConsadm(out)), nil
}

func (c *mqlSolarisConsadm) activeDevices() ([]any, error) {
	return c.devices("/usr/sbin/consadm")
}

func (c *mqlSolarisConsadm) persistentDevices() ([]any, error) {
	return c.devices("/usr/sbin/consadm -p")
}
