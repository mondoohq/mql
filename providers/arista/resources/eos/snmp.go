// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"errors"
	"fmt"
	"strings"
)

type showSnmp struct {
	Enabled bool `json:"enabled"`
}

func (s *showSnmp) GetCmd() string {
	return "show snmp"
}

func (eos *Eos) Snmp() (*showSnmp, error) {
	shRsp := &showSnmp{}

	handle, err := eos.node.GetHandle("json")
	if err != nil {
		return nil, err
	}
	err = handle.AddCommand(shRsp)
	if err != nil {
		return nil, err
	}

	if err := handle.Call(); err != nil {
		return nil, err
	}
	handle.Close()

	return shRsp, nil
}

type showSnmpNotifications struct {
	Notifications []Notification `json:"notifications"`
}

func (s *showSnmpNotifications) GetCmd() string {
	return "show snmp notification"
}

type Notification struct {
	Reason    string `json:"reason"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Component string `json:"component"`
}

func (eos *Eos) SnmpNotifications() ([]Notification, error) {
	shRsp := &showSnmpNotifications{}

	handle, err := eos.node.GetHandle("json")
	if err != nil {
		return nil, err
	}
	err = handle.AddCommand(shRsp)
	if err != nil {
		return nil, err
	}

	if err := handle.Call(); err != nil {
		return nil, err
	}
	handle.Close()

	return shRsp.Notifications, nil
}

// snmpChassisCmd reports the chassis identifier the SNMP agent answers with:
// the `snmp-server chassis-id` string when one is configured, the switch's
// serial number otherwise (EOS SNMP configuration guide).
const snmpChassisCmd = "show snmp v2-mib chassis"

type showSnmpChassis struct {
	ChassisID string `json:"chassisId"`
}

type showVersionSerial struct {
	SerialNumber string `json:"serialNumber"`
}

// SnmpChassisID returns the chassis identifier the device reports over SNMP.
//
// It asks the device (`show snmp v2-mib chassis`) rather than reading the
// running-config, which carries `no snmp-server chassis-id` when the
// identifier is left at its default, the switch's serial number. The JSON
// form answers `{"chassisId": "..."}`; when the device does not answer in
// JSON, the text form (`Chassis: <id>`) is read instead.
//
// Only when the device does not know the command at all does this fall back
// to what EOS documents the agent reports: configured, the value from the
// running-config, when set, and otherwise the serial number from
// `show version`. Any other failure is returned, never an empty identifier.
func (eos *Eos) SnmpChassisID(configured string) (string, error) {
	var out showSnmpChassis
	jsonErr := eos.runJSON(snmpChassisCmd, &out)
	if jsonErr == nil && out.ChassisID != "" {
		return out.ChassisID, nil
	}

	res, err := eos.runCommand(snmpChassisCmd, "text")
	if err == nil {
		text, _ := res["output"].(string)
		if id, ok := ParseSnmpChassis(text); ok {
			return id, nil
		}
		if jsonErr != nil {
			return "", fmt.Errorf("could not read %q: %w", snmpChassisCmd, jsonErr)
		}
		return "", fmt.Errorf("could not read %q: device reported no chassis identifier", snmpChassisCmd)
	}
	if !commandUnavailable(err) {
		return "", fmt.Errorf("could not read %q: %w", snmpChassisCmd, err)
	}

	if configured != "" {
		return configured, nil
	}
	var ver showVersionSerial
	if err := eos.runJSON("show version", &ver); err != nil {
		return "", fmt.Errorf("could not read the serial number reported as the SNMP chassis identifier: %w", err)
	}
	if ver.SerialNumber == "" {
		return "", errors.New("could not read the serial number reported as the SNMP chassis identifier: show version returned none")
	}
	return ver.SerialNumber, nil
}

// commandUnavailable reports whether the device rejected the command as one
// it does not have, rather than failing to run it.
func commandUnavailable(err error) bool {
	return refusedWith(err, "Invalid input") || refusedWith(err, "Unavailable command")
}

// ParseSnmpChassis reads the identifier from the text form of
// `show snmp v2-mib chassis`:
//
//	Chassis: JPE12345678
//
// It reports false when the output carries no non-empty `Chassis:` line.
func ParseSnmpChassis(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Chassis:")
		if !ok {
			continue
		}
		if id := strings.TrimSpace(rest); id != "" {
			return id, true
		}
	}
	return "", false
}
