// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package macos

import "strings"

type SystemSetupCmdOutput struct{}

func (s SystemSetupCmdOutput) ParseDate(in string) string {
	// systemsetup -getdate emits a bare date (e.g. "6/23/2026") with no label,
	// unlike its sibling getters, so there's no prefix to strip.
	return strings.TrimSpace(in)
}

func (s SystemSetupCmdOutput) ParseTime(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Time:"))
}

func (s SystemSetupCmdOutput) ParseTimeZone(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Time Zone:"))
}

func (s SystemSetupCmdOutput) ParseUsingNetworktTime(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Network Time:"))
}

func (s SystemSetupCmdOutput) ParseNetworkTimeServer(in string) string {
	return nullToEmpty(strings.TrimSpace(strings.TrimPrefix(in, "Network Time Server:")))
}

// ParseStartupDisk reads `systemsetup -getstartupdisk`, which prints
// `(null)` when it cannot name the startup disk.
func (s SystemSetupCmdOutput) ParseStartupDisk(in string) string {
	return nullToEmpty(strings.TrimSpace(in))
}

// nullToEmpty maps the `(null)` systemsetup prints for an unset value to "".
func nullToEmpty(v string) string {
	if v == "(null)" {
		return ""
	}
	return v
}

func (s SystemSetupCmdOutput) ParseSleep(in string) []string {
	entries := strings.Split(strings.TrimSpace(in), "\n")
	for i := range entries {
		entries[i] = strings.TrimSpace(strings.TrimPrefix(entries[i], "Sleep:"))
	}
	return entries
}

func (s SystemSetupCmdOutput) ParseDisplaySleep(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Display Sleep:"))
}

func (s SystemSetupCmdOutput) ParseHardDiskSleep(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Hard Disk Sleep:"))
}

func (s SystemSetupCmdOutput) ParseWakeOnModem(in string) string {
	data := strings.TrimSpace(strings.TrimPrefix(in, "Wake On Modem:"))
	data = strings.TrimSuffix(data, ".")
	return data
}

func (s SystemSetupCmdOutput) ParseWakeOnNetwork(in string) string {
	data := strings.TrimSpace(strings.TrimPrefix(in, "Wake On Network Access:"))
	data = strings.TrimSuffix(data, ".")
	return data
}

func (s SystemSetupCmdOutput) ParseRestartPowerFailure(in string) string {
	data := strings.TrimSpace(strings.TrimPrefix(in, "Restart After Power Failure:"))
	data = strings.TrimSuffix(data, ".")
	return data
}

func (s SystemSetupCmdOutput) ParseRestartFreeze(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Restart After Freeze:"))
}

func (s SystemSetupCmdOutput) ParseAllowPowerButtonToSleep(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "getAllowPowerButtonToSleepComputer:"))
}

func (s SystemSetupCmdOutput) ParseRemoteLogin(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Remote Login:"))
}

func (s SystemSetupCmdOutput) ParseRemoteAppleEvents(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Remote Apple Events:"))
}

func (s SystemSetupCmdOutput) ParseComputerName(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Computer Name:"))
}

func (s SystemSetupCmdOutput) ParseLocalSubnetname(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "Local Subnet Name:"))
}

func (s SystemSetupCmdOutput) ParseWaitForStartupAfterPowerFailure(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "getwaitforstartupafterpowerfailure:"))
}

func (s SystemSetupCmdOutput) ParseDisableKeyboardWhenEnclosureLockIsEngaged(in string) string {
	return strings.TrimSpace(strings.TrimPrefix(in, "getdisablekeyboardwhenenclosurelockisengaged:"))
}
