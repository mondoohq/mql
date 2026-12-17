// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package reboot

import (
	"io"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

const (
	WindowsTestComponentServicesReboot = "Test-Path -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'"
	WindowsTestWsusReboot              = "Test-Path -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'"
)

// rebootPendingKeys are the keys the two commands above test, as the native
// registry reader names them. Either one means a reboot is pending.
var rebootPendingKeys = []string{
	`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
	`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
}

// WinReboot checks if the windows instance requires a reboot
// Excellent resources:
// https://devblogs.microsoft.com/scripting/determine-pending-reboot-statuspowershell-style-part-1/
// https://devblogs.microsoft.com/scripting/determine-pending-reboot-statuspowershell-style-part-2/
// Brian Wilhite powershell implementation:
// https://github.com/bcwilhite/PendingReboot
type WinReboot struct {
	conn shared.Connection
}

func (s *WinReboot) Name() string {
	return "Windows Reboot"
}

func (s *WinReboot) RebootPending() (bool, error) {
	if shared.WindowsNative(s.conn) {
		done := shared.NativeCall("reboot")
		pending, err := anyKeyExists(registry.NativeRegistryKeyExists, rebootPendingKeys)
		done(err)
		if err == nil {
			return pending, nil
		}
		shared.NativeFallback("reboot", err)
		log.Debug().Err(err).Msg("could not read the pending reboot natively, falling back to PowerShell")
	}
	return s.powershellRebootPending()
}

// anyKeyExists reports whether one of the keys exists. A key that cannot be
// checked is an error, unless another one exists.
func anyKeyExists(exists func(string) (bool, error), keys []string) (bool, error) {
	var firstErr error
	for _, key := range keys {
		ok, err := exists(key)
		if ok {
			return true, nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return false, firstErr
}

func (s *WinReboot) powershellRebootPending() (bool, error) {
	isRebootrequired := false

	// Query the Component Based Servicing Reg Key
	cmd, err := s.conn.RunCommand(powershell.Wrap(WindowsTestComponentServicesReboot))
	if err != nil {
		return false, err
	}

	content, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return false, err
	}

	if strings.TrimSpace(strings.ToLower(string(content))) == "true" {
		isRebootrequired = true
	}

	// Query WUAU from the registry
	cmd, err = s.conn.RunCommand(powershell.Wrap(WindowsTestWsusReboot))
	if err != nil {
		return false, err
	}

	content, err = io.ReadAll(cmd.Stdout)
	if err != nil {
		return false, err
	}

	if strings.TrimSpace(strings.ToLower(string(content))) == "true" {
		isRebootrequired = true
	}

	// Query PendingFileRenameOperations from the registry
	// Note: we are not using it since its also used by non-OS specific apps

	return isRebootrequired, nil
}
