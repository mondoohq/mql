// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// elevatedUnixCommand prints the effective user ID. It runs through the
// connection like every other command, so under sudo or doas it reports the
// identity that commands and file reads get. /usr/bin/id on Solaris 11.4
// accepts -u (id(8)).
const elevatedUnixCommand = "id -u"

// elevatedWindowsScript prints True for a token that holds the enabled
// BUILTIN\Administrators group: an elevated administrator or LocalSystem. A
// token User Account Control filtered carries the group as deny-only and
// prints False.
const elevatedWindowsScript = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"

func (p *mqlOsBase) elevated() (bool, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	// Container images and filesystem snapshots run no commands, so there is
	// no scanning identity on the asset to report.
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		p.Elevated.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	pf := conn.Asset().GetPlatform()
	switch {
	case pf.IsFamily("windows"):
		out, err := runElevatedCommand(p.MqlRuntime, powershell.Encode(elevatedWindowsScript))
		if err != nil {
			return false, err
		}
		return parseWindowsElevated(out)
	case pf.IsFamily("unix"):
		out, err := runElevatedCommand(p.MqlRuntime, elevatedUnixCommand)
		if err != nil {
			return false, err
		}
		return parseUnixElevated(out)
	default:
		return false, llx.NotApplicable(fmt.Errorf("os.base.elevated is not supported on %s", pf.GetName()))
	}
}

// runElevatedCommand runs a command through the command resource and returns
// its standard output. A non-zero exit is an unclassified error carrying
// stderr.
func runElevatedCommand(runtime *plugin.Runtime, command string) (string, error) {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(command),
	})
	if err != nil {
		return "", err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return "", stdout.Error
	}
	if exit.Data != 0 {
		stderr := cmd.GetStderr()
		if stderr.Error != nil {
			return "", stderr.Error
		}
		return "", fmt.Errorf("cannot determine privileges: exit %d: %s", exit.Data, strings.TrimSpace(stderr.Data))
	}
	return stdout.Data, nil
}

// parseUnixElevated reads the output of `id -u`: one decimal user ID.
func parseUnixElevated(out string) (bool, error) {
	s := strings.TrimSpace(out)
	uid, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return false, llx.MalformedData(fmt.Errorf("unexpected output of %q: %q", elevatedUnixCommand, s))
	}
	return uid == 0, nil
}

// parseWindowsElevated reads the boolean PowerShell prints for
// elevatedWindowsScript.
func parseWindowsElevated(out string) (bool, error) {
	switch strings.TrimSpace(out) {
	case "True":
		return true, nil
	case "False":
		return false, nil
	}
	return false, llx.MalformedData(errors.New("unexpected output of the Windows administrator role check: " + strconv.Quote(strings.TrimSpace(out))))
}
