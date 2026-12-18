// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

// requireSolaris returns a not-applicable error on any platform but Oracle
// Solaris: the solaris.* administration resources read files and commands
// only Solaris has.
func requireSolaris(runtime *plugin.Runtime, resource string) error {
	conn := runtime.Connection.(shared.Connection)
	if pf := conn.Asset().GetPlatform(); pf != nil && pf.Name == "solaris" {
		return nil
	}
	return llx.NotApplicable(errors.New(resource + " is only available on Oracle Solaris"))
}

// runSolarisCommand runs a command and returns its standard output. A
// non-zero exit is an error carrying stderr, classified by solarisCommandError.
func runSolarisCommand(runtime *plugin.Runtime, command string) (string, error) {
	res, err := execSolarisCommand(runtime, command)
	if err != nil {
		return "", err
	}
	if res.exit != 0 {
		return "", solarisCommandError(command, res.exit, res.stderr)
	}
	return res.stdout, nil
}

type solarisCommandResult struct {
	stdout string
	stderr string
	exit   int64
}

// execSolarisCommand runs a command and returns its output and exit code,
// for callers that read stderr before deciding whether the run failed.
func execSolarisCommand(runtime *plugin.Runtime, command string) (solarisCommandResult, error) {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(command),
	})
	if err != nil {
		return solarisCommandResult{}, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return solarisCommandResult{}, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return solarisCommandResult{}, stdout.Error
	}
	stderr := cmd.GetStderr()
	if stderr.Error != nil {
		return solarisCommandResult{}, stderr.Error
	}
	return solarisCommandResult{stdout: stdout.Data, stderr: stderr.Data, exit: exit.Data}, nil
}

// solarisCommandError builds the error of a failed command. auditconfig
// refuses a user without the Audit Configuration rights profile with
// "insufficient privileges" and ipadm with "Insufficient user
// authorizations"; Solaris prints EPERM as "Not owner" and EACCES as
// "Permission denied" (Intro(2)); consadm refuses a user who is not root
// with "must be root to run this program". Those are refusals. Anything else is
// returned unclassified.
func solarisCommandError(command string, exit int64, stderr string) error {
	err := fmt.Errorf("%q exited with %d: %s", command, exit, strings.TrimSpace(stderr))
	lower := strings.ToLower(stderr)
	for _, refusal := range []string{"insufficient privilege", "insufficient user authorization", "not owner", "permission denied", "must be root"} {
		if strings.Contains(lower, refusal) {
			return llx.Forbidden(err)
		}
	}
	return err
}

// readSolarisDefaults reads a KEY=value file such as /etc/default/login.
func readSolarisDefaults(runtime *plugin.Runtime, path string, foldCase bool) (*solarisadmin.Defaults, error) {
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	file := f.(*mqlFile)
	exists := file.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		return nil, llx.NotFound(fmt.Errorf("%s does not exist", path))
	}
	content := file.GetContent()
	if content.Error != nil {
		return nil, content.Error
	}
	return solarisadmin.ParseDefaults(content.Data, foldCase), nil
}
