// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/aix"
)

// inetdProcessNames are the process names of the inetd super-servers whose
// configuration inetd.config reads: openbsd-inetd and the BSD inetd run as
// inetd, GNU inetutils' inetd as installed on Debian and Ubuntu runs as
// inetutils-inetd.
var inetdProcessNames = map[string]bool{
	"inetd":           true,
	"inetutils-inetd": true,
}

// aixSrcNotOnFile is the lssrc message for a subsystem that is not defined.
const aixSrcNotOnFile = "0513-085"

func (i *mqlInetd) id() (string, error) {
	return "inetd", nil
}

func (i *mqlInetd) commandConn() (shared.Connection, error) {
	conn, ok := i.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, llx.NotApplicable(errors.New("the running inetd can only be read from a running system, and this connection cannot run commands"))
	}
	return conn, nil
}

func inetdOnAix(conn shared.Connection) bool {
	pf := conn.Asset().GetPlatform()
	return pf != nil && pf.Name == "aix"
}

func inetdOnSolaris(conn shared.Connection) bool {
	pf := conn.Asset().GetPlatform()
	return pf != nil && pf.IsFamily("solaris")
}

func (i *mqlInetd) running() (bool, error) {
	conn, err := i.commandConn()
	if err != nil {
		return false, err
	}
	if inetdOnAix(conn) {
		status, err := i.aixStatus()
		if err != nil {
			return false, err
		}
		return status == "active", nil
	}
	return i.processRunning()
}

// aixStatus returns the SRC status of inetd, such as active or inoperative,
// and an empty string when inetd is not defined as a subsystem.
func (i *mqlInetd) aixStatus() (string, error) {
	stdout, stderr, err := runAixCommand(i.MqlRuntime, "lssrc -s inetd")
	if err != nil {
		if strings.Contains(stderr, aixSrcNotOnFile) || strings.Contains(stdout, aixSrcNotOnFile) {
			return "", nil
		}
		return "", err
	}
	status, ok := aix.SrcSubsystemStatus(stdout, "inetd")
	if !ok {
		return "", fmt.Errorf("lssrc -s inetd did not list inetd: %q", strings.TrimSpace(stdout))
	}
	return status, nil
}

// processRunning reports whether an inetd process runs.
func (i *mqlInetd) processRunning() (bool, error) {
	raw, err := CreateResource(i.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		return false, err
	}
	list := raw.(*mqlProcesses).GetList()
	if list.Error != nil {
		return false, list.Error
	}
	for _, x := range list.Data {
		proc, ok := x.(*mqlProcess)
		if !ok {
			continue
		}
		exe := proc.GetExecutable()
		if exe.Error != nil {
			continue
		}
		if !inetdProcessNames[path.Base(exe.Data)] {
			continue
		}
		// an exited inetd its parent has not reaped serves nothing
		if state := proc.GetState(); state.Error == nil && isZombieState(state.Data) {
			continue
		}
		return true, nil
	}
	return false, nil
}

// isZombieState reports whether a process state, such as "Z (zombie)" from
// /proc or "Z" from ps, is a zombie.
func isZombieState(state string) bool {
	return strings.HasPrefix(state, "Z") || strings.EqualFold(state, "zombie")
}

func (i *mqlInetd) services() ([]any, error) {
	conn, err := i.commandConn()
	if err != nil {
		return nil, err
	}
	switch {
	case inetdOnAix(conn):
		return i.aixServices()
	case inetdOnSolaris(conn):
		return nil, llx.NotApplicable(errors.New("inetd services on Solaris are SMF services, read them with the service resource"))
	}

	running := i.GetRunning()
	if running.Error != nil {
		return nil, running.Error
	}
	if !running.Data {
		return []any{}, nil
	}
	return i.configuredServices()
}

// aixServices reads the subservers of the running inetd from
// `lssrc -ls inetd`.
func (i *mqlInetd) aixServices() ([]any, error) {
	status, err := i.aixStatus()
	if err != nil {
		return nil, err
	}
	if status != "active" {
		return []any{}, nil
	}
	stdout, _, err := runAixCommand(i.MqlRuntime, "lssrc -ls inetd")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for idx, s := range aix.ParseInetdSubservers(stdout) {
		o, err := CreateResource(i.MqlRuntime, "inetd.service", map[string]*llx.RawData{
			"__id":      llx.StringData(fmt.Sprintf("inetd.service/%d/%s", idx, s.Name)),
			"name":      llx.StringData(s.Name),
			"command":   llx.StringData(s.Command),
			"arguments": llx.StringData(s.Description),
			"active":    llx.BoolData(s.Status == "active"),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

// configuredServices returns the entries of the default inetd configuration
// as the services of the running inetd.
func (i *mqlInetd) configuredServices() ([]any, error) {
	raw, err := CreateResource(i.MqlRuntime, "inetd.config", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	entries := raw.(*mqlInetdConfig).GetEntries()
	if entries.Error != nil {
		return nil, entries.Error
	}
	res := []any{}
	for idx, x := range entries.Data {
		e := x.(*mqlInetdConfigEntry)
		o, err := CreateResource(i.MqlRuntime, "inetd.service", map[string]*llx.RawData{
			"__id":      llx.StringData(fmt.Sprintf("inetd.service/%d/%s", idx, e.Name.Data)),
			"name":      llx.StringData(e.Name.Data),
			"command":   llx.StringData(e.Server.Data),
			"arguments": llx.StringData(e.Arguments.Data),
			"active":    llx.BoolData(true),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}
