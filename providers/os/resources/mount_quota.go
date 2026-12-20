// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type mqlMountPointInternal struct {
	quotaOnce  sync.Once
	quotaState map[string]bool
	quotaRead  bool
	quotaErr   error
}

// quotaonCmd prints the quota state of one mount point. quotaon lives in
// sbin, which a non-root PATH may not include, and it needs no privileges
// to report the state. Its exit code counts the quota types that are on, so
// only 127 (not installed) means it did not answer.
func quotaonCmd(path string) string {
	return `PATH="$PATH:/usr/sbin:/sbin" quotaon -p ` + shared.ShellEscape(path)
}

// parseQuotaonState reads the output of `quotaon -p <mountpoint>`, one line
// per quota type:
//
//	user quota on /home (/dev/sdb1) is on
//
// It maps each type (user, group, project) to whether enforcement is on. A
// file system with no quota support prints nothing on stdout.
func parseQuotaonState(out string) map[string]bool {
	res := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		typ, rest, ok := strings.Cut(line, " quota on ")
		if !ok || rest == "" {
			continue
		}
		switch typ {
		case "user", "group", "project":
		default:
			continue
		}
		switch {
		case strings.HasSuffix(rest, " is on"):
			res[typ] = true
		case strings.HasSuffix(rest, " is off"):
			res[typ] = false
		}
	}
	return res
}

// readQuota runs quotaon once per mount point. It reports false when the
// state cannot be read on this asset, leaving every quota field null.
func (m *mqlMountPoint) readQuota() (map[string]bool, bool, error) {
	m.quotaOnce.Do(func() {
		conn := m.MqlRuntime.Connection.(shared.Connection)
		pf := conn.Asset().GetPlatform()
		if pf == nil || !pf.IsFamily("linux") || !conn.Capabilities().Has(shared.Capability_RunCommand) {
			return
		}
		// quotaon reports the mount it finds at the path, which for a mount
		// hidden by a later one is not this one.
		if !m.Mounted.Data || m.overmounted() {
			return
		}
		raw, err := CreateResource(m.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(quotaonCmd(m.Path.Data)),
		})
		if err != nil {
			m.quotaErr = err
			return
		}
		cmd := raw.(*mqlCommand)
		if exit := cmd.GetExitcode(); exit.Error != nil {
			m.quotaErr = exit.Error
			return
		} else if exit.Data == 127 {
			// quota tools are not installed
			return
		}
		stdout := cmd.GetStdout()
		if stdout.Error != nil {
			m.quotaErr = stdout.Error
			return
		}
		m.quotaState = parseQuotaonState(stdout.Data)
		m.quotaRead = true
	})
	return m.quotaState, m.quotaRead, m.quotaErr
}

func (m *mqlMountPoint) quotaEnabled(typ string, field *plugin.TValue[bool]) (bool, error) {
	state, read, err := m.readQuota()
	if err != nil {
		return false, fmt.Errorf("cannot read the quota state of %s: %w", m.Path.Data, err)
	}
	on, ok := state[typ]
	if !read || !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return on, nil
}

func (m *mqlMountPoint) userQuotaEnabled() (bool, error) {
	return m.quotaEnabled("user", &m.UserQuotaEnabled)
}

func (m *mqlMountPoint) groupQuotaEnabled() (bool, error) {
	return m.quotaEnabled("group", &m.GroupQuotaEnabled)
}

func (m *mqlMountPoint) projectQuotaEnabled() (bool, error) {
	return m.quotaEnabled("project", &m.ProjectQuotaEnabled)
}
