// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// tdnfUpdateinfoCmd lists the pending advisories of tdnf (Photon OS) from
// the repository metadata it has cached, like the dnf and yum commands do.
// --info adds NeedsReboot to --list's fields.
const tdnfUpdateinfoCmd = cLocaleEnv + "tdnf -C -j updateinfo --info"

// tdnfNoCache is what tdnf prints, on stdout and with exit status 0, for
// each repository it has no metadata for when run with -C. It then reports
// "0 updates" as if nothing were pending.
const tdnfNoCache = "cache only is set, but no repo data found"

// TdnfUpdateManager reports the pending advisories of tdnf systems (Photon OS).
type TdnfUpdateManager struct {
	conn shared.Connection
}

func (m *TdnfUpdateManager) Name() string {
	return "TDNF Update Manager"
}

func (m *TdnfUpdateManager) Format() string {
	return RpmOSUpdateFormat
}

func (m *TdnfUpdateManager) List() ([]OperatingSystemUpdate, error) {
	cmd, err := m.conn.RunCommand(tdnfUpdateinfoCmd)
	if err != nil {
		return nil, fmt.Errorf("could not read advisories: %w", err)
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, fmt.Errorf("could not read advisories: %w", err)
	}
	stderr := readStderr(cmd)
	if cmd.ExitStatus != 0 {
		err := fmt.Errorf("tdnf exited with status %d: %s", cmd.ExitStatus, stderr)
		if plugin.StructuredErrors() && strings.Contains(stderr, "Permission denied") {
			return nil, llx.Forbidden(fmt.Errorf("cannot read advisories, tdnf was denied access: %w", err))
		}
		return nil, err
	}
	if strings.Contains(string(stdout), tdnfNoCache) || strings.Contains(stderr, tdnfNoCache) {
		err := fmt.Errorf("cannot read advisories, tdnf has no repository metadata cached (run `tdnf makecache` as root)")
		if plugin.StructuredErrors() {
			return nil, llx.NotFound(err)
		}
		return nil, err
	}
	return ParseTdnfUpdateinfoJSON(stdout)
}

// tdnfAdvisory is one entry of `tdnf -j updateinfo --info`, one per package
// an advisory updates.
type tdnfAdvisory struct {
	Type        string `json:"Type"`
	UpdateID    string `json:"UpdateID"`
	NeedsReboot bool   `json:"NeedsReboot"`
	Description string `json:"Description"`
}

// ParseTdnfUpdateinfoJSON reads `tdnf -j updateinfo --info`:
//
//	[{"Type":"Security","UpdateID":"patch:PHSA-2026-5.0-1098",
//	  "Updated":"2026-11-27 11:29:35","NeedsReboot":false,
//	  "Description":"Security fixes for {'CVE-2026-85091'}",
//	  "Packages":["zlib-1.3.2-2.ph5.aarch64.rpm"]}]
//
// The result has one entry per advisory, in the order first seen, named
// without tdnf's "patch:" prefix. tdnf has no severity.
func ParseTdnfUpdateinfoJSON(data []byte) ([]OperatingSystemUpdate, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil, nil
	}
	var entries []tdnfAdvisory
	if err := json.Unmarshal([]byte(text), &entries); err != nil {
		return nil, fmt.Errorf("could not parse the tdnf advisory list: %w", err)
	}
	var res []OperatingSystemUpdate
	index := map[string]int{}
	for _, e := range entries {
		name := strings.TrimPrefix(e.UpdateID, "patch:")
		if name == "" {
			continue
		}
		if i, ok := index[name]; ok {
			res[i].Restart = res[i].Restart || e.NeedsReboot
			continue
		}
		index[name] = len(res)
		res = append(res, OperatingSystemUpdate{
			ID:              name,
			Name:            name,
			Description:     e.Description,
			Category:        strings.ToLower(e.Type),
			Restart:         e.NeedsReboot,
			Format:          RpmOSUpdateFormat,
			SeverityUnknown: true,
		})
	}
	return res, nil
}
