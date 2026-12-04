// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	RpmOSUpdateFormat = "rpm"
)

// rpmUpdateTool is the advisory-aware package manager found on the host.
type rpmUpdateTool string

const (
	toolDnf5 rpmUpdateTool = "dnf5"
	toolDnf4 rpmUpdateTool = "dnf"
	toolYum  rpmUpdateTool = "yum"
)

// rpmUpdateToolProbe prints the first of dnf5, dnf and yum on the PATH. dnf5
// comes first because Fedora 41 and later ship it as `dnf` as well, and its
// output differs from dnf4's. RHEL 8 and later point `yum` at dnf, so yum is
// only chosen where it is the real yum 3 (RHEL 7, Amazon Linux 2).
const rpmUpdateToolProbe = "for t in dnf5 dnf yum; do if command -v $t >/dev/null 2>&1; then echo $t; exit 0; fi; done; exit 127"

// cLocaleEnv keeps dnf's and yum's labels untranslated. Both are Python or
// gettext based, which read LANGUAGE before LC_ALL.
const cLocaleEnv = "env LANGUAGE= LC_ALL=C LANG=C "

// The advisory commands all run with -C (--cacheonly): they read the
// repository metadata dnf or yum already has and never download it. Without
// it, dnf refreshes expired metadata first, which needs network access and
// waits on its connect timeouts and retries when the repositories are
// unreachable, and as non-root it cannot read RHUI client certificates. The
// cache the host's own dnf-makecache timer or last dnf run left is what this
// reports, even if expired. With no cache at all, dnf fails ("Cache-only
// enabled but no cache for ..."), which is reported as an error rather than
// as "no updates". yum 3 downloads metadata even with -C when it has none.
var rpmUpdateCommands = map[rpmUpdateTool]string{
	// dnf5 `advisory list`, JSON output added in dnf5 5.2
	toolDnf5: cLocaleEnv + "dnf5 -q -C advisory list --available --json",
	// dnf4 `updateinfo list` (dnf/cli/commands/updateinfo.py)
	toolDnf4: cLocaleEnv + "dnf -q -C updateinfo list --available",
	// yum 3 `updateinfo list`; its default lists the advisories for
	// installed packages that have an update
	toolYum: cLocaleEnv + "yum -q -C updateinfo list",
}

// DnfUpdateManager reports the pending advisories (errata) of dnf and yum
// systems: Red Hat Enterprise Linux and its rebuilds, Fedora, Amazon Linux,
// openEuler.
type DnfUpdateManager struct {
	conn shared.Connection
}

func (dnfm *DnfUpdateManager) Name() string {
	return "DNF Update Manager"
}

func (dnfm *DnfUpdateManager) Format() string {
	return RpmOSUpdateFormat
}

func (dnfm *DnfUpdateManager) List() ([]OperatingSystemUpdate, error) {
	probe, err := dnfm.conn.RunCommand(rpmUpdateToolProbe)
	if err != nil {
		return nil, fmt.Errorf("could not find dnf or yum: %w", err)
	}
	out, _ := io.ReadAll(probe.Stdout)
	tool := rpmUpdateTool(strings.TrimSpace(string(out)))
	command, ok := rpmUpdateCommands[tool]
	if probe.ExitStatus != 0 || !ok {
		return nil, errors.New("neither dnf nor yum is installed, cannot read advisories")
	}

	cmd, err := dnfm.conn.RunCommand(command)
	if err != nil {
		return nil, fmt.Errorf("could not read advisories: %w", err)
	}
	if cmd.ExitStatus != 0 {
		return nil, classifyRpmUpdateFailure(string(tool), cmd)
	}

	if tool == toolDnf5 {
		return ParseDnf5AdvisoryJSON(cmd.Stdout)
	}
	// dnf4 and yum 3 print the same three columns
	return ParseDnfUpdateinfoList(cmd.Stdout)
}

// maxStderr caps how much of a tool's stderr goes into an error.
const maxStderr = 512

func readStderr(cmd *shared.Command) string {
	if cmd.Stderr == nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(cmd.Stderr, 64*1024))
	if err != nil {
		return ""
	}
	msg := strings.TrimSpace(string(b))
	if len(msg) > maxStderr {
		msg = strings.ToValidUTF8(msg[:maxStderr], "") + "..."
	}
	return msg
}

// classifyRpmUpdateFailure turns a failed advisory command into an error,
// classified by what dnf or yum said:
//
//   - "Permission denied" is a refusal: dnf5 cannot create its state
//     directory, or yum 3 cannot create its cache as non-root.
//   - "Cache-only enabled but no cache" means there is no metadata to read
//     until dnf has refreshed it once (`dnf makecache` as root).
func classifyRpmUpdateFailure(tool string, cmd *shared.Command) error {
	msg := readStderr(cmd)
	err := fmt.Errorf("%s exited with status %d", tool, cmd.ExitStatus)
	if msg != "" {
		err = fmt.Errorf("%s exited with status %d: %s", tool, cmd.ExitStatus, msg)
	}
	if !plugin.StructuredErrors() {
		return err
	}
	switch {
	case strings.Contains(msg, "Permission denied"):
		return llx.Forbidden(fmt.Errorf("cannot read advisories, %s was denied access: %w", tool, err))
	case strings.Contains(msg, "Cache-only enabled but no cache"):
		return llx.NotFound(fmt.Errorf("cannot read advisories, %s has no repository metadata cached (run `%s makecache` as root): %w", tool, tool, err))
	}
	return err
}

// dnfSecuritySuffix marks a security advisory in dnf4's and yum's list. dnf4
// prints "<Severity>/Sec." for Critical, Important, Moderate and Low, and
// "Unknown/Sec." for anything else (SECURITY2LABEL in
// dnf/cli/commands/updateinfo.py). yum 3 prints the severity the repository
// gives, lowercase on Amazon Linux 2 ("medium/Sec."), or a bare "security"
// when there is none.
const dnfSecuritySuffix = "/Sec."

// ParseDnfUpdateinfoList reads `dnf updateinfo list` (dnf4) and
// `yum updateinfo list` (yum 3). Each line is one package an advisory updates:
//
//	RLSA-2025:23343  Moderate/Sec.  binutils-2.35.2-67.el9_7.1.aarch64
//	RLBA-2024:9438   bugfix         alternatives-1.24-1.el9_5.1.aarch64
//	ALAS2-2026-4045 medium/Sec.    ca-certificates-2025.2.76-1.amzn2.0.4.noarch
//
// An advisory updating several packages has a line for each, so the result
// has one entry per advisory, in the order first seen. Lines that are not
// three columns (yum's "updateinfo list done", plugin chatter) are skipped.
func ParseDnfUpdateinfoList(input io.Reader) ([]OperatingSystemUpdate, error) {
	var res []OperatingSystemUpdate
	seen := map[string]bool{}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(nil, 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 {
			continue
		}
		id, label := fields[0], fields[1]
		category, severity, ok := parseDnfLabel(label)
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		res = append(res, OperatingSystemUpdate{
			ID:             id,
			Name:           id,
			Category:       category,
			Severity:       severity,
			Format:         RpmOSUpdateFormat,
			RestartUnknown: true,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("could not read the advisory list to its end: %w", err)
	}
	return res, nil
}

// dnfAdvisoryTypes are the advisory types dnf and yum print for a
// non-security advisory, plus dnf5's "unspecified" and dnf4's "unknown".
var dnfAdvisoryTypes = map[string]bool{
	"security":    true,
	"bugfix":      true,
	"enhancement": true,
	"newpackage":  true,
	"unspecified": true,
	"unknown":     true,
}

// parseDnfLabel splits the type column of dnf4's and yum's list into the
// advisory type and severity. Only security advisories carry a severity
// there.
func parseDnfLabel(label string) (category string, severity string, ok bool) {
	if sev, found := strings.CutSuffix(label, dnfSecuritySuffix); found {
		if sev == "" {
			return "", "", false
		}
		return "security", normalizeSeverity(sev), true
	}
	if dnfAdvisoryTypes[label] {
		return label, "", true
	}
	return "", "", false
}

// normalizeSeverity lowercases a severity so it matches zypper's
// ("important", "moderate"), and drops dnf's placeholders for none: "None"
// in the metadata, "Unknown" in dnf4's label.
func normalizeSeverity(sev string) string {
	s := strings.ToLower(strings.TrimSpace(sev))
	switch s {
	case "none", "unknown":
		return ""
	}
	return s
}

// dnf5Advisory is one package entry of `dnf5 advisory list --json`
// (dnf5/commands/advisory/advisory_list.cpp).
type dnf5Advisory struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Nevra    string `json:"nevra"`
}

// ParseDnf5AdvisoryJSON reads `dnf5 advisory list --json`, an array with one
// object per package an advisory updates:
//
//	{"name":"FEDORA-2025-4daec13254","type":"security","severity":"Low",
//	 "nevra":"curl-8.9.1-4.fc41.aarch64","buildtime":"2025-09-23 01:47:24"}
//
// The result has one entry per advisory, in the order first seen. With no
// advisory pending dnf5 prints an empty array.
func ParseDnf5AdvisoryJSON(input io.Reader) ([]OperatingSystemUpdate, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, fmt.Errorf("could not read the dnf5 advisory list: %w", err)
	}
	if strings.TrimSpace(string(data)) == "" {
		return nil, nil
	}
	var entries []dnf5Advisory
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("could not parse the dnf5 advisory list: %w", err)
	}

	var res []OperatingSystemUpdate
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Name == "" || seen[e.Name] {
			continue
		}
		seen[e.Name] = true
		res = append(res, OperatingSystemUpdate{
			ID:             e.Name,
			Name:           e.Name,
			Category:       strings.ToLower(e.Type),
			Severity:       normalizeSeverity(e.Severity),
			Format:         RpmOSUpdateFormat,
			RestartUnknown: true,
		})
	}
	return res, nil
}
