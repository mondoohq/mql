// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
)

const (
	DebOSUpdateFormat = "deb"

	// AptCategorySecurity is the category of an upgrade whose candidate
	// comes from a security suite.
	AptCategorySecurity = "security"
	// AptCategoryUpdates is the category of every other upgrade.
	AptCategoryUpdates = "updates"
)

const (
	// aptListUpgradableCmd lists every installed package with a newer
	// candidate, from the package indexes apt already has. It never refreshes
	// them, so it needs no network and no root. LC_ALL=C keeps the
	// "[upgradable from: ...]" marker untranslated.
	aptListUpgradableCmd = "LC_ALL=C apt list --upgradable"
	// aptPolicyCmd lists the package files apt has read into its cache.
	aptPolicyCmd = "LC_ALL=C apt-cache policy"
)

// AptUpdateManager reports the pending package upgrades of Debian, Ubuntu and
// their derivatives. apt has no advisories: Debian and Ubuntu ship every fix,
// security fixes included, as a new version of the package. Each upgradable
// package is one update, and the suite its candidate comes from tells a
// security fix (bookworm-security, noble-security) from any other upgrade.
type AptUpdateManager struct {
	conn shared.Connection
}

func (aum *AptUpdateManager) Name() string {
	return "APT Update Manager"
}

func (aum *AptUpdateManager) Format() string {
	return DebOSUpdateFormat
}

func (aum *AptUpdateManager) List() ([]OperatingSystemUpdate, error) {
	cmd, err := aum.conn.RunCommand(aptListUpgradableCmd)
	if err != nil {
		return nil, fmt.Errorf("could not list upgradable packages: %w", err)
	}
	if cmd.ExitStatus == 127 {
		return nil, errors.New("apt is not installed, cannot list upgradable packages")
	}
	if cmd.ExitStatus != 0 {
		return nil, aptFailure("apt list --upgradable", cmd)
	}
	res, err := ParseAptUpgradable(cmd.Stdout)
	if err != nil {
		return nil, err
	}
	if len(res) > 0 {
		return res, nil
	}

	// Nothing upgradable is only the answer when apt has package indexes to
	// compare against. A container image or a fresh cloud image ships with
	// an empty /var/lib/apt/lists, where every installed package is its own
	// only candidate.
	policy, err := aum.conn.RunCommand(aptPolicyCmd)
	if err != nil {
		return nil, fmt.Errorf("could not read apt-cache policy: %w", err)
	}
	if policy.ExitStatus != 0 {
		return nil, aptFailure("apt-cache policy", policy)
	}
	ok, err := packages.AptHasPackageIndexes(policy.Stdout)
	if err != nil {
		return nil, err
	}
	if !ok {
		err := errors.New("apt has no package indexes, run apt-get update as root")
		if plugin.StructuredErrors() {
			return nil, llx.NotFound(err)
		}
		return nil, err
	}
	return res, nil
}

// aptFailure turns a failed apt command into an error. apt prints
// "Permission denied" when it cannot open its cache or lock files.
func aptFailure(name string, cmd *shared.Command) error {
	msg := readStderr(cmd)
	err := fmt.Errorf("%s exited with status %d", name, cmd.ExitStatus)
	if msg != "" {
		err = fmt.Errorf("%s exited with status %d: %s", name, cmd.ExitStatus, msg)
	}
	if plugin.StructuredErrors() && strings.Contains(msg, "Permission denied") {
		return llx.Forbidden(err)
	}
	return err
}

// ParseAptUpgradable reads `apt list --upgradable`:
//
//	apt/noble-updates,noble-security 2.8.4ubuntu0.1 arm64 [upgradable from: 2.7.14build2]
//	base-files/oldstable 12.4+deb12u15 arm64 [upgradable from: 12.4+deb12u1]
//
// The second part of the first column lists the suites that carry the
// candidate. A candidate in any "-security" suite (Debian's bookworm-security
// or stable-security, Ubuntu's noble-security and its ESM noble-apps-security
// and noble-infra-security) makes the update a security update.
//
// A multi-arch package installed for two architectures appears on two lines;
// it is one update, a security update if either line is.
func ParseAptUpgradable(input io.Reader) ([]OperatingSystemUpdate, error) {
	var res []OperatingSystemUpdate
	index := map[string]int{}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(nil, 1024*1024)
	for scanner.Scan() {
		m := packages.APT_LIST_UPGRADABLE_REGEX.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		name := m[1]
		if i := strings.IndexByte(name, ':'); i > 0 {
			name = name[:i]
		}
		category := AptCategoryUpdates
		if isSecuritySuite(m[2]) {
			category = AptCategorySecurity
		}

		if i, ok := index[name]; ok {
			if category == AptCategorySecurity {
				res[i].Category = AptCategorySecurity
			}
			continue
		}
		index[name] = len(res)
		res = append(res, OperatingSystemUpdate{
			ID:              name,
			Name:            name,
			Version:         m[3],
			Category:        category,
			Format:          DebOSUpdateFormat,
			RestartUnknown:  true,
			SeverityUnknown: true,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("could not read the apt upgradable list to its end: %w", err)
	}
	return res, nil
}

// isSecuritySuite reports whether a comma-separated suite list from apt list
// includes a security suite.
func isSecuritySuite(suites string) bool {
	for s := range strings.SplitSeq(suites, ",") {
		if strings.HasSuffix(s, "-security") {
			return true
		}
	}
	return false
}
