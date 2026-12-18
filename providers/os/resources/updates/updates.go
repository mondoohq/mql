// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"errors"
	"slices"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

type OperatingSystemUpdate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Restart     bool   `json:"restart"`
	Format      string `json:"format"`

	// RestartUnknown is set when the update manager does not say whether the
	// update needs a restart (dnf, yum and apt), so restart is null rather
	// than false.
	RestartUnknown bool `json:"-"`
	// SeverityUnknown is set when the update manager has no notion of
	// severity (apt), so severity is null rather than empty.
	SeverityUnknown bool `json:"-"`
}

type OperatingSystemUpdateManager interface {
	Name() string
	List() ([]OperatingSystemUpdate, error)
}

// ResolveSystemUpdateManager picks the update manager for the platform: zypper
// patches on SUSE, dnf or yum advisories on the Red Hat family, Amazon Linux
// and openEuler, tdnf advisories on Photon OS, apt upgrades on the Debian
// family, Windows Update and macOS software update.
func ResolveSystemUpdateManager(conn shared.Connection) (OperatingSystemUpdateManager, error) {
	pf := conn.Asset().Platform
	if pf == nil {
		return nil, errors.New("cannot find OS information for os updates")
	}

	switch {
	case pf.IsFamily("suse") || slices.Contains(suseUpdatePlatforms, pf.Name):
		return &SuseUpdateManager{conn: conn}, nil
	case pf.IsFamily("redhat") || pf.IsFamily("euler") || pf.Name == "amazonlinux":
		return &DnfUpdateManager{conn: conn}, nil
	case pf.Name == "photon":
		return &TdnfUpdateManager{conn: conn}, nil
	case pf.IsFamily("debian"):
		return &AptUpdateManager{conn: conn}, nil
	case pf.Name == "windows":
		return &WindowsUpdateManager{conn: conn}, nil
	case pf.Name == "macos":
		return &MacosUpdateManager{conn: conn}, nil
	}
	return nil, errors.New("your platform is not supported by os updates resource")
}

// suseUpdatePlatforms are the SUSE platforms matched by name before the
// family was used; kept so none of them can drop out.
var suseUpdatePlatforms = []string{"opensuse", "sles", "opensuse-leap", "opensuse-tumbleweed", "opensuse-microos", "opensuse-leap-micro", "suse-microos"}
