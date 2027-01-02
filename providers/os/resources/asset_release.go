// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

var (
	windowsServerTitle = regexp.MustCompile(`\bWindows Server (\d{2}H\d|\d{4}(?: R2)?)\b`)

	// Captures what follows the product name and its version.
	windowsEditionTitle = regexp.MustCompile(`\bWindows (?:Server(?: (?:\d{2}H\d|\d{4}(?: R2)?))?|\d+(?:\.\d+)?|Vista|XP)\b(.*)$`)

	// Older titles carry a trademark sign: "Windows Server (R) 2008 Standard".
	windowsTrademarks = strings.NewReplacer("®", "", "(R)", "", "(r)", "")
)

// windowsReleaseByBuild covers the builds that predate the DisplayVersion
// registry value. Windows writes that value since 20H2, so this list is
// complete and newer builds don't belong here.
var windowsReleaseByBuild = map[string]string{
	"10240": "1507",
	"10586": "1511",
	"14393": "1607",
	"15063": "1703",
	"16299": "1709",
	"17134": "1803",
	"17763": "1809",
	"18362": "1903",
	"18363": "1909",
	"19041": "2004",
}

func (a *mqlAsset) releaseName() (string, error) {
	name := windowsReleaseName(a.connectionPlatform())
	if name == "" {
		a.ReleaseName.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return name, nil
}

func (a *mqlAsset) releaseEdition() (string, error) {
	edition := windowsReleaseEdition(a.connectionPlatform())
	if edition == "" {
		a.ReleaseEdition.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return edition, nil
}

func (a *mqlAsset) connectionPlatform() *inventory.Platform {
	conn, ok := a.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil
	}
	return conn.Asset().GetPlatform()
}

// normalizeWindowsTitle drops trademark signs and repeated spaces.
func normalizeWindowsTitle(title string) string {
	return strings.Join(strings.Fields(windowsTrademarks.Replace(title)), " ")
}

// windowsReleaseName returns "" if the platform is not Windows or its release
// is unknown.
func windowsReleaseName(pf *inventory.Platform) string {
	if pf == nil || pf.Name != "windows" {
		return ""
	}

	// Long-term servicing releases of Windows Server are known by their year,
	// although they report a display version too (Windows Server 2022 says 21H2).
	// Semi-Annual Channel titles have no year: "Windows Server Datacenter".
	if m := windowsServerTitle.FindStringSubmatch(normalizeWindowsTitle(pf.Title)); m != nil {
		return m[1]
	}

	if release := pf.Labels["windows.mondoo.com/display-version"]; release != "" {
		return release
	}
	return windowsReleaseByBuild[pf.Version]
}

// windowsReleaseEdition returns "" if the platform is not Windows or its title
// does not name an edition.
func windowsReleaseEdition(pf *inventory.Platform) string {
	if pf == nil || pf.Name != "windows" {
		return ""
	}

	m := windowsEditionTitle.FindStringSubmatch(normalizeWindowsTitle(pf.Title))
	if m == nil {
		return ""
	}
	// The registry says "Datacenter Azure Edition", WMI "Datacenter: Azure Edition".
	return strings.TrimSpace(strings.ReplaceAll(m[1], ":", ""))
}
