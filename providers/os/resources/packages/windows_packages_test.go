// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/spf13/afero"
	fsconn "go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/fsutil"
	"maps"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/cpe"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	winres "go.mondoo.com/mql/providers/os/resources/windows"
)

func TestWindowsAppPackagesParser(t *testing.T) {
	f, err := os.Open("./testdata/windows_packages.json")
	require.NoError(t, err)
	defer f.Close()

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.18363",
		Arch:    "x86",
		Family:  []string{"windows"},
	}
	pkgs, err := ParseWindowsAppPackages(pf, f)
	assert.Nil(t, err)
	assert.Equal(t, 19, len(pkgs), "detected the right amount of packages")

	p := findPkg(pkgs, "Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913")
	assert.Equal(t, Package{
		Name:    "Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913",
		Version: "14.28.29913.0",
		Arch:    "x86",
		Format:  "windows/app",
		PUrl:    `pkg:windows/windows/Microsoft%20Visual%20C%2B%2B%202015-2019%20Redistributable%20%28x86%29%20-%2014.28.29913@14.28.29913.0?arch=x86`,
		CPEs: []string{
			"cpe:2.3:a:microsoft_corporation:microsoft_visual_c\\+\\+_2015-2019_redistributable_\\(x86\\)_-_14.28.29913:14.28.29913.0:*:*:*:*:*:*:*",
		},
		Vendor: "Microsoft Corporation",
	}, p)

	// check empty return
	pkgs, err = ParseWindowsAppxPackages(pf, strings.NewReader(""))
	assert.Nil(t, err)
	assert.Equal(t, 0, len(pkgs), "detected the right amount of packages")
}

func TestWindowsAppPackagesParserWithPSPath(t *testing.T) {
	// Simulate a 64-bit system with packages from both native and Wow6432Node paths
	jsonData := `[
		{"DisplayName":"Microsoft .NET Runtime - 8.0.7 (x64)","DisplayVersion":"8.0.7.33813","Publisher":"Microsoft Corporation","EstimatedSize":1234,"InstallSource":null,"UninstallString":"uninstall-x64","InstallLocation":"","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}"},
		{"DisplayName":"Microsoft .NET Runtime - 8.0.7 (x86)","DisplayVersion":"8.0.7.33813","Publisher":"Microsoft Corporation","EstimatedSize":1234,"InstallSource":null,"UninstallString":"uninstall-x86","InstallLocation":"","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{def}"}
	]`

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.17763",
		Arch:    "amd64",
		Family:  []string{"windows"},
	}
	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(jsonData))
	require.NoError(t, err)
	require.Equal(t, 2, len(pkgs))

	x64Pkg := findPkg(pkgs, "Microsoft .NET Runtime - 8.0.7 (x64)")
	assert.Equal(t, "amd64", x64Pkg.Arch, "native path package should have platform arch")

	x86Pkg := findPkg(pkgs, "Microsoft .NET Runtime - 8.0.7 (x86)")
	assert.Equal(t, "x86", x86Pkg.Arch, "Wow6432Node path package should have x86 arch")
}

func TestWindowsAppxPackagesParserSkipsEmptyNames(t *testing.T) {
	pf := &inventory.Platform{Name: "windows", Arch: "x86", Family: []string{"windows"}}

	// the middle entry has an empty Name and must be omitted entirely,
	// not turned into a zero-value Package hole
	const data = `[
		{"Name":"Microsoft.WindowsCalculator","Version":"1.0.0.0","Architecture":0,"Publisher":"CN=Microsoft"},
		{"Name":"","Version":"","Architecture":0,"Publisher":""},
		{"Name":"Microsoft.WindowsStore","Version":"2.0.0.0","Architecture":0,"Publisher":"CN=Microsoft"}
	]`

	pkgs, err := ParseWindowsAppxPackages(pf, strings.NewReader(data))
	require.NoError(t, err)
	require.Equal(t, 2, len(pkgs), "empty-name entry should be skipped, no holes")
	for _, p := range pkgs {
		assert.NotEmpty(t, p.Name, "no empty/zero-value package should be present")
	}
}

func TestWindowsAppxPackagesParser(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Family: []string{"windows"},
		},
	}, mock.WithPath("./testdata/windows_2019.toml"))
	if err != nil {
		t.Fatal(err)
	}

	c, err := mock.RunCommand(powershell.Wrap(WINDOWS_QUERY_APPX_PACKAGES))
	if err != nil {
		t.Fatal(err)
	}

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.18363",
		Arch:    "x86",
		Family:  []string{"windows"},
	}

	// The purls below carry arch=neutral, not the host's x86: an
	// architecture-neutral appx has no architecture of its own, and reporting
	// the host's made Package.Arch and the purl disagree about one package
	// (https://github.com/mondoohq/mql/issues/10636).
	pkgs, err := ParseWindowsAppxPackages(pf, c.Stdout)
	require.NoError(t, err)
	require.Equal(t, 29, len(pkgs), "detected the right amount of packages")

	p := findPkg(pkgs, "Microsoft.Windows.Cortana")
	assert.Equal(t, Package{
		Name:    "Microsoft.Windows.Cortana",
		Version: "1.11.5.17763",
		Arch:    "neutral",
		Format:  "windows/appx",
		PUrl:    "pkg:appx/windows/Microsoft.Windows.Cortana@1.11.5.17763?arch=neutral",
		// TODO: this is a bug in the CPE generation, we need to extract the publisher from the package
		CPEs: []string{
			"cpe:2.3:a:cn\\=microsoft_corporation\\,_o\\=microsoft_corporation\\,_l\\=redmond\\,_s\\=washington\\,_c\\=us:microsoft.windows.cortana:1.11.5.17763:*:*:*:*:*:*:*",
		},
		Vendor: "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		// Get-AppxPackage -AllUsers carries no per-user owner, see toPackage.
		InstallScope: "machine",
	}, p)

	p = findPkg(pkgs, "Microsoft.MicrosoftEdge.Stable")
	assert.Equal(t, Package{
		Name:    "Microsoft.MicrosoftEdge.Stable",
		Version: "112.0.1722.39",
		Arch:    "neutral",
		Format:  "windows/appx",
		PUrl:    "pkg:appx/windows/Microsoft.MicrosoftEdge.Stable@112.0.1722.39?arch=neutral",
		// TODO: this is a bug in the CPE generation, we need to extract the publisher from the package
		CPEs: []string{
			"cpe:2.3:a:cn\\=microsoft_corporation\\,_o\\=microsoft_corporation\\,_l\\=redmond\\,_s\\=washington\\,_c\\=us:microsoft.microsoftedge.stable:112.0.1722.39:*:*:*:*:*:*:*",
		},
		Vendor: "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		Files: []FileRecord{
			{
				Path: "C:\\Program Files\\WindowsApps\\Microsoft.MicrosoftEdge.Stable_112.0.1722.39_neutral__8wekyb3d8bbwe",
			},
		},
		FilesAvailable: PkgFilesIncluded,
		// Get-AppxPackage -AllUsers carries no per-user owner, see toPackage.
		InstallScope: "machine",
	}, p)

	// check empty return
	pkgs, err = ParseWindowsAppxPackages(pf, strings.NewReader(""))
	assert.Nil(t, err)
	assert.Equal(t, 0, len(pkgs), "detected the right amount of packages")
}

func TestWindowsHotFixParser(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Family: []string{"windows"},
		},
	}, mock.WithPath("./testdata/windows_2019.toml"))
	if err != nil {
		t.Fatal(err)
	}

	c, err := mock.RunCommand(powershell.Wrap(WINDOWS_QUERY_HOTFIXES))
	if err != nil {
		t.Fatal(err)
	}

	hotfixes, err := ParseWindowsHotfixes(c.Stdout)
	assert.Nil(t, err)
	assert.Equal(t, 6, len(hotfixes), "detected the right amount of packages")

	timestamp := hotfixes[0].InstalledOnTime()
	require.NotNil(t, timestamp) // dereferenced below: a nil here must fail, not panic

	// Real Get-HotFix JSON shape (see testdata/windows_2019.toml): InstalledOn
	// carries the raw PowerShell "\/Date(1599609600000)\/" value alongside the
	// human-readable DateTime, both for the same instant.
	expectedInstalledOn := time.Date(2020, time.September, 9, 0, 0, 0, 0, time.UTC)
	assert.True(t, timestamp.Equal(expectedInstalledOn), "expected InstalledOnTime to match the fixture's InstalledOn value")

	pkgs := HotFixesToPackages(hotfixes)
	p := findPkg(pkgs, "KB4486553")
	assert.Equal(t, Package{
		Name:         "KB4486553",
		Description:  "Update",
		Format:       "windows/hotfix",
		InstallDate:  expectedInstalledOn,
		InstallScope: "machine",
	}, p)

	// check empty return
	hotfixes, err = ParseWindowsHotfixes(strings.NewReader(""))
	assert.Nil(t, err)
	assert.Equal(t, 0, len(hotfixes), "detected the right amount of packages")
}

// TestHotFixInstalledOnCalendarDay is the regression test for the off-by-one day
// that shipped with the first version of this code.
//
// Get-HotFix reports a DATE at the host's local midnight, which ConvertTo-Json
// serializes as an epoch-UTC instant. Publishing that instant reported the
// previous day for every host east of UTC. Every fixture in this package was
// captured on a UTC box, where local midnight IS UTC midnight — so no fixture
// could show the bug, and the original tests passed while the field was wrong
// for most of the world.
func TestHotFixInstalledOnCalendarDay(t *testing.T) {
	// All of these describe the SAME calendar day: 2020-09-09, as rendered by a
	// host at the given UTC offset.
	installedSept9 := time.Date(2020, time.September, 9, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		value    string
		dateTime string
	}{
		{"UTC host", "/Date(1599609600000)/", "Wednesday, September 9, 2020 12:00:00 AM"},
		{"Berlin, UTC+2", "/Date(1599602400000)/", "Wednesday, September 9, 2020 12:00:00 AM"},
		{"Tokyo, UTC+9", "/Date(1599577200000)/", "Wednesday, September 9, 2020 12:00:00 AM"},
		{"New York, UTC-4", "/Date(1599624000000)/", "Wednesday, September 9, 2020 12:00:00 AM"},
		// A localized host: DateTime is unparseable, so the calendar day has to
		// come from the offset the instant itself implies.
		{"Berlin, localized DateTime", "/Date(1599602400000)/", "Mittwoch, 9. September 2020 00:00:00"},
		{"Kolkata, UTC+5:30, localized", "/Date(1599589800000)/", "बुधवार, 9 सितंबर 2020 12:00:00 पूर्वाह्न"},
		// PowerShell 7 renders ISO-8601 instead of the long form.
		{"pwsh 7 ISO, UTC+2", "/Date(1599602400000)/", "2020-09-09T00:00:00+02:00"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hf := PowershellWinHotFix{HotFixId: "KB5000001", Description: "Update"}
			hf.InstalledOn.Value = tt.value
			hf.InstalledOn.DateTime = tt.dateTime

			pkgs := HotFixesToPackages([]PowershellWinHotFix{hf})
			require.Len(t, pkgs, 1)
			assert.True(t, pkgs[0].InstallDate.Equal(installedSept9),
				"want the calendar day Windows reports (%s), got %s", installedSept9, pkgs[0].InstallDate)
		})
	}
}

// TestHotFixInstalledOnKeepsTimeOfDay pins the limit of the offset inference: a
// value carrying a real time of day must be left alone, not rounded to a
// neighbouring midnight. 14:37 is not a UTC offset away from midnight, so no
// timezone can explain it and the instant stands as reported.
func TestHotFixInstalledOnKeepsTimeOfDay(t *testing.T) {
	afternoon := time.Date(2020, time.September, 9, 14, 37, 0, 0, time.UTC)
	hf := PowershellWinHotFix{HotFixId: "KB5000002", Description: "Update"}
	hf.InstalledOn.Value = "/Date(" + strconv.FormatInt(afternoon.UnixMilli(), 10) + ")/"

	pkgs := HotFixesToPackages([]PowershellWinHotFix{hf})
	require.Len(t, pkgs, 1)
	assert.True(t, pkgs[0].InstallDate.Equal(afternoon),
		"a genuine time of day must not be snapped to a midnight")
}

// TestHotFixInstalledOnSentinelEpoch covers the values that parse but mean
// nothing: /Date(0)/ would publish 1970-01-01, which is not IsZero() and so
// reaches consumers as a real install date — and llx renders any time with
// Unix() <= 0 as a duration string rather than a timestamp.
func TestHotFixInstalledOnSentinelEpoch(t *testing.T) {
	for _, value := range []string{"/Date(0)/", "/Date(-1)/"} {
		hf := PowershellWinHotFix{HotFixId: "KB5000003", Description: "Update"}
		hf.InstalledOn.Value = value

		pkgs := HotFixesToPackages([]PowershellWinHotFix{hf})
		require.Len(t, pkgs, 1)
		assert.True(t, pkgs[0].InstallDate.IsZero(), "%s is a sentinel, not an install date", value)
	}
}

// TestHotFixesToPackagesMissingInstalledOn covers the entries the fixture
// above doesn't: Get-HotFix commonly omits InstalledOn (older hotfixes,
// hotfixes installed by an update agent rather than a user), and a stray
// value in that field must not panic HotFixesToPackages or fabricate a date.
func TestHotFixesToPackagesMissingInstalledOn(t *testing.T) {
	hotfixes := []PowershellWinHotFix{
		{
			// InstalledOn entirely absent from the JSON.
			HotFixId:    "KB0000001",
			Description: "Update",
		},
		{
			// InstalledOn present but its value does not match the
			// PowerShell "/Date(...)/ " shape PSJsonTimestamp expects.
			HotFixId:    "KB0000002",
			Description: "Update",
			InstalledOn: struct {
				Value    string `json:"value"`
				DateTime string `json:"DateTime"`
			}{Value: "not-a-date", DateTime: "garbage"},
		},
	}

	pkgs := HotFixesToPackages(hotfixes)
	require.Len(t, pkgs, 2)

	for _, p := range pkgs {
		assert.True(t, p.InstallDate.IsZero(), "InstallDate should be the zero value when InstalledOn is absent or unparseable")
	}
}

func TestGetPackageFromRegistryKeyItems(t *testing.T) {
	t.Run("get package from registry key items that are empty", func(t *testing.T) {
		items := []registry.RegistryKeyItem{}
		p, uninstallString := getPackageFromRegistryKeyItems(items, &inventory.Platform{
			Family: []string{"windows"},
		}, "amd64")
		assert.Nil(t, p)
		assert.Empty(t, uninstallString)
	})
	t.Run("get package from registry key items with missing required values", func(t *testing.T) {
		items := []registry.RegistryKeyItem{
			{
				Key: "DisplayName",
				Value: registry.RegistryKeyValue{
					Kind:   registry.SZ,
					String: "Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913",
				},
			},
		}
		p, uninstallString := getPackageFromRegistryKeyItems(items, &inventory.Platform{
			Family: []string{"windows"},
		}, "amd64")
		assert.Nil(t, p)
		assert.Empty(t, uninstallString)
	})

	t.Run("get package from registry key items", func(t *testing.T) {
		items := []registry.RegistryKeyItem{
			{
				Key: "DisplayName",
				Value: registry.RegistryKeyValue{
					Kind:   registry.SZ,
					String: "Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913",
				},
			},
			{
				Key: "UninstallString",
				Value: registry.RegistryKeyValue{
					Kind:   registry.SZ,
					String: "UninstallString",
				},
			},
			{
				Key: "DisplayVersion",
				Value: registry.RegistryKeyValue{
					Kind:   registry.SZ,
					String: "14.28.29913.0",
				},
			},
			{
				Key: "Publisher",
				Value: registry.RegistryKeyValue{
					Kind:   registry.SZ,
					String: "Microsoft Corporation",
				},
			},
		}
		p, uninstallString := getPackageFromRegistryKeyItems(items, &inventory.Platform{
			Name:   "windows",
			Arch:   "x86",
			Family: []string{"windows"},
		}, "x86")
		assert.Equal(t, "UninstallString", uninstallString)
		CPEs, err := cpe.NewPackage2Cpe(
			"Microsoft Corporation",
			"Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913",
			"14.28.29913.0",
			"",
			"")

		assert.Nil(t, err)

		expected := &Package{
			Name:    "Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.28.29913",
			Version: "14.28.29913.0",
			Arch:    "x86",
			Format:  "windows/app",
			CPEs:    CPEs,
			Vendor:  "Microsoft Corporation",
			PUrl:    "pkg:windows/windows/Microsoft%20Visual%20C%2B%2B%202015-2019%20Redistributable%20%28x86%29%20-%2014.28.29913@14.28.29913.0?arch=x86",
		}
		assert.NotNil(t, p)
		assert.Equal(t, expected, p)
	})
}

func TestToPackage(t *testing.T) {
	winAppxPkg := winAppxPackages{
		Name:         "Microsoft.Windows.Cortana",
		Version:      "1.11.5.17763",
		Publisher:    "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		Architecture: 0,
	}

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.18363",
		Arch:    "x86",
		Family:  []string{"windows"},
	}

	pkg := winAppxPkg.toPackage(pf)

	expected := Package{
		Name:    "Microsoft.Windows.Cortana",
		Version: "1.11.5.17763",
		Arch:    "x86",
		Format:  "windows/appx",
		PUrl:    "pkg:appx/windows/Microsoft.Windows.Cortana@1.11.5.17763?arch=x86",
		Vendor:  "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		CPEs: []string{
			"cpe:2.3:a:cn\\=microsoft_corporation\\,_o\\=microsoft_corporation\\,_l\\=redmond\\,_s\\=washington\\,_c\\=us:microsoft.windows.cortana:1.11.5.17763:*:*:*:*:*:*:*",
		},
		// Get-AppxPackage -AllUsers carries no per-user owner, so appx
		// packages are always reported "machine" scope. See toPackage.
		InstallScope: "machine",
	}

	assert.Equal(t, expected, pkg)
}

func findPkgByName(pkgs []Package, name string) *Package {
	for i := range pkgs {
		if pkgs[i].Name == name {
			return &pkgs[i]
		}
	}
	return nil
}

func TestFindAndUpdateMsSqlHotfixes(t *testing.T) {
	// Setup: create a list of packages with SQL Server hotfixes and SQL Server packages
	packages := []Package{
		{Name: "SQL Server 2019 Database Engine Services", Version: "15.0.2000.5", PUrl: "pkg:windows/windows/SQL%20Server%202019%20Database%20Engine%20Services@15.0.2000.5?arch=x86"},
		{Name: "SQL Server 2019 Shared Management Objects", Version: "15.0.2000.5", PUrl: "pkg:windows/windows/SQL%20Server%202019%20Shared%20Management%20Objects@15.0.2000.5?arch=x86"},
		// We should not update the setup package
		{Name: "Microsoft SQL Server 2019 Setup (English)", Version: "15.0.2123.5", PUrl: "pkg:windows/windows/Microsoft%20SQL%20Server%202019%20Setup%20%28English%29@15.0.2123.5?arch=x86"},
		{Name: "Hotfix KB5001090 SQL Server", Version: "15.0.4102.2", PUrl: "pkg:windows/windows/Hotfix%20KB5001090%20SQL%20Server@15.0.4102.2?arch=x86"},
		{Name: "Hotfix KB5001091 SQL Server", Version: "15.0.4123.1", PUrl: "pkg:windows/windows/Hotfix%20KB5001091%20SQL%20Server@15.0.4123.1?arch=x86"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	// Step 1: Find SQL Server hotfixes
	hotfixes := findMsSqlHotfixes(packages)
	require.Len(t, hotfixes, 2, "expected 2 hotfixes")

	// Step 2: Get the latest hotfix (should be the last one after sorting)
	latestHotfix := hotfixes[len(hotfixes)-1]
	expectedLatestVersion := "15.0.4123.1"
	require.Equal(t, expectedLatestVersion, latestHotfix.Version, "expected latest hotfix version")

	// Step 3: Update SQL Server packages with the latest hotfix version
	updated := stampMsSqlPackages(packages, []Package{latestHotfix})

	// Step 4: Check that all SQL Server packages have the updated version
	pkg := findPkgByName(updated, "SQL Server 2019 Database Engine Services")
	require.NotNil(t, pkg, "SQL Server 2019 Database Engine Services package should exist")
	require.Equal(t, expectedLatestVersion, pkg.Version, "expected SQL Server 2019 Database Engine Services to have updated version")
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202019%20Database%20Engine%20Services@15.0.4123.1?arch=x86", pkg.PUrl)

	pkg = findPkgByName(updated, "SQL Server 2019 Shared Management Objects")
	require.NotNil(t, pkg, "SQL Server 2019 Shared Management Objects package should exist")
	require.Equal(t, expectedLatestVersion, pkg.Version, "expected SQL Server 2019 Shared Management Objects to have updated version")
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202019%20Shared%20Management%20Objects@15.0.4123.1?arch=x86", pkg.PUrl)

	pkg = findPkgByName(updated, "Microsoft SQL Server 2019 Setup (English)")
	require.NotNil(t, pkg, "Microsoft SQL Server 2019 Setup (English) package should exist")
	require.Equal(t, "15.0.2123.5", pkg.Version, "expected Microsoft SQL Server 2019 Setup (English) to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Microsoft%20SQL%20Server%202019%20Setup%20%28English%29@15.0.2123.5?arch=x86", pkg.PUrl)

	pkg = findPkgByName(updated, "Hotfix KB5001090 SQL Server")
	require.NotNil(t, pkg, "Hotfix KB5001090 SQL Server package should exist")
	require.Equal(t, "15.0.4102.2", pkg.Version, "expected Hotfix KB5001090 SQL Server to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Hotfix%20KB5001090%20SQL%20Server@15.0.4102.2?arch=x86", pkg.PUrl)

	pkg = findPkgByName(updated, "Hotfix KB5001091 SQL Server")
	require.NotNil(t, pkg, "Hotfix KB5001091 SQL Server package should exist")
	require.Equal(t, "15.0.4123.1", pkg.Version, "expected Hotfix KB5001091 SQL Server to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Hotfix%20KB5001091%20SQL%20Server@15.0.4123.1?arch=x86", pkg.PUrl)

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(updated, "Not a hotfix")
	require.NotNil(t, pkg, "Not a hotfix package should exist")
	require.Equal(t, "1.0.0", pkg.Version, "expected non-SQL Server package to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

func TestFindAndUpdateMsSqlGDR_en(t *testing.T) {
	// Setup: create a list of packages with SQL Server hotfixes and SQL Server packages
	packages := []Package{
		{Name: "SQL Server 2022 Database Engine Services", Version: "16.0.1000.6", PUrl: "pkg:windows/windows/SQL%20Server%202022%20Database%20Engine%20Services@16.0.1000.6?arch=x86"},
		{Name: "SQL Server 2022 Shared Management Objects", Version: "16.0.1000.6", PUrl: "pkg:windows/windows/SQL%20Server%202022%20Shared%20Management%20Objects@16.0.1000.6?arch=x86"},
		// We should not update the setup package
		{Name: "Microsoft SQL Server 2022 Setup (English)", Version: "16.0.1000.6", PUrl: "pkg:windows/windows/Microsoft%20SQL%20Server%202022%20Setup%20%28English%29@16.0.1000.6?arch=x86"},
		{Name: "GDR 1115 for SQL Server 2022 (KB5035432) (64-bit)", Version: "16.0.1115.1", PUrl: "pkg:windows/windows/GDR%201115%20for%20SQL%20Server%202022%20%28KB5035432%29%20%2864-bit%29@16.0.1115.1?arch=x86"},
		{Name: "GDR 1105 for SQL Server 2022 (KB5029379) (64-bit)", Version: "16.0.1105.1", PUrl: "pkg:windows/windows/GDR%201105%20for%20SQL%20Server%202022%20%28KB5029379%29%20%2864-bit%29@16.0.1105.1?arch=x86"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	// Step 1: Find SQL Server gdrUpdates
	gdrUpdates := findMsSqlGdrUpdates(packages)
	require.Len(t, gdrUpdates, 2, "expected 2 updates")

	// Step 2: Get the latest hotfix (should be the last one after sorting)
	latestUpdate := gdrUpdates[len(gdrUpdates)-1]
	expectedLatestVersion := "16.0.1115.1"
	require.Equal(t, expectedLatestVersion, latestUpdate.Version, "expected latest update version")

	// Step 3: Update SQL Server packages with the latest hotfix version
	packages = stampMsSqlPackages(packages, []Package{latestUpdate})

	// Step 4: Check that all SQL Server packages have the updated version
	pkg := findPkgByName(packages, "SQL Server 2022 Database Engine Services")
	require.NotNil(t, pkg, "SQL Server 2022 Database Engine Services package should exist")
	require.Equal(t, expectedLatestVersion, pkg.Version, "expected SQL Server 2022 Database Engine Services to have updated version")
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202022%20Database%20Engine%20Services@16.0.1115.1?arch=x86", pkg.PUrl)

	pkg = findPkgByName(packages, "GDR 1105 for SQL Server 2022 (KB5029379) (64-bit)")
	require.NotNil(t, pkg, "KB5029379 SQL Server package should exist")
	require.Equal(t, "16.0.1105.1", pkg.Version, "expected Hotfix KB5029379 SQL Server to remain unchanged")

	pkg = findPkgByName(packages, "GDR 1115 for SQL Server 2022 (KB5035432) (64-bit)")
	require.NotNil(t, pkg, "KB5035432 SQL Server package should exist")
	require.Equal(t, "16.0.1115.1", pkg.Version, "expected Hotfix KB5035432 SQL Server to remain unchanged")

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(packages, "Not a hotfix")
	require.NotNil(t, pkg, "Not a hotfix package should exist")
	require.Equal(t, "1.0.0", pkg.Version, "expected non-SQL Server package to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

func TestFindAndUpdateMsSqlGDR_de(t *testing.T) {
	// Setup: create a list of packages with SQL Server hotfixes and SQL Server packages
	packages := []Package{
		{Name: "SQL Server 2022 Database Engine Services", Version: "16.0.1050.5", PUrl: "pkg:windows/windows/SQL%20Server%202022%20Database%20Engine%20Services@16.0.1050.5?arch=x86"},
		{Name: "SQL Server 2022 Shared Management Objects", Version: "16.0.1050.5", PUrl: "pkg:windows/windows/SQL%20Server%202022%20Shared%20Management%20Objects@16.0.1050.5?arch=x86"},
		// We should not update the setup package
		{Name: "Microsoft SQL Server 2022 Setup (English)", Version: "16.0.1050.5", PUrl: "pkg:windows/windows/Microsoft%20SQL%20Server%202022%20Setup%20%28English%29@16.0.1050.5?arch=x86"},
		{Name: "GDR 1115 für SQL Server 2022 (KB5035432) (64-bit)", Version: "16.0.1115.1", PUrl: "pkg:windows/windows/GDR%201115%20f%C3%BCr%20SQL%20Server%202022%20%28KB5035432%29%20%2864-bit%29@16.0.1115.1?arch=x86"},
		{Name: "GDR 1110 für SQL Server 2022 (KB5032968) (64-bit)", Version: "16.0.1110.1", PUrl: "pkg:windows/windows/GDR%201110%20f%C3%BCr%20SQL%20Server%202022%20%28KB5032968%29%20%2864-bit%29@16.0.1110.1?arch=x86"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	// Step 1: Find SQL Server gdrUpdates
	gdrUpdates := findMsSqlGdrUpdates(packages)
	require.Len(t, gdrUpdates, 2, "expected 2 updates")

	// Step 2: Get the latest hotfix (should be the last one after sorting)
	latestUpdate := gdrUpdates[len(gdrUpdates)-1]
	expectedLatestVersion := "16.0.1115.1"
	require.Equal(t, expectedLatestVersion, latestUpdate.Version, "expected latest update version")

	// Step 3: Update SQL Server packages with the latest hotfix version
	updated := stampMsSqlPackages(packages, []Package{latestUpdate})

	// Step 4: Check that all SQL Server packages have the updated version
	pkg := findPkgByName(updated, "SQL Server 2022 Database Engine Services")
	require.NotNil(t, pkg, "SQL Server 2022 Database Engine Services package should exist")
	require.Equal(t, expectedLatestVersion, pkg.Version, "expected SQL Server 2022 Database Engine Services to have updated version")
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202022%20Database%20Engine%20Services@16.0.1115.1?arch=x86", pkg.PUrl)

	pkg = findPkgByName(updated, "GDR 1115 für SQL Server 2022 (KB5035432) (64-bit)")
	require.NotNil(t, pkg, "KB5035432 SQL Server package should exist")
	require.Equal(t, "16.0.1115.1", pkg.Version, "expected Hotfix KB5001090 SQL Server to remain unchanged")

	pkg = findPkgByName(updated, "GDR 1110 für SQL Server 2022 (KB5032968) (64-bit)")
	require.NotNil(t, pkg, "KB5032968 SQL Server package should exist")
	require.Equal(t, "16.0.1110.1", pkg.Version, "expected Hotfix KB5001091 SQL Server to remain unchanged")

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(updated, "Not a hotfix")
	require.NotNil(t, pkg, "Not a hotfix package should exist")
	require.Equal(t, "1.0.0", pkg.Version, "expected non-SQL Server package to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

func TestFindAndUpdateMsSqlGDR_de_special_characters(t *testing.T) {
	// Setup: create a list of packages with SQL Server hotfixes and SQL Server packages
	packages := []Package{
		{Name: "SQL Server 2017 Database Engine Services", Version: "14.0.1000.169", PUrl: "pkg:windows/windows/SQL%20Server%202017%20Database%20Engine%20Services@14.0.1000.169?arch=x86"},
		{Name: "SQL Server 2017 Shared Management Objects", Version: "14.0.1000.169", PUrl: "pkg:windows/windows/SQL%20Server%202022%20Shared%20Management%20Objects@14.0.1000.169?arch=x86"},
		// We should not update the setup package
		{Name: "Microsoft SQL Server 2017 Setup (English)", Version: "14.0.1000.169", PUrl: "pkg:windows/windows/Microsoft%20SQL%20Server%202017%20Setup%20%28English%29@14.0.1050.5"},
		// This package contains a non breaking space between SQL Server and 2017
		{Name: "GDR 2042 für SQL Server 2017 (KB5014354) (64-bit)", Version: "14.0.2042.3", PUrl: "pkg:windows/windows/GDR%202042%20f%C3%BCr%20SQL%20Server%202017%20%28KB5014354%29%20%2864-bit%29@14.0.2042.3?arch=x86"},
		// This package contains a non breaking space between SQL Server and 2017
		{Name: "GDR 2037 für SQL Server 2017 (KB4583456) (64-bit)", Version: "14.0.2037.2", PUrl: "pkg:windows/windows/GDR%202037%20f%C3%BCr%20SQL%20Server%202017%20%28KB4583456%29%20%2864-bit%29@14.0.2037.2?arch=x86"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	// Step 1: Find SQL Server gdrUpdates
	gdrUpdates := findMsSqlGdrUpdates(packages)
	require.Len(t, gdrUpdates, 2, "expected 2 updates")

	// Step 2: Get the latest hotfix (should be the last one after sorting)
	latestUpdate := gdrUpdates[len(gdrUpdates)-1]
	expectedLatestVersion := "14.0.2042.3"
	require.Equal(t, expectedLatestVersion, latestUpdate.Version, "expected latest update version")

	// Step 3: Update SQL Server packages with the latest hotfix version
	updated := stampMsSqlPackages(packages, []Package{latestUpdate})

	// Step 4: Check that all SQL Server packages have the updated version
	pkg := findPkgByName(updated, "SQL Server 2017 Database Engine Services")
	require.NotNil(t, pkg, "SQL Server 2017 Database Engine Services package should exist")
	require.Equal(t, expectedLatestVersion, pkg.Version, "expected SQL Server 2017 Database Engine Services to have updated version")
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202017%20Database%20Engine%20Services@14.0.2042.3?arch=x86", pkg.PUrl)

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(updated, "Not a hotfix")
	require.NotNil(t, pkg, "Not a hotfix package should exist")
	require.Equal(t, "1.0.0", pkg.Version, "expected non-SQL Server package to remain unchanged")
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

// TestUpdateMsSqlPackages_NoEngineServicesPackage guards against corrupting the
// PURL of a "SQL Server" product bundle entry that carries an empty
// DisplayVersion when no "Database Engine Services" package is present (so the
// anchor version is empty). The buggy behavior prepended the update version to
// the PURL (e.g. "16.0.1150.1pkg:windows/windows/Microsoft%20SQL%20Server...").
func TestUpdateMsSqlPackages_NoEngineServicesPackage(t *testing.T) {
	packages := []Package{
		// Product bundle entry from the registry Uninstall key with an empty
		// DisplayVersion. The PURL has no version component.
		{Name: "Microsoft SQL Server 2022 (64-bit)", Version: "", PUrl: "pkg:windows/windows/Microsoft%20SQL%20Server%202022%20%2864-bit%29?arch=AMD64"},
		{Name: "GDR 1150 for SQL Server 2022 (KB5042215) (64-bit)", Version: "16.0.1150.1", PUrl: "pkg:windows/windows/GDR%201150%20for%20SQL%20Server%202022%20%28KB5042215%29%20%2864-bit%29@16.0.1150.1?arch=AMD64"},
	}

	gdrUpdates := findMsSqlGdrUpdates(packages)
	require.Len(t, gdrUpdates, 1, "expected 1 update")

	updated := stampMsSqlPackages(packages, []Package{gdrUpdates[len(gdrUpdates)-1]})

	// Without a Database Engine Services anchor package, the bundle entry must be
	// left untouched: its PURL must stay valid and not gain a prepended version.
	pkg := findPkgByName(updated, "Microsoft SQL Server 2022 (64-bit)")
	require.NotNil(t, pkg, "Microsoft SQL Server 2022 (64-bit) package should exist")
	assert.Equal(t, "", pkg.Version, "expected bundle entry version to remain empty")
	assert.Equal(t, "pkg:windows/windows/Microsoft%20SQL%20Server%202022%20%2864-bit%29?arch=AMD64", pkg.PUrl)
	assert.True(t, strings.HasPrefix(pkg.PUrl, "pkg:"), "PURL must start with pkg:, not a version")
}

func TestNormalizeMsSqlVersion(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		// SP-era: MSI DisplayVersion encodes SP level in the minor; we rewrite
		// to Microsoft's canonical product version (minor=0). The build
		// component already identifies the SP (e.g., 6xxx for SQL 2016 SP3).
		{"SQL 2012 SP1", "11.1.3128.0", "11.0.3128.0"},
		{"SQL 2012 SP2", "11.2.5058.0", "11.0.5058.0"},
		{"SQL 2012 SP3", "11.3.6020.0", "11.0.6020.0"},
		{"SQL 2012 SP4", "11.4.7001.0", "11.0.7001.0"},
		{"SQL 2014 SP1", "12.1.4100.1", "12.0.4100.1"},
		{"SQL 2014 SP2", "12.2.5000.0", "12.0.5000.0"},
		{"SQL 2014 SP3", "12.3.6433.1", "12.0.6433.1"},
		{"SQL 2016 SP1", "13.1.4001.0", "13.0.4001.0"},
		{"SQL 2016 SP2", "13.2.5108.50", "13.0.5108.50"},
		{"SQL 2016 SP3 hotfix 6485", "13.3.6485.1", "13.0.6485.1"},

		// Already canonical: pass through unchanged.
		{"SQL 2016 RTM/SP3-GDR canonical", "13.0.6485.1", "13.0.6485.1"},
		{"SQL 2014 RTM canonical", "12.0.2000.8", "12.0.2000.8"},
		{"SQL 2012 RTM canonical", "11.0.2100.60", "11.0.2100.60"},

		// Post-SP-era (Modern Servicing Model, no Service Packs): unchanged.
		{"SQL 2017 GDR", "14.0.2110.2", "14.0.2110.2"},
		{"SQL 2017 CU31+GDR", "14.0.3530.2", "14.0.3530.2"},
		{"SQL 2019 GDR", "15.0.2170.1", "15.0.2170.1"},
		{"SQL 2019 CU32+GDR", "15.0.4470.1", "15.0.4470.1"},
		{"SQL 2022 GDR", "16.0.1180.1", "16.0.1180.1"},
		{"SQL 2022 CU24+GDR", "16.0.4252.3", "16.0.4252.3"},
		{"SQL 2025 GDR", "17.0.1115.1", "17.0.1115.1"},
		{"SQL 2025 CU4+GDR", "17.0.4040.1", "17.0.4040.1"},

		// Out of guarded major range: do not touch SQL 2008 / 2008 R2 or any
		// pre-2012 version. They had Service Packs too, but they're EOL and
		// the registry conventions on those binaries were different — leave
		// the original DisplayVersion intact rather than risk a wrong rewrite.
		{"SQL 2008 R2 SP3", "10.50.6000.34", "10.50.6000.34"},
		{"SQL 2008 SP4", "10.0.6000.29", "10.0.6000.29"},

		// Defensive: anything that doesn't match the strict 4-component shape
		// passes through. We only rewrite when we're confident about the form.
		{"empty", "", ""},
		{"3-component", "13.3.6485", "13.3.6485"},
		{"5-component", "13.3.6485.1.0", "13.3.6485.1.0"},
		{"non-numeric build", "13.3.6485x.1", "13.3.6485x.1"},
		{"minor 0 already", "13.0.6300.2", "13.0.6300.2"},
		{"minor 5 (out of SP range)", "13.5.6485.1", "13.5.6485.1"},
		{"leading whitespace", " 13.3.6485.1", " 13.3.6485.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeMsSqlVersion(tc.in)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFindAndUpdateMsSqlHotfixes_NormalizesSqlServer2016SP3(t *testing.T) {
	// Reproduces the SQL 2016 SP3 case from the field: MSI registers each
	// hotfix's DisplayVersion as 13.3.<build>.<rev>, but advisory data uses
	// the canonical 13.0.<build>.<rev>. stampMsSqlPackages must stamp the
	// canonical form so KB advisories compare correctly.
	packages := []Package{
		{Name: "SQL Server 2016 Database Engine Services", Version: "13.0.1601.5", PUrl: "pkg:windows/windows/SQL%20Server%202016%20Database%20Engine%20Services@13.0.1601.5?arch=x64"},
		{Name: "SQL Server 2016 Shared Management Objects", Version: "13.0.1601.5", PUrl: "pkg:windows/windows/SQL%20Server%202016%20Shared%20Management%20Objects@13.0.1601.5?arch=x64"},
		{Name: "Hotfix 6480 for Microsoft SQL Server 2016 (KB5077474) (64-bit)", Version: "13.3.6480.4", PUrl: "pkg:windows/windows/Hotfix%206480%20for%20Microsoft%20SQL%20Server%202016%20%28KB5077474%29%20%2864-bit%29@13.3.6480.4?arch=x64"},
		{Name: "Hotfix 6485 for Microsoft SQL Server 2016 (KB5084821) (64-bit)", Version: "13.3.6485.1", PUrl: "pkg:windows/windows/Hotfix%206485%20for%20Microsoft%20SQL%20Server%202016%20%28KB5084821%29%20%2864-bit%29@13.3.6485.1?arch=x64"},
	}

	hotfixes := findMsSqlHotfixes(packages)
	require.Len(t, hotfixes, 2)
	latest := hotfixes[len(hotfixes)-1]
	require.Equal(t, "13.3.6485.1", latest.Version, "hotfix's own DisplayVersion is left untouched")

	updated := stampMsSqlPackages(packages, []Package{latest})

	// Engine package is stamped with the normalized canonical version
	// (13.0.6485.1, matching Microsoft's build-versions table for KB5084821).
	pkg := findPkgByName(updated, "SQL Server 2016 Database Engine Services")
	require.NotNil(t, pkg)
	assert.Equal(t, "13.0.6485.1", pkg.Version)
	assert.Equal(t, "pkg:windows/windows/SQL%20Server%202016%20Database%20Engine%20Services@13.0.6485.1?arch=x64", pkg.PUrl)

	// Other engine-bound SQL Server packages get the same canonical stamping.
	pkg = findPkgByName(updated, "SQL Server 2016 Shared Management Objects")
	require.NotNil(t, pkg)
	assert.Equal(t, "13.0.6485.1", pkg.Version)

	// The hotfix package itself keeps its MSI DisplayVersion — it isn't
	// engine-bound (different currentVersion) so stampMsSqlPackages doesn't
	// rewrite it, and consumers identify the patch via the KB-encoded name.
	pkg = findPkgByName(updated, "Hotfix 6485 for Microsoft SQL Server 2016 (KB5084821) (64-bit)")
	require.NotNil(t, pkg)
	assert.Equal(t, "13.3.6485.1", pkg.Version)
}

func TestGetPackageFromRegistryKeyItemsWow6432Node(t *testing.T) {
	items := []registry.RegistryKeyItem{
		{
			Key: "DisplayName",
			Value: registry.RegistryKeyValue{
				Kind:   registry.SZ,
				String: "Microsoft .NET Runtime - 8.0.7 (x86)",
			},
		},
		{
			Key: "UninstallString",
			Value: registry.RegistryKeyValue{
				Kind:   registry.SZ,
				String: "UninstallString",
			},
		},
		{
			Key: "DisplayVersion",
			Value: registry.RegistryKeyValue{
				Kind:   registry.SZ,
				String: "8.0.7.33813",
			},
		},
		{
			Key: "Publisher",
			Value: registry.RegistryKeyValue{
				Kind:   registry.SZ,
				String: "Microsoft Corporation",
			},
		},
	}

	pf := &inventory.Platform{
		Name:   "windows",
		Arch:   "amd64",
		Family: []string{"windows"},
	}

	// Simulate package from Wow6432Node path (32-bit app on 64-bit Windows)
	p, _ := getPackageFromRegistryKeyItems(items, pf, "x86")
	require.NotNil(t, p)
	assert.Equal(t, "x86", p.Arch, "package from Wow6432Node should have x86 arch")

	// Simulate same package from regular path (64-bit app)
	p, _ = getPackageFromRegistryKeyItems(items, pf, "amd64")
	require.NotNil(t, p)
	assert.Equal(t, "amd64", p.Arch, "package from regular path should have platform arch")
}

func TestArchForRegistryPath(t *testing.T) {
	tests := []struct {
		name         string
		path         string
		platformArch string
		expected     string
	}{
		{
			name:         "HKLM native path",
			path:         "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
			platformArch: "amd64",
			expected:     "amd64",
		},
		{
			name:         "HKLM Wow6432Node path",
			path:         "HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
			platformArch: "amd64",
			expected:     "x86",
		},
		{
			name:         "HKCU Wow6432Node path",
			path:         "HKCU\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
			platformArch: "amd64",
			expected:     "x86",
		},
		{
			name:         "PowerShell PSPath with Wow6432Node",
			path:         "Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}",
			platformArch: "amd64",
			expected:     "x86",
		},
		{
			name:         "PowerShell PSPath without Wow6432Node",
			path:         "Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}",
			platformArch: "amd64",
			expected:     "amd64",
		},
		{
			name:         "filesystem relative path with Wow6432Node",
			path:         "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
			platformArch: "amd64",
			expected:     "x86",
		},
		{
			name:         "empty PSPath falls back to platform arch",
			path:         "",
			platformArch: "amd64",
			expected:     "amd64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := archForRegistryPath(tt.path, tt.platformArch)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestArchFromInstallPath(t *testing.T) {
	tests := []struct {
		name     string
		paths    []string
		expected string
	}{
		{
			name:     "Program Files (x86) in install location",
			paths:    []string{"C:\\Program Files (x86)\\Microsoft\\DotNet\\runtime"},
			expected: "x86",
		},
		{
			name:     "Program Files (x86) in uninstall string",
			paths:    []string{"", "\"C:\\Program Files (x86)\\Microsoft\\setup.exe\" /uninstall"},
			expected: "x86",
		},
		{
			name:     "native Program Files",
			paths:    []string{"C:\\Program Files\\Microsoft\\DotNet\\runtime"},
			expected: "",
		},
		{
			name:     "empty paths",
			paths:    []string{"", ""},
			expected: "",
		},
		{
			name:     "no paths",
			paths:    nil,
			expected: "",
		},
		{
			name:     "first match wins",
			paths:    []string{"C:\\Program Files (x86)\\app", "C:\\Program Files\\app"},
			expected: "x86",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := archFromInstallPath(tt.paths...)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestRegistryKeyItemsArchFallbackToInstallPath(t *testing.T) {
	// Simulate a 32-bit app installed per-user (HKCU, shared path — no Wow6432Node).
	// The caller passes platform.Arch because archForRegistryPath couldn't determine x86.
	// The function should fall back to detecting "Program Files (x86)" in the install location.
	items := []registry.RegistryKeyItem{
		{
			Key:   "DisplayName",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "Some 32-bit App"},
		},
		{
			Key:   "UninstallString",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "MsiExec.exe /X{1234}"},
		},
		{
			Key:   "DisplayVersion",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "1.0.0"},
		},
		{
			Key:   "InstallLocation",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "C:\\Program Files (x86)\\SomeApp"},
		},
	}

	pf := &inventory.Platform{
		Name:   "windows",
		Arch:   "amd64",
		Family: []string{"windows"},
	}

	// Caller passes "amd64" because the HKCU path had no Wow6432Node
	p, _ := getPackageFromRegistryKeyItems(items, pf, "amd64")
	require.NotNil(t, p)
	assert.Equal(t, "x86", p.Arch, "should detect x86 from Program Files (x86) install location")
}

func TestRegistryKeyItemsWow6432NodeNativeProgramFiles(t *testing.T) {
	// A Wow6432Node entry whose install location is the native Program Files
	// was written by a 32-bit installer for a 64-bit product: the view's x86
	// default is corrected to the platform architecture.
	items := []registry.RegistryKeyItem{
		{
			Key:   "DisplayName",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "Some App"},
		},
		{
			Key:   "UninstallString",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "MsiExec.exe /X{1234}"},
		},
		{
			Key:   "DisplayVersion",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "1.0.0"},
		},
		{
			Key:   "InstallLocation",
			Value: registry.RegistryKeyValue{Kind: registry.SZ, String: "C:\\Program Files\\NativeApp"},
		},
	}

	pf := &inventory.Platform{
		Name:   "windows",
		Arch:   "amd64",
		Family: []string{"windows"},
	}

	p, _ := getPackageFromRegistryKeyItems(items, pf, "x86")
	require.NotNil(t, p)
	assert.Equal(t, "amd64", p.Arch, "Wow6432Node entry installed under native Program Files is 64-bit")
	assert.Contains(t, p.PUrl, "arch=amd64")
}

// Real Add/Remove-Programs entries observed on Windows 11 x64, values verbatim.
const (
	chromeSystemLevelUninstall  = `"C:\Program Files\Google\Chrome\Application\153.0.8010.53\Installer\setup.exe" --uninstall --system-level`
	vcRedistX64Name             = `Microsoft Visual C++ v14 Redistributable (x64) - 14.51.36247`
	vcRedistX64Uninstall        = `"C:\ProgramData\Package Cache\{0e3bb569-69d6-4c34-bff9-c2f81db5e5f0}\VC_redist.x64.exe" /uninstall`
	mozillaMaintenanceUninstall = `"C:\Program Files (x86)\Mozilla Maintenance Service\uninstall.exe"`
)

func TestResolveWindowsAppArch(t *testing.T) {
	tests := []struct {
		name            string
		viewArch        string
		platformArch    string
		displayName     string
		installLocation string
		uninstallString string
		displayIcon     string
		expected        string
	}{
		// Wow6432Node entries on an x64 host.
		{
			name:            "Chrome system-level EXE installer under Wow6432Node is x64",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Google Chrome",
			uninstallString: chromeSystemLevelUninstall,
			expected:        "AMD64",
		},
		{
			name:            "VC++ v14 x64 Burn bundle under Wow6432Node is x64 by DisplayName marker",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     vcRedistX64Name,
			uninstallString: vcRedistX64Uninstall,
			expected:        "AMD64",
		},
		{
			name:            "Mozilla Maintenance Service under Program Files (x86) stays x86",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Mozilla Maintenance Service",
			uninstallString: mozillaMaintenanceUninstall,
			expected:        "x86",
		},
		{
			name:            "Wow6432Node with no evidence stays x86",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Some App",
			uninstallString: `"C:\ProgramData\Package Cache\{abc}\setup.exe" /uninstall`,
			expected:        "x86",
		},
		{
			name:         "native Program Files in DisplayIcon only",
			viewArch:     "x86",
			platformArch: "AMD64",
			displayName:  "Some App",
			displayIcon:  `C:\Program Files\SomeApp\app.exe,0`,
			expected:     "AMD64",
		},
		{
			name:            "DisplayName (x86) marker beats native Program Files",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.38.33135",
			installLocation: `C:\Program Files\Odd`,
			expected:        "x86",
		},
		{
			name:            "DisplayName (x64) marker beats Program Files (x86)",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Some Tool (x64)",
			installLocation: `C:\Program Files (x86)\Some Tool`,
			expected:        "AMD64",
		},
		{
			name:            "Program Files (x86) beats native Program Files",
			viewArch:        "x86",
			platformArch:    "AMD64",
			displayName:     "Some App",
			installLocation: `C:\Program Files (x86)\SomeApp`,
			displayIcon:     `C:\Program Files\SomeApp\app.exe`,
			expected:        "x86",
		},
		{
			name:         "(arm64) marker on an x64 host is not evidence",
			viewArch:     "x86",
			platformArch: "AMD64",
			displayName:  "Some Runtime (arm64)",
			expected:     "x86",
		},
		{
			name:         "(x86) inside the name is not a marker",
			viewArch:     "x86",
			platformArch: "x86_64",
			displayName:  "Helper for Program Files (x86) apps 2.0",
			expected:     "x86",
		},
		{
			name:            "platform arch spelling is preserved",
			viewArch:        "x86",
			platformArch:    "x86_64",
			displayName:     "Google Chrome",
			uninstallString: chromeSystemLevelUninstall,
			expected:        "x86_64",
		},

		// Native and HKCU views are unaffected.
		{
			name:            "native view stays platform arch",
			viewArch:        "AMD64",
			platformArch:    "AMD64",
			displayName:     "Google Chrome",
			installLocation: `C:\Program Files\Google\Chrome\Application`,
			expected:        "AMD64",
		},
		{
			name:            "HKCU entry under Program Files (x86) is x86 as before",
			viewArch:        "AMD64",
			platformArch:    "AMD64",
			displayName:     "Per-User App",
			installLocation: `C:\Program Files (x86)\PerUserApp`,
			expected:        "x86",
		},
		{
			name:         "DisplayName (x86) under the native view is unaffected",
			viewArch:     "AMD64",
			platformArch: "AMD64",
			displayName:  "Microsoft .NET Runtime - 8.0.7 (x86)",
			expected:     "AMD64",
		},
		{
			name:         "native view ignores DisplayIcon for the Program Files (x86) rule, as before",
			viewArch:     "AMD64",
			platformArch: "AMD64",
			displayName:  "Some App",
			displayIcon:  `C:\Program Files (x86)\SomeApp\app.exe`,
			expected:     "AMD64",
		},

		// ARM64 hosts.
		{
			name:            "ARM64: native Program Files alone does not promote",
			viewArch:        "x86",
			platformArch:    "ARM64",
			displayName:     "Google Chrome",
			uninstallString: chromeSystemLevelUninstall,
			expected:        "x86",
		},
		{
			name:         "ARM64: (arm64) marker gives the platform arch",
			viewArch:     "x86",
			platformArch: "ARM64",
			displayName:  "Microsoft .NET Runtime - 8.0.30 (arm64)",
			expected:     "ARM64",
		},
		{
			name:            "ARM64: (x64) marker names the emulated arch and is not mapped",
			viewArch:        "x86",
			platformArch:    "ARM64",
			displayName:     vcRedistX64Name,
			uninstallString: vcRedistX64Uninstall,
			expected:        "x86",
		},
		{
			name:         "ARM64: native view unaffected",
			viewArch:     "arm64",
			platformArch: "arm64",
			displayName:  "Some App (x64)",
			expected:     "arm64",
		},

		// 32-bit host: nothing to correct.
		{
			name:            "x86 host keeps x86",
			viewArch:        "x86",
			platformArch:    "x86",
			displayName:     "Google Chrome",
			uninstallString: chromeSystemLevelUninstall,
			expected:        "x86",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveWindowsAppArch(tt.viewArch, tt.platformArch, tt.displayName, tt.installLocation, tt.uninstallString, tt.displayIcon)
			assert.Equal(t, tt.expected, got)
		})
	}
}

// TestWow6432NodeArchAgreesAcrossPaths feeds the same real entries through the
// registry-item path (local and offline scans) and the PowerShell JSON path
// (remote scans) and requires both to report the same architecture.
func TestWow6432NodeArchAgreesAcrossPaths(t *testing.T) {
	type entry struct {
		key, displayName, displayVersion, uninstallString string
		want                                              string
	}
	entries := []entry{
		{"Google Chrome", "Google Chrome", "153.0.8010.53", chromeSystemLevelUninstall, "AMD64"},
		{"{0e3bb569-69d6-4c34-bff9-c2f81db5e5f0}", vcRedistX64Name, "14.51.36247.0", vcRedistX64Uninstall, "AMD64"},
		{"MozillaMaintenanceService", "Mozilla Maintenance Service", "140.0", mozillaMaintenanceUninstall, "x86"},
	}
	pf := &inventory.Platform{Name: "windows", Version: "10.0.26100", Arch: "AMD64", Family: []string{"windows"}}

	type psEntry struct {
		DisplayName     string `json:"DisplayName"`
		DisplayVersion  string `json:"DisplayVersion"`
		UninstallString string `json:"UninstallString"`
		PSPath          string `json:"PSPath"`
	}
	ps := []psEntry{}
	for _, e := range entries {
		items := []registry.RegistryKeyItem{
			{Key: "DisplayName", Value: registry.RegistryKeyValue{Kind: registry.SZ, String: e.displayName}},
			{Key: "DisplayVersion", Value: registry.RegistryKeyValue{Kind: registry.SZ, String: e.displayVersion}},
			{Key: "UninstallString", Value: registry.RegistryKeyValue{Kind: registry.SZ, String: e.uninstallString}},
		}
		arch := archForRegistryPath(`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, pf.Arch)
		p, _ := getPackageFromRegistryKeyItems(items, pf, arch)
		require.NotNil(t, p)
		assert.Equal(t, e.want, p.Arch, "registry path: %s", e.displayName)

		ps = append(ps, psEntry{
			DisplayName:     e.displayName,
			DisplayVersion:  e.displayVersion,
			UninstallString: e.uninstallString,
			PSPath:          `Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\` + e.key,
		})
	}

	data, err := json.Marshal(ps)
	require.NoError(t, err)
	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(string(data)))
	require.NoError(t, err)
	require.Len(t, pkgs, len(entries))
	for i, e := range entries {
		assert.Equal(t, e.displayName, pkgs[i].Name)
		assert.Equal(t, e.want, pkgs[i].Arch, "PowerShell path: %s", e.displayName)
	}
}

func TestWindowsAppPackagesParserInstallPathFallback(t *testing.T) {
	// HKCU entry (no Wow6432Node in PSPath) but installed under Program Files (x86)
	jsonData := `[
		{"DisplayName":"Per-User 32-bit App","DisplayVersion":"1.0","Publisher":"Test","EstimatedSize":100,"InstallSource":null,"UninstallString":"uninstall","InstallLocation":"C:\\Program Files (x86)\\PerUserApp","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}"},
		{"DisplayName":"Per-User 64-bit App","DisplayVersion":"2.0","Publisher":"Test","EstimatedSize":100,"InstallSource":null,"UninstallString":"uninstall","InstallLocation":"C:\\Program Files\\PerUserApp64","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{def}"}
	]`

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.17763",
		Arch:    "amd64",
		Family:  []string{"windows"},
	}

	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(jsonData))
	require.NoError(t, err)
	require.Equal(t, 2, len(pkgs))

	pkg32 := findPkg(pkgs, "Per-User 32-bit App")
	assert.Equal(t, "x86", pkg32.Arch, "HKCU app in Program Files (x86) should be detected as x86")

	pkg64 := findPkg(pkgs, "Per-User 64-bit App")
	assert.Equal(t, "amd64", pkg64.Arch, "HKCU app in Program Files should keep platform arch")
}

// TestWindowsAppPackagesParserInstallScope covers the shape
// installedAppsScript actually emits: InstallScope/InstallUser are computed
// by the script itself (see its doc comment), not derived here from PSPath.
// One HKLM entry, one HKCU entry (the calling identity's own profile), one
// HKEY_USERS\<sid> entry for a DIFFERENT user, and a duplicate HKEY_USERS
// entry for the CALLING identity's own SID -- which the script should not
// normally emit (its own $skipSids excludes $callingSid), but the Go-side
// dedup in ParseWindowsAppPackages is a safety net for the case it does not
// exclude it (e.g. a WindowsIdentity lookup that returns a different string
// shape than the enumerated ProfileList SID).
func TestWindowsAppPackagesParserInstallScope(t *testing.T) {
	const callingSid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	const otherSid = "S-1-5-21-1111111111-2222222222-3333333333-1002"

	jsonData := `[
		{"DisplayName":"Machine App","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall","InstallLocation":"C:\\Program Files\\MachineApp","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{a}","InstallScope":"machine","InstallUser":""},
		{"DisplayName":"Caller App","DisplayVersion":"2.0","Publisher":"Test","UninstallString":"uninstall","InstallLocation":"C:\\Users\\caller\\AppData\\Local\\Programs\\CallerApp","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{b}","InstallScope":"user","InstallUser":"` + callingSid + `"},
		{"DisplayName":"Other User App","DisplayVersion":"3.0","Publisher":"Test","UninstallString":"uninstall","InstallLocation":"C:\\Users\\other\\AppData\\Local\\Programs\\OtherApp","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\` + otherSid + `\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{c}","InstallScope":"user","InstallUser":"` + otherSid + `"},
		{"DisplayName":"Caller App","DisplayVersion":"2.0","Publisher":"Test","UninstallString":"uninstall","InstallLocation":"C:\\Users\\caller\\AppData\\Local\\Programs\\CallerApp","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\` + callingSid + `\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{b}","InstallScope":"user","InstallUser":"` + callingSid + `"}
	]`

	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.17763",
		Arch:    "amd64",
		Family:  []string{"windows"},
	}

	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(jsonData))
	require.NoError(t, err)
	require.Len(t, pkgs, 3, "the duplicate HKEY_USERS entry for the calling SID must be deduped against the HKCU entry")

	// findPkg panics if the name isn't found, so reaching each assertion below
	// already proves the entry is present.
	machine := findPkg(pkgs, "Machine App")
	assert.Equal(t, "machine", machine.InstallScope)
	assert.Equal(t, "", machine.InstallUser)
	require.Len(t, machine.Files, 1)
	assert.Equal(t, `C:\Program Files\MachineApp`, machine.Files[0].Path)

	caller := findPkg(pkgs, "Caller App")
	assert.Equal(t, "user", caller.InstallScope)
	assert.Equal(t, callingSid, caller.InstallUser)
	require.Len(t, caller.Files, 1)
	assert.Equal(t, `C:\Users\caller\AppData\Local\Programs\CallerApp`, caller.Files[0].Path)

	other := findPkg(pkgs, "Other User App")
	assert.Equal(t, "user", other.InstallScope)
	assert.Equal(t, otherSid, other.InstallUser)
	require.Len(t, other.Files, 1)
	assert.Equal(t, `C:\Users\other\AppData\Local\Programs\OtherApp`, other.Files[0].Path)
}

// TestWindowsAppPackagesParserDedupWow6432NodePairSurvives pins the fix for
// the over-merge in the old dedup key: HKLM\...\Uninstall\{X} and its
// Wow6432Node sibling share InstallScope/InstallUser (both machine-scope, no
// user) and, in this scenario, the very same subkey leaf -- an x86 and an x64
// build of the same product registered under the same product code. Folding
// the two into one dedup key drops the x86 entry the old code used to report.
func TestWindowsAppPackagesParserDedupWow6432NodePairSurvives(t *testing.T) {
	jsonData := `[
		{"DisplayName":"MyApp (64-bit)","DisplayVersion":"2.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{SAME-GUID}","InstallScope":"machine","InstallUser":""},
		{"DisplayName":"MyApp (32-bit)","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{SAME-GUID}","InstallScope":"machine","InstallUser":""}
	]`

	pf := &inventory.Platform{Name: "windows", Version: "10.0.17763", Arch: "amd64", Family: []string{"windows"}}
	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(jsonData))
	require.NoError(t, err)
	require.Len(t, pkgs, 2, "the native and Wow6432Node entries are different physical registry keys and must not collapse")
}

// TestWindowsAppPackagesParserDedupKeepsConcreteSIDOverEmpty pins the fix for
// the under-merge in the old dedup key: an HKCU entry with an empty
// InstallUser (WindowsIdentity lookup failed, swallowed by
// installedAppsScript's try/catch) and its HKEY_USERS\<sid> twin used to be
// two DIFFERENT dedup keys (user differs), so they never merged and every
// caller-installed app was reported twice. The new key is root-agnostic and
// omits user, so the two collapse into one -- and the merge must keep the
// concrete SID, checked with the SID-bearing row on either side.
func TestWindowsAppPackagesParserDedupKeepsConcreteSIDOverEmpty(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-9001"
	pf := &inventory.Platform{Name: "windows", Version: "10.0.17763", Arch: "amd64", Family: []string{"windows"}}

	emptyFirst := `[
		{"DisplayName":"MyApp","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}","InstallScope":"user","InstallUser":""},
		{"DisplayName":"MyApp","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\` + sid + `\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}","InstallScope":"user","InstallUser":"` + sid + `"}
	]`
	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(emptyFirst))
	require.NoError(t, err)
	require.Len(t, pkgs, 1, "the HKCU/HKEY_USERS twin must collapse to one package")
	assert.Equal(t, sid, pkgs[0].InstallUser, "the concrete SID must survive even though the empty-user row was read first")

	sidFirst := `[
		{"DisplayName":"MyApp","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\` + sid + `\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}","InstallScope":"user","InstallUser":"` + sid + `"},
		{"DisplayName":"MyApp","DisplayVersion":"1.0","Publisher":"Test","UninstallString":"uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}","InstallScope":"user","InstallUser":""}
	]`
	pkgs2, err := ParseWindowsAppPackages(pf, strings.NewReader(sidFirst))
	require.NoError(t, err)
	require.Len(t, pkgs2, 1, "order must not matter")
	assert.Equal(t, sid, pkgs2[0].InstallUser)
}

// TestInstalledAppsScriptTreatsWellKnownSystemSIDsAsMachineScope pins the
// two SYSTEM-caller fixes in installedAppsScript itself: a LocalSystem caller
// (S-1-5-18/19/20) must not have its own HKCU tagged as a user install, and
// the Get-ItemProperty read must tolerate a hive that vanishes between
// Test-Path and the read (a user logging off, or a restrictive ACL) without
// failing the whole script. There is no PowerShell runtime here to execute
// the script against, so this pins the literal source instead of the
// behavior; a regression here is a real regression, since these are the
// exact lines the fixes touched.
func TestInstalledAppsScriptTreatsWellKnownSystemSIDsAsMachineScope(t *testing.T) {
	assert.Contains(t, installedAppsScript, "$wellKnownSystemSids", "must classify the calling SID against the well-known service SIDs")
	assert.Contains(t, installedAppsScript, "$callingIsSystem", "must branch HKCU scope/sid on whether the caller is a well-known system SID")
	assert.Contains(t, installedAppsScript, "Get-ItemProperty $_.Path -ErrorAction SilentlyContinue",
		"the per-root read must tolerate a hive that vanishes between Test-Path and the read, or the whole script exits non-zero over one profile")
}

// TestFsInstalledAppsArchAssignment validates that the exact registry path strings
// used in getFsInstalledApps produce distinct arch values on a 64-bit system.
// This is the unit-testable part of getFsInstalledApps; the full function requires
// Windows with loaded registry hive files.
func TestFsInstalledAppsArchAssignment(t *testing.T) {
	// These are the exact paths from getFsInstalledApps
	fsPaths := []string{
		"Microsoft\\Windows\\CurrentVersion\\Uninstall",
		"Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
	}
	platformArch := "amd64"

	archResults := make([]string, len(fsPaths))
	for i, p := range fsPaths {
		archResults[i] = archForRegistryPath(p, platformArch)
	}

	assert.Equal(t, "amd64", archResults[0], "native path should use platform arch")
	assert.Equal(t, "x86", archResults[1], "Wow6432Node path should use x86")
	assert.NotEqual(t, archResults[0], archResults[1], "the two paths must produce different arch values on a 64-bit system")
}

func TestCreatePackage(t *testing.T) {
	t.Run("create package with non-breaking space in name", func(t *testing.T) {
		// The name contains a non-breaking space between Server and 2017
		pkg := createPackage("GDR 2042 für SQL Server 2017 (KB5014354) (64-bit)", "1234", "windows/app", "x86_64", "Microsoft", "", nil)
		require.NotNil(t, pkg, "expected package to be created")

		// Here we check that the name is replaced with a regular space
		assert.Equal(t, "GDR 2042 für SQL Server 2017 (KB5014354) (64-bit)", pkg.Name)
	})

	t.Run("create package with non-breaking space in name - unicode", func(t *testing.T) {
		// The name contains a non-breaking space between Server and 2017
		pkg := createPackage("GDR 2042 für SQL Server\u00a02017 (KB5014354) (64-bit)", "1234", "windows/app", "x86_64", "Microsoft", "", nil)
		require.NotNil(t, pkg, "expected package to be created")

		// Here we check that the name is replaced with a regular space
		assert.Equal(t, "GDR 2042 für SQL Server 2017 (KB5014354) (64-bit)", pkg.Name)
	})

	t.Run("create package with control characters in name produces a valid purl", func(t *testing.T) {
		// Regression test for https://github.com/mondoohq/mql/issues/7975
		// Windows registry DisplayName values can carry trailing \r\n, which
		// previously leaked into the purl and failed with
		// "net/url: invalid control character in URL".
		pkg := createPackage("Arcserve UDP Host-Based VM Backup VM-Integrationsdienst\r\n", "8.0.5628.430", "windows/app", "x86_64", "Arcserve", "", nil)
		require.NotNil(t, pkg, "expected package to be created")

		// The control characters must be stripped from the name...
		assert.Equal(t, "Arcserve UDP Host-Based VM Backup VM-Integrationsdienst", pkg.Name)

		// ...and the resulting purl must be free of control characters and parseable as a URL.
		assert.NotContains(t, pkg.PUrl, "\r")
		assert.NotContains(t, pkg.PUrl, "\n")
		assert.NotContains(t, pkg.PUrl, "%0D")
		assert.NotContains(t, pkg.PUrl, "%0A")
		_, err := url.Parse(pkg.PUrl)
		assert.NoError(t, err, "purl must parse as a URL")
	})

	t.Run("create package strips control characters from version", func(t *testing.T) {
		pkg := createPackage("SomeApp", "1.2.3\r\n", "windows/app", "x86_64", "Vendor", "", nil)
		require.NotNil(t, pkg, "expected package to be created")

		assert.Equal(t, "1.2.3", pkg.Version)
		assert.NotContains(t, pkg.PUrl, "%0D")
		assert.NotContains(t, pkg.PUrl, "%0A")
	})

	t.Run("create package strips control characters from publisher", func(t *testing.T) {
		// Defends against the JSON-projection corruption mode mondoohq/server
		// observed: an Add/Remove entry whose Publisher carries a stray \r
		// can produce JSON like `{"vendor":"foo"\r"description":"…"}` after
		// PowerShell's ConvertTo-Json -Compress in some configurations,
		// which on the server side surfaces as
		// "invalid character 'd' after object key:value pair" inside
		// json.Unmarshal — and silently drops the entire OS-packages list.
		pkg := createPackage("SomeApp", "1.2.3", "windows/app", "x86_64", "Acme Corp\r\n", "", nil)
		require.NotNil(t, pkg, "expected package to be created")
		assert.Equal(t, "Acme Corp", pkg.Vendor,
			"vendor must be free of control characters so it round-trips cleanly through JSON")
		assert.NotContains(t, pkg.Vendor, "\r")
		assert.NotContains(t, pkg.Vendor, "\n")
	})

	t.Run("create package strips control characters from installLocation", func(t *testing.T) {
		// Same class of bug as vendor: installLocation lands on
		// pkg.Files[0].Path and is serialized through the same SBOM
		// projection.
		pkg := createPackage("SomeApp", "1.2.3", "windows/app", "x86_64", "Vendor",
			"C:\\Program Files\\Acme\r\n", nil)
		require.NotNil(t, pkg, "expected package to be created")
		require.Len(t, pkg.Files, 1, "installLocation must produce a Files entry")
		assert.Equal(t, "C:\\Program Files\\Acme", pkg.Files[0].Path,
			"installLocation path must be free of control characters")
	})

	t.Run("vendor + installLocation + name + version stay clean when ALL carry rot", func(t *testing.T) {
		// End-to-end check: a single Add/Remove entry where every
		// registry-derived field is dirty must still produce a clean
		// Package whose every projected field is safe to drop into a
		// JSON object body.
		pkg := createPackage(
			"SomeApp\r\n", "1.2.3\r\n", "windows/app", "x86_64",
			"Acme Corp\r\n", "C:\\Program Files\\Acme\r\n", nil)
		require.NotNil(t, pkg)
		assert.Equal(t, "SomeApp", pkg.Name)
		assert.Equal(t, "1.2.3", pkg.Version)
		assert.Equal(t, "Acme Corp", pkg.Vendor)
		require.Len(t, pkg.Files, 1)
		assert.Equal(t, "C:\\Program Files\\Acme", pkg.Files[0].Path)

		// Final guard: the projected fields together must serialize to a
		// JSON object Go's encoding/json can decode back. That's the
		// shape the server's convertPackages call would see.
		marshalled, err := json.Marshal(map[string]string{
			"name":            pkg.Name,
			"version":         pkg.Version,
			"vendor":          pkg.Vendor,
			"installLocation": pkg.Files[0].Path,
		})
		require.NoError(t, err)
		var roundtrip map[string]string
		require.NoError(t, json.Unmarshal(marshalled, &roundtrip),
			"the SBOM-shape JSON object must decode cleanly")
		assert.Equal(t, "SomeApp", roundtrip["name"])
		assert.Equal(t, "Acme Corp", roundtrip["vendor"])
	})
}

// TestCreatePackagePurlCarriesThePackageArch pins that a Windows package's purl
// reports the architecture of the PACKAGE, not of the host it was found on.
//
// Regression test for https://github.com/mondoohq/mql/issues/10636 (2). The
// purl was built without the per-package arch, so NewPackageURL fell back to
// platform.Arch: a 32-bit application on a 64-bit host was recorded as
// Arch: x86 while its purl claimed ?arch=x86_64. The purl is the field that
// reaches vulnerability matching, so the wrong one was the one that counted.
func TestCreatePackagePurlCarriesThePackageArch(t *testing.T) {
	// 64-bit host, as every modern Windows machine is.
	platform := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.19045",
		Arch:    "x86_64",
		Labels:  map[string]string{"distro-id": "windows"},
	}

	t.Run("32-bit app on a 64-bit host", func(t *testing.T) {
		pkg := createPackage("Legacy Tool", "1.2.3", "windows/app", "x86", "Acme", "", platform)
		require.NotNil(t, pkg)

		assert.Equal(t, "x86", pkg.Arch)
		assert.Contains(t, pkg.PUrl, "arch=x86",
			"the purl must carry the package's own arch")
		assert.NotContains(t, pkg.PUrl, "arch=x86_64",
			"the purl must not fall back to the host arch when the package has its own")
	})

	t.Run("appx package with its own arch", func(t *testing.T) {
		pkg := createPackage("Some.Appx", "2.0.0.0", "windows/appx", "arm64", "Acme", "", platform)
		require.NotNil(t, pkg)

		assert.True(t, strings.HasPrefix(pkg.PUrl, "pkg:appx/"), "got %q", pkg.PUrl)
		assert.Equal(t, pkg.Arch, purlQualifier(t, pkg.PUrl, "arch"),
			"Package.Arch and the purl arch qualifier must agree")
	})

	t.Run("64-bit app on a 64-bit host", func(t *testing.T) {
		pkg := createPackage("Modern Tool", "1.2.3", "windows/app", "x86_64", "Acme", "", platform)
		require.NotNil(t, pkg)

		assert.Equal(t, "x86_64", purlQualifier(t, pkg.PUrl, "arch"))
	})

	t.Run("unknown package arch falls back to the host arch", func(t *testing.T) {
		// An empty arch means the registry path told us nothing. The host arch
		// is then the best available guess, and dropping the qualifier entirely
		// would lose information a match can use.
		pkg := createPackage("Mystery Tool", "1.2.3", "windows/app", "", "Acme", "", platform)
		require.NotNil(t, pkg)

		assert.Equal(t, "x86_64", purlQualifier(t, pkg.PUrl, "arch"),
			"an unknown package arch must still fall back to the platform arch")
	})
}

// purlQualifier returns the value of one qualifier of a purl, failing the test
// if the purl does not parse.
func purlQualifier(t *testing.T, rawPurl, key string) string {
	t.Helper()
	parsed, err := packageurl.FromString(rawPurl)
	require.NoError(t, err, "purl %q must parse", rawPurl)
	value, ok := parsed.Qualifiers.Map()[key]
	require.True(t, ok, "purl %q must carry a %q qualifier", rawPurl, key)
	return value
}

// TestHotFixesToPackages_SanitizesFields pins the analogous fix for the
// Get-HotFix path: Description goes through the same PowerShell→JSON
// pipeline, so any control character there has to be stripped before it
// reaches the Package.
func TestHotFixesToPackages_SanitizesFields(t *testing.T) {
	hotfixes := []PowershellWinHotFix{
		{HotFixId: "KB5005112\r\n", Description: "Security Update\r\n"},
		{HotFixId: "KB5023789", Description: "Update"},
	}
	pkgs := HotFixesToPackages(hotfixes)
	require.Len(t, pkgs, 2)

	assert.Equal(t, "KB5005112", pkgs[0].Name, "hotfix id must be sanitized")
	assert.Equal(t, "Security Update", pkgs[0].Description, "hotfix description must be sanitized")
	assert.NotContains(t, pkgs[0].Name, "\r")
	assert.NotContains(t, pkgs[0].Description, "\n")

	// Clean inputs must pass through unchanged.
	assert.Equal(t, "KB5023789", pkgs[1].Name)
	assert.Equal(t, "Update", pkgs[1].Description)
}

// TestHotFixesToPackagesInstallScope pins hotfixes as machine-scope: Get-HotFix
// has no per-user concept, and leaving InstallScope empty would (wrongly) read
// as "no such concept" per the .lr contract, when every other Windows package
// source now reports "machine" or "user".
func TestHotFixesToPackagesInstallScope(t *testing.T) {
	pkgs := HotFixesToPackages([]PowershellWinHotFix{{HotFixId: "KB5005112"}})
	require.Len(t, pkgs, 1)
	assert.Equal(t, "machine", pkgs[0].InstallScope)
	assert.Empty(t, pkgs[0].InstallUser)
}

func TestFindAndUpdateMsExchangeSU_en(t *testing.T) {
	// Setup: create a list of packages with Exchange CU and SU
	packages := []Package{
		// This is the version of the latest CU installed on the machine
		{Name: "Microsoft Exchange Server", Version: "15.2.1748.10", PUrl: "pkg:windows/windows/Microsoft%20Exchange%20Server@15.2.1748.10?arch=AMD64"},
		// This is a SU for the CU and updates only the CU version, not the main Exchange Server version
		{Name: "Security Update for Exchange Server 2019 Cumulative Update 15 (KB5063221)", Version: "1", PUrl: "pkg:windows/windows/Security%20Update%20for%20Exchange%20Server%202019%20Cumulative%20Update%2015%20%28KB5063221%29@1?arch=AMD64"},
		// We need this version
		{Name: "Microsoft Exchange Server 2019 Cumulative Update 15", Version: "15.2.1748.36", PUrl: "pkg:windows/windows/Microsoft%20Exchange%20Server%202019%20Cumulative%20Update%2015@15.2.1748.36?arch=AMD64"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	expectedLatestVersion := "15.2.1748.36"
	// Step 1: Find SQL Server hotfixes
	cu := findExchangeCU(packages)
	require.NotNil(t, cu)

	// Step 2: Update SQL Server packages with the latest hotfix version
	updated := updateExchangePackage(packages, *cu)

	// Step 3: Check that the Exchange Server package has the updated version
	pkg := findPkgByName(updated, "Microsoft Exchange Server")
	require.NotNil(t, pkg)
	require.Equal(t, expectedLatestVersion, pkg.Version)
	assert.Equal(t, "pkg:windows/windows/Microsoft%20Exchange%20Server@"+expectedLatestVersion+"?arch=AMD64", pkg.PUrl)

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(updated, "Not a hotfix")
	require.NotNil(t, pkg)
	require.Equal(t, "1.0.0", pkg.Version)
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

func TestFindAndUpdateMsExchangeSU_de(t *testing.T) {
	// Setup: create a list of packages with Exchange CU and SU
	packages := []Package{
		// This is the version of the latest CU installed on the machine
		{Name: "Microsoft Exchange Server", Version: "15.2.1748.10", PUrl: "pkg:windows/windows/Microsoft%20Exchange%20Server@15.2.1748.10?arch=AMD64"},
		// This is a SU for the CU and updates only the CU version, not the main Exchange Server version
		{Name: "Security Update für Exchange Server 2019 Kumulatives Update 15 (KB5063221)", Version: "1", PUrl: "pkg:windows/windows/Security%20Update%20f%C3%BCr%20Exchange%20Server%202019%20Kumulatives%20Update%2015%20%28KB5063221%29@1?arch=AMD64"},
		// We need this version
		{Name: "Microsoft Exchange Server 2019 Kumulatives Update 15", Version: "15.2.1748.36", PUrl: "pkg:windows/windows/Microsoft%20Exchange%20Server%202019%20Kumulatives%20Update%2015@15.2.1748.36?arch=AMD64"},
		{Name: "Not a hotfix", Version: "1.0.0", PUrl: "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86"},
	}

	expectedLatestVersion := "15.2.1748.36"
	// Step 1: Find SQL Server hotfixes
	cu := findExchangeCU(packages)
	require.NotNil(t, cu)

	// Step 2: Update SQL Server packages with the latest hotfix version
	updated := updateExchangePackage(packages, *cu)

	// Step 3: Check that the Exchange Server package has the updated version
	pkg := findPkgByName(updated, "Microsoft Exchange Server")
	require.NotNil(t, pkg)
	require.Equal(t, expectedLatestVersion, pkg.Version)
	assert.Equal(t, "pkg:windows/windows/Microsoft%20Exchange%20Server@"+expectedLatestVersion+"?arch=AMD64", pkg.PUrl)

	// Step 5: Ensure non-SQL Server packages are unchanged
	pkg = findPkgByName(updated, "Not a hotfix")
	require.NotNil(t, pkg)
	require.Equal(t, "1.0.0", pkg.Version)
	assert.Equal(t, "pkg:windows/windows/Not%20a%20hotfix@1.0.0?arch=x86", pkg.PUrl)
}

func TestParseWinInstallDate(t *testing.T) {
	// Happy path: YYYYMMDD as set by MSI installers.
	got := parseWinInstallDate("20240315")
	assert.Equal(t, time.Date(2024, time.March, 15, 0, 0, 0, 0, time.UTC), got)

	// Empty input (most non-MSI publishers omit InstallDate).
	assert.True(t, parseWinInstallDate("").IsZero())

	// Garbage doesn't crash, just returns zero.
	assert.True(t, parseWinInstallDate("not-a-date").IsZero())
	assert.True(t, parseWinInstallDate("2024-03-15").IsZero()) // wrong format
}

func TestWindowsAppPackagesParserInstallDate(t *testing.T) {
	// Two entries: one with InstallDate set, one missing it. Mirrors the
	// real-world mix in the Uninstall registry.
	jsonData := `[
		{"DisplayName":"App With Date","DisplayVersion":"1.0","Publisher":"Acme","EstimatedSize":100,"InstallSource":null,"UninstallString":"uninstall","InstallLocation":"","InstallDate":"20240315","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}"},
		{"DisplayName":"App Without Date","DisplayVersion":"2.0","Publisher":"Acme","EstimatedSize":100,"InstallSource":null,"UninstallString":"uninstall","InstallLocation":"","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{def}"}
	]`
	pf := &inventory.Platform{
		Name:    "windows",
		Version: "10.0.17763",
		Arch:    "amd64",
		Family:  []string{"windows"},
	}
	pkgs, err := ParseWindowsAppPackages(pf, strings.NewReader(jsonData))
	require.NoError(t, err)
	require.Equal(t, 2, len(pkgs))

	withDate := findPkg(pkgs, "App With Date")
	require.NotNil(t, withDate)
	assert.Equal(t, time.Date(2024, time.March, 15, 0, 0, 0, 0, time.UTC), withDate.InstallDate)

	withoutDate := findPkg(pkgs, "App Without Date")
	require.NotNil(t, withoutDate)
	assert.True(t, withoutDate.InstallDate.IsZero(), "missing InstallDate registry value yields zero time")
}

// regWireValue / regWireItem mirror the JSON shape emitted by the PowerShell
// registry probe (registry.GetRegistryKeyItemScript), so tests can feed
// getDotNetFramework's readRegistryItems realistic payloads.
type regWireValue struct {
	Kind int `json:"kind"`
	Data any `json:"data"`
}

type regWireItem struct {
	Key   string       `json:"key"`
	Value regWireValue `json:"value"`
}

func regItemsJSON(t *testing.T, items ...regWireItem) string {
	t.Helper()
	b, err := json.Marshal(items)
	require.NoError(t, err)
	return string(b)
}

func szItem(key, value string) regWireItem {
	return regWireItem{Key: key, Value: regWireValue{Kind: registry.SZ, Data: value}}
}

func dwordItem(key string, value int) regWireItem {
	return regWireItem{Key: key, Value: regWireValue{Kind: registry.DWORD, Data: value}}
}

func TestGetDotNetFramework(t *testing.T) {
	const (
		v4Key   = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full"
		v35Key  = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.5"
		v4Path  = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\"
		v35Path = "C:\\Windows\\Microsoft.NET\\Framework64\\v3.5\\"
	)

	// Command keys exactly as getDotNetFramework issues them over the connection.
	v4RegCmd := powershell.Encode(registry.GetRegistryKeyItemScript(v4Key))
	v35RegCmd := powershell.Encode(registry.GetRegistryKeyItemScript(v35Key))
	v4VerCmd := powershell.Encode("\n((Get-Item \"" + v4Path + "clr.dll\").VersionInfo).ProductVersion\n")
	v35VerCmd := powershell.Encode(dotNetClr2VersionScript)

	v4RegItems := regItemsJSON(t, szItem("InstallPath", v4Path), dwordItem("Release", 528449))
	v4RegNoPath := regItemsJSON(t, dwordItem("Release", 528449))
	v35Installed := regItemsJSON(t, dwordItem("Install", 1), szItem("InstallPath", v35Path))
	v35NotInstalled := regItemsJSON(t, dwordItem("Install", 0), szItem("InstallPath", v35Path))

	// Trailing CRLF verifies runPwshVersion trims the raw stdout.
	v4Ver := snapCommandResult{stdout: "4.8.4795.0\r\n"}
	v35Ver := snapCommandResult{stdout: "2.0.50727.9182\r\n"}

	type wantPkg struct {
		name    string
		version string
	}
	tests := []struct {
		name     string
		commands map[string]snapCommandResult
		want     []wantPkg
	}{
		{
			name: "both 3.5 and 4.x present, reported side by side",
			commands: map[string]snapCommandResult{
				v4RegCmd:  {stdout: v4RegItems},
				v4VerCmd:  v4Ver,
				v35RegCmd: {stdout: v35Installed},
				v35VerCmd: v35Ver,
			},
			want: []wantPkg{
				{"Microsoft .NET Framework", "4.8.4795.0"},
				{"Microsoft .NET Framework", "2.0.50727.9182"},
			},
		},
		{
			name: "only 4.x present (v3.5 key missing)",
			commands: map[string]snapCommandResult{
				v4RegCmd: {stdout: v4RegItems},
				v4VerCmd: v4Ver,
			},
			want: []wantPkg{{"Microsoft .NET Framework", "4.8.4795.0"}},
		},
		{
			name: "only 3.5 present (v4 key missing), sourced from CLR 2.0 build",
			commands: map[string]snapCommandResult{
				v35RegCmd: {stdout: v35Installed},
				v35VerCmd: v35Ver,
			},
			want: []wantPkg{{"Microsoft .NET Framework", "2.0.50727.9182"}},
		},
		{
			name: "3.5 key present but Install=0 is not reported",
			commands: map[string]snapCommandResult{
				v4RegCmd:  {stdout: v4RegItems},
				v4VerCmd:  v4Ver,
				v35RegCmd: {stdout: v35NotInstalled},
				v35VerCmd: v35Ver,
			},
			want: []wantPkg{{"Microsoft .NET Framework", "4.8.4795.0"}},
		},
		{
			name: "4.x key present without InstallPath is skipped",
			commands: map[string]snapCommandResult{
				v4RegCmd: {stdout: v4RegNoPath},
				v4VerCmd: v4Ver,
			},
			want: nil,
		},
		{
			name: "4.x present but clr.dll version blank is skipped",
			commands: map[string]snapCommandResult{
				v4RegCmd: {stdout: v4RegItems},
				v4VerCmd: {stdout: "\r\n"},
			},
			want: nil,
		},
		{
			name:     "neither runtime present",
			commands: map[string]snapCommandResult{},
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &WinPkgManager{
				conn:     &snapTestConnection{commands: tt.commands},
				platform: &inventory.Platform{Name: "windows", Arch: "amd64", Family: []string{"windows"}},
			}

			pkgs, err := w.getDotNetFramework()
			require.NoError(t, err)
			require.Len(t, pkgs, len(tt.want))
			for i, exp := range tt.want {
				assert.Equal(t, exp.name, pkgs[i].Name, "package %d name", i)
				assert.Equal(t, exp.version, pkgs[i].Version, "package %d version", i)
				assert.Equal(t, "windows/app", pkgs[i].Format, "package %d format", i)
				assert.Equal(t, "amd64", pkgs[i].Arch, "package %d arch", i)
				// The .NET Framework runtime is read from a single machine-wide
				// HKLM key with no per-user concept; leaving this empty would
				// break the .lr contract that empty installScope means "no such
				// concept" now that every other Windows package source sets it.
				assert.Equal(t, "machine", pkgs[i].InstallScope, "package %d installScope", i)
			}
		})
	}
}

// The native registry reader and the PowerShell path read the same Uninstall
// key values into the same package fields, InstallDate included (#11254).
func TestWindowsAppInstallDateNativeAndPowerShellAgree(t *testing.T) {
	pf := &inventory.Platform{Name: "windows", Version: "10.0.20348", Arch: "amd64", Family: []string{"windows"}}
	for _, tc := range []struct{ name, raw string }{
		{"MSI date", "20260909"},
		{"no date", ""},
		{"unparseable", "9/9/2026"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sz := func(k, v string) registry.RegistryKeyItem {
				return registry.RegistryKeyItem{Key: k, Value: registry.RegistryKeyValue{Kind: registry.SZ, String: v}}
			}
			items := []registry.RegistryKeyItem{
				sz("DisplayName", "Amazon SSM Agent"),
				sz("DisplayVersion", "3.3.1"),
				sz("Publisher", "Amazon Web Services"),
				sz("UninstallString", "MsiExec.exe /X{abc}"),
			}
			if tc.raw != "" {
				items = append(items, sz("InstallDate", tc.raw))
			}
			native, _ := getPackageFromRegistryKeyItems(items, pf, "amd64")
			require.NotNil(t, native)

			js := `[{"DisplayName":"Amazon SSM Agent","DisplayVersion":"3.3.1","Publisher":"Amazon Web Services",` +
				`"UninstallString":"MsiExec.exe /X{abc}","InstallDate":"` + tc.raw + `",` +
				`"PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{abc}"}]`
			remote, err := ParseWindowsAppPackages(pf, strings.NewReader(js))
			require.NoError(t, err)
			require.Len(t, remote, 1)

			assert.Equal(t, remote[0].InstallDate, native.InstallDate)
			if tc.raw == "20260909" {
				assert.Equal(t, time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC), native.InstallDate)
			} else {
				assert.True(t, native.InstallDate.IsZero())
			}
		})
	}
}

type interruptedAppxFS struct {
	afero.Fs
	err error
}

func (f interruptedAppxFS) Find(string, *regexp.Regexp, string, *uint32, *int) ([]string, error) {
	return nil, f.err
}
func TestGetFsAppxPackagesPropagatesInterruptedSearch(t *testing.T) {
	for _, failure := range []error{fsutil.ErrFindLimit, context.Canceled, context.DeadlineExceeded} {
		target := interruptedAppxFS{Fs: afero.NewMemMapFs(), err: failure}
		conn, err := fsconn.NewFileSystemConnectionWithFs(1, &inventory.Config{}, &inventory.Asset{}, "", nil, target)
		require.NoError(t, err)
		w := &WinPkgManager{conn: conn}
		pkgs, err := w.getFsAppxPackages()
		require.ErrorIs(t, err, failure)
		require.Nil(t, pkgs)
	}
}

func TestCBSUpdatesToHotfixPackages(t *testing.T) {
	installed := time.Date(2026, 8, 10, 15, 49, 51, 376640800, time.UTC)
	pkgs := HotFixesToPackages(CBSUpdatesToHotfixes([]winres.CBSUpdate{
		{KB: "KB5120228", ReleaseType: "Security Update", InstalledOn: &installed, PackageName: "Package_for_HotpatchFix_33222~x"},
		{KB: "KB5120708", ReleaseType: "Update"},
	}))
	require.Len(t, pkgs, 2)

	assert.Equal(t, "KB5120228", pkgs[0].Name)
	assert.Equal(t, "Security Update", pkgs[0].Description)
	assert.Equal(t, "windows/hotfix", pkgs[0].Format)
	assert.Equal(t, installScopeMachine, pkgs[0].InstallScope)
	// like Get-HotFix, the calendar day at UTC midnight
	assert.Equal(t, time.Date(2026, 8, 10, 0, 0, 0, 0, time.UTC), pkgs[0].InstallDate)

	assert.Equal(t, "KB5120708", pkgs[1].Name)
	assert.True(t, pkgs[1].InstallDate.IsZero(), "no install time is null, not a made-up date")
}

// dotNetHive serves registry keys of the SOFTWARE hive by path.
type dotNetHive map[string][]registry.RegistryKeyItem

func (h dotNetHive) GetNativeRegistryKeyItems(id, path string) ([]registry.RegistryKeyItem, error) {
	if items, ok := h[path]; ok {
		return items, nil
	}
	return nil, errors.New("key not found")
}

type memFsConn struct {
	shared.Connection
	fs afero.Fs
}

func (c *memFsConn) FileSystem() afero.Fs { return c.fs }

func TestGetFsDotNetFramework(t *testing.T) {
	const (
		key4x  = `Microsoft\NET Framework Setup\NDP\v4\Full`
		key35  = `Microsoft\NET Framework Setup\NDP\v3.5`
		clr4   = "Windows/Microsoft.NET/Framework64/v4.0.30319/clr.dll"
		dir2   = "Windows/Microsoft.NET/Framework64/v2.0.50727/"
		dir2x  = "Windows/Microsoft.NET/Framework/v2.0.50727/"
		path4x = `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\`
		path35 = `C:\Windows\Microsoft.NET\Framework64\v3.5\`
	)
	str := func(k, v string) registry.RegistryKeyItem {
		return registry.RegistryKeyItem{Key: k, Value: registry.RegistryKeyValue{Kind: registry.SZ, String: v}}
	}
	dword := func(k string, n int64) registry.RegistryKeyItem {
		return registry.RegistryKeyItem{Key: k, Value: registry.RegistryKeyValue{Kind: registry.DWORD, Number: n}}
	}
	hive4x := []registry.RegistryKeyItem{str("InstallPath", path4x), dword("Release", 533320)}
	hive35 := []registry.RegistryKeyItem{dword("Install", 1), str("InstallPath", `C:\Windows\Microsoft.NET\Framework64\v3.5\`)}
	// The fixed product version is deliberately not the one reported; the
	// ProductVersion string is.
	pe := func(v [4]uint16) []byte {
		return buildPEStrings(t, v, [4]uint16{4, 0, 30319, 0}, []string{"ProductVersion", fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])}, true)
	}

	type files map[string][]byte

	// Measured fixtures. The PE images are synthesized from the version
	// resources measured on the VMs (no Microsoft binaries are shipped): the
	// fixed file version, the fixed product version and the FileVersion and
	// ProductVersion strings.
	realPE := func(file, product [4]uint16, fileStr, productStr string) []byte {
		return buildPEStrings(t, file, product, []string{"FileVersion", fileStr, "ProductVersion", productStr}, true)
	}
	// clr.dll sits in Framework and Framework64, identical per VM.
	clrFiles := func(img []byte) files {
		return files{
			"Windows/Microsoft.NET/Framework/v4.0.30319/clr.dll":   img,
			"Windows/Microsoft.NET/Framework64/v4.0.30319/clr.dll": img,
		}
	}
	merge := func(fs ...files) files {
		out := files{}
		for _, f := range fs {
			maps.Copy(out, f)
		}
		return out
	}
	clr2 := func(name string, v uint16, fileStr string) files {
		img := realPE([4]uint16{2, 0, 50727, v}, [4]uint16{2, 0, 50727, v}, fileStr, fmt.Sprintf("2.0.50727.%d", v))
		return files{dir2 + name: img, dir2x + name: img}
	}
	// The CLR 2.0 files measured on Server 2022 and Win11 x64 (the directory
	// holds 84 DLLs, these three are representative). System.dll is pinned to
	// an older build next to mscorlib.dll.
	realClr2 := merge(
		clr2("mscorlib.dll", 9188, "2.0.50727.9188 (WinRelRS6.050727-9100)"),
		clr2("mscorwks.dll", 9188, "2.0.50727.9188 (WinRelRS6.050727-9100)"),
		clr2("System.dll", 9182, "2.0.50727.9182 (WinRelRS6.050727-9100)"),
	)
	clr4Server2022 := clrFiles(realPE([4]uint16{4, 8, 4811, 0}, [4]uint16{4, 0, 30319, 0}, "4.8.4811.0 built by: NET48REL1LAST_B", "4.8.4811.0"))
	clr4Server2016 := clrFiles(realPE([4]uint16{4, 7, 4150, 0}, [4]uint16{4, 0, 30319, 0}, "4.7.4150.0 built by: NET472REL1LAST_B", "4.7.4150.0"))
	clr4Win11 := clrFiles(realPE([4]uint16{4, 8, 9363, 0}, [4]uint16{4, 0, 30319, 0}, "4.8.9363.0 built by: NET481REL1LAST_25H2_B", "4.8.9363.0"))

	// Real registry keys, every value present on the VM.
	full4x := func(release int64, version string) []registry.RegistryKeyItem {
		return []registry.RegistryKeyItem{
			dword("CBS", 1), dword("Install", 1), str("InstallPath", path4x), dword("Release", release),
			dword("Servicing", 0), str("TargetVersion", "4.0.0"), str("Version", version),
		}
	}
	real35 := []registry.RegistryKeyItem{
		dword("CBS", 1), dword("Install", 1), str("InstallPath", path35), dword("SP", 1), str("Version", "3.5.30729.4926"),
	}

	// Synthetic fixture: invented versions (not from any VM) covering edge
	// cases no VM showed: a 32-bit directory newer than the 64-bit one, a
	// string suffix, a non-CLR 2.0 file.
	both := files{
		clr4:                  pe([4]uint16{4, 8, 9310, 0}),
		dir2 + "mscorlib.dll": pe([4]uint16{2, 0, 50727, 9149}),
		// pinned to an older build for side-by-side compatibility
		dir2 + "System.dll": pe([4]uint16{2, 0, 50727, 4927}),
		// the 32-bit directory can hold a newer build than the 64-bit one
		dir2x + "mscorlib.dll": pe([4]uint16{2, 0, 50727, 9200}),
		// text after the version is cut off
		dir2 + "suffix.dll": buildPEStrings(t, [4]uint16{2, 0, 50727, 1}, [4]uint16{2, 0, 50727, 9300}, []string{"ProductVersion", "2.0.50727.9300 (built)"}, true),
		// not a CLR 2.0 build: ignored
		dir2 + "other.dll": pe([4]uint16{3, 5, 30729, 9999}),
	}

	cases := []struct {
		name  string
		arch  string // platform architecture; AMD64 when empty
		hive  dotNetHive
		files files
		want  []string // version@installLocation
	}{
		// Measured: values read from each VM on 2026-10-23. The expected
		// versions match the live local scan of
		// packages.where(name == "Microsoft .NET Framework") on that VM.
		{name: "Server 2022 with 3.5", hive: dotNetHive{key4x: full4x(528449, "4.8.04161"), key35: real35}, files: merge(clr4Server2022, realClr2),
			want: []string{`4.8.4811.0@` + path4x, `2.0.50727.9188@` + path35}},
		{name: "Server 2016 without 3.5", hive: dotNetHive{key4x: full4x(461814, "4.7.03062")}, files: clr4Server2016,
			want: []string{`4.7.4150.0@` + path4x}},
		{name: "Win11 24H2 x64 with 3.5", hive: dotNetHive{key4x: full4x(533509, "4.8.09221"), key35: real35}, files: merge(clr4Win11, realClr2),
			want: []string{`4.8.9363.0@` + path4x, `2.0.50727.9188@` + path35}},
		{name: "Win11 24H2 ARM64 without 3.5", arch: "ARM64", hive: dotNetHive{key4x: full4x(533509, "4.8.09221")}, files: clr4Win11,
			want: []string{`4.8.9363.0@` + path4x}},

		// Synthetic: edge cases no VM showed, on invented versions.
		{name: "4.x only", hive: dotNetHive{key4x: hive4x}, files: both, want: []string{`4.8.9310.0@` + path4x}},
		{name: "3.5 only", hive: dotNetHive{key35: hive35}, files: both, want: []string{`2.0.50727.9300@C:\Windows\Microsoft.NET\Framework64\v3.5\`}},
		{name: "both", hive: dotNetHive{key4x: hive4x, key35: hive35}, files: both, want: []string{`4.8.9310.0@` + path4x, `2.0.50727.9300@C:\Windows\Microsoft.NET\Framework64\v3.5\`}},
		{name: "absent keys", hive: dotNetHive{}, files: both, want: nil},
		{name: "3.5 with Install=0", hive: dotNetHive{key35: {dword("Install", 0), str("InstallPath", "x")}}, files: both, want: nil},
		{name: "4.x without InstallPath", hive: dotNetHive{key4x: {dword("Release", 533320)}}, files: both, want: nil},
		{name: "missing clr.dll", hive: dotNetHive{key4x: hive4x}, files: files{}, want: nil},
		{name: "3.5 without CLR 2.0 files", hive: dotNetHive{key35: hive35}, files: files{clr4: both[clr4]}, want: nil},
		{name: "%WINDIR% in InstallPath", hive: dotNetHive{key4x: {str("InstallPath", `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319`)}}, files: both, want: []string{`4.8.9310.0@%WINDIR%\Microsoft.NET\Framework64\v4.0.30319`}},
		{name: "InstallPath on another drive", hive: dotNetHive{key4x: {str("InstallPath", `D:\Windows\Microsoft.NET\Framework64\v4.0.30319\`)}}, files: both, want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			for p, data := range tc.files {
				require.NoError(t, afero.WriteFile(fs, p, data, 0o644))
			}
			arch := tc.arch
			if arch == "" {
				arch = "AMD64"
			}
			w := &WinPkgManager{conn: &memFsConn{fs: fs}, platform: &inventory.Platform{Name: "windows", Arch: arch}}
			got := []string{}
			for _, p := range w.getFsDotNetFramework(tc.hive) {
				assert.Equal(t, "Microsoft .NET Framework", p.Name)
				assert.Equal(t, "Microsoft", p.Vendor)
				assert.Equal(t, arch, p.Arch)
				assert.Equal(t, installScopeMachine, p.InstallScope)
				require.Len(t, p.Files, 1)
				got = append(got, p.Version+"@"+p.Files[0].Path)
			}
			if tc.want == nil {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

// The rows below are the uninstall entries SQL Server registered on Windows
// Server test VMs with side-by-side instances; the expected versions are each
// instance's sqlservr.exe ProductVersion after the step. One instance
// registers two "Database Engine Services" rows (engine and resource MSI),
// both at the release's base build.
func sqlPkg(name, version string) Package {
	return Package{Name: name, Version: version, PUrl: "pkg:windows/windows/" + url.PathEscape(name) + "@" + version + "?arch=AMD64"}
}

func sqlVersions(pkgs []Package) map[string]string {
	out := map[string]string{}
	for _, p := range pkgs {
		out[p.Name] = p.Version
	}
	return out
}

func stampSql(pkgs []Package) []Package {
	return stampMsSqlPackages(pkgs, append(findMsSqlHotfixes(pkgs), findMsSqlGdrUpdates(pkgs)...))
}

func TestStampMsSqlPackages_SideBySideReleases(t *testing.T) {
	t.Run("2022 on the CU track beside 2025 on the GDR track", func(t *testing.T) {
		got := sqlVersions(stampSql([]Package{
			sqlPkg("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
			sqlPkg("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
			sqlPkg("Microsoft VSS Writer for SQL Server 2022", "16.0.1000.6"),
			sqlPkg("Hotfix 4295 for SQL Server 2022 (KB5104824) (64-bit)", "16.0.4295.3"),
			sqlPkg("Hotfix 4305 for SQL Server 2022 (KB5126934) (64-bit)", "16.0.4305.5"),
			sqlPkg("SQL Server 2025 Database Engine Services", "17.0.1000.7"),
			sqlPkg("SQL Server 2025 Database Engine Services", "17.0.1000.7"),
			sqlPkg("SQL Server 2025 Common Files", "17.0.1000.7"),
			sqlPkg("GDR 1145 for SQL Server 2025 (KB5128492) (64-bit)", "17.0.1145.4"),
		}))
		assert.Equal(t, "16.0.4305.5", got["SQL Server 2022 Database Engine Services"])
		assert.Equal(t, "16.0.4305.5", got["Microsoft VSS Writer for SQL Server 2022"])
		assert.Equal(t, "17.0.1145.4", got["SQL Server 2025 Database Engine Services"], "the 2025 GDR is that release's patch level")
		assert.Equal(t, "17.0.1145.4", got["SQL Server 2025 Common Files"])
		assert.Equal(t, "17.0.1145.4", got["GDR 1145 for SQL Server 2025 (KB5128492) (64-bit)"], "an update row keeps its own version")
	})

	t.Run("patched 2019 beside an unpatched 2022", func(t *testing.T) {
		got := sqlVersions(stampSql([]Package{
			sqlPkg("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
			sqlPkg("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
			sqlPkg("SQL Server 2022 Common Files", "16.0.1000.6"),
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2019 Common Files", "15.0.2000.5"),
			sqlPkg("Hotfix 4430 for SQL Server 2019 (KB5054833) (64-bit)", "15.0.4430.1"),
			sqlPkg("Hotfix 4500 for SQL Server 2019 (KB5128494) (64-bit)", "15.0.4500.2"),
		}))
		assert.Equal(t, "15.0.4500.2", got["SQL Server 2019 Database Engine Services"])
		assert.Equal(t, "15.0.4500.2", got["SQL Server 2019 Common Files"])
		assert.Equal(t, "16.0.1000.6", got["SQL Server 2022 Database Engine Services"], "no 2022 update is installed")
		assert.Equal(t, "16.0.1000.6", got["SQL Server 2022 Common Files"])
	})

	t.Run("two instances of one release are not stamped", func(t *testing.T) {
		// A default instance at CU32+GDR (15.0.4500.2) and a named instance
		// installed afterwards at RTM (15.0.2000.5): one Hotfix row serves both.
		got := sqlVersions(stampSql([]Package{
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("Hotfix 4500 for SQL Server 2019 (KB5128494) (64-bit)", "15.0.4500.2"),
		}))
		assert.Equal(t, "15.0.2000.5", got["SQL Server 2019 Database Engine Services"], "the RTM instance must not be reported as patched")
	})

	t.Run("an update without a release in its name stamps the host's only release", func(t *testing.T) {
		got := sqlVersions(stampSql([]Package{
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("Hotfix KB5001091 SQL Server", "15.0.4123.1"),
		}))
		assert.Equal(t, "15.0.4123.1", got["SQL Server 2019 Database Engine Services"])
	})

	t.Run("an update without a release in its name is ignored with several releases", func(t *testing.T) {
		got := sqlVersions(stampSql([]Package{
			sqlPkg("SQL Server 2019 Database Engine Services", "15.0.2000.5"),
			sqlPkg("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
			sqlPkg("Hotfix KB5001091 SQL Server", "15.0.4123.1"),
		}))
		assert.Equal(t, "15.0.2000.5", got["SQL Server 2019 Database Engine Services"])
		assert.Equal(t, "16.0.1000.6", got["SQL Server 2022 Database Engine Services"])
	})
}

func TestCompareMsSqlVersions(t *testing.T) {
	assert.Equal(t, 1, compareMsSqlVersions("16.0.4305.5", "9.0.5000.0"))
	assert.Equal(t, -1, compareMsSqlVersions("15.0.4430.1", "15.0.4500.2"))
	assert.Equal(t, 0, compareMsSqlVersions("17.0.1145.4", "17.0.1145.4"))
}

// appxStubConnection answers every RunCommand with a fixed result.
type appxStubConnection struct {
	shared.Connection
	cmd *shared.Command
	err error
}

func (c *appxStubConnection) RunCommand(command string) (*shared.Command, error) {
	return c.cmd, c.err
}

func appxCommand(stdout, stderr string, exit int) *shared.Command {
	return &shared.Command{
		Stdout:     bytes.NewBufferString(stdout),
		Stderr:     bytes.NewBufferString(stderr),
		ExitStatus: exit,
	}
}

const appxValidJSON = `[{"Name":"Microsoft.Windows.Cortana","PackageFullName":"Microsoft.Windows.Cortana_1.11.5.17763_neutral_neutral_cw5n1h2txyewy","Architecture":11,"Version":"1.11.5.17763","Publisher":"CN=Microsoft Windows","InstallLocation":"C:\\Windows\\SystemApps\\Cortana"}]`

func TestGetPwshAppxPackages_RunCommandErrorIsWrapped(t *testing.T) {
	cause := errors.New("ssh session closed")
	w := &WinPkgManager{conn: &appxStubConnection{err: cause}, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.ErrorIs(t, err, cause)
	assert.Contains(t, err.Error(), "ssh session closed")
}

func TestGetPwshAppxPackages_FailureNamesExitStatusAndStderr(t *testing.T) {
	// Synthetic: shaped like a PowerShell error record, not copied from a host.
	stderr := "Get-AppxPackage : Access is denied.\r\nAt line:1 char:1"
	conn := &appxStubConnection{cmd: appxCommand("Get-AppxPackage failed", stderr, 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit status 1")
	assert.Contains(t, err.Error(), "Get-AppxPackage : Access is denied. At line:1 char:1")
	assert.NotContains(t, err.Error(), "\n")
}

func TestGetPwshAppxPackages_StderrIsBounded(t *testing.T) {
	conn := &appxStubConnection{cmd: appxCommand("not json", strings.Repeat("x", 5000), 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := w.getPwshAppxPackages()
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 1024)
}

func TestGetPwshAppxPackages_NonZeroExitWithValidJSONSucceeds(t *testing.T) {
	conn := &appxStubConnection{cmd: appxCommand(appxValidJSON, "some warning", 1)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := w.getPwshAppxPackages()
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "Microsoft.Windows.Cortana", pkgs[0].Name)
}

func TestGetPwshAppxPackages_EmptyOutputStillSucceeds(t *testing.T) {
	// unchanged behavior: no output parses as an empty list
	conn := &appxStubConnection{cmd: appxCommand("", "", 0)}
	w := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := w.getPwshAppxPackages()
	require.NoError(t, err)
	assert.Empty(t, pkgs)
}

// fallbackTestConnection answers Get-HotFix with an error (or output) and the
// SID-free fallback query with its own error (or output), and counts both.
type fallbackTestConnection struct {
	*injectionTestConnection

	getHotFixErr    error
	fallbackStdout  string
	fallbackErr     error
	fallbackCmdRuns int
}

func (c *fallbackTestConnection) RunCommand(command string) (*shared.Command, error) {
	switch command {
	case powershell.Wrap(WINDOWS_QUERY_HOTFIXES):
		if c.getHotFixErr != nil {
			c.mu.Lock()
			c.calls++
			c.mu.Unlock()
			return nil, c.getHotFixErr
		}
	case powershell.Wrap(windowsQueryHotfixesNoSID):
		c.mu.Lock()
		c.fallbackCmdRuns++
		c.mu.Unlock()
		if c.fallbackErr != nil {
			return nil, c.fallbackErr
		}
		return &shared.Command{
			Command: command,
			Stdout:  bytes.NewBufferString(c.fallbackStdout),
			Stderr:  bytes.NewBufferString(""),
		}, nil
	}
	return c.injectionTestConnection.RunCommand(command)
}

// The fallback script emits the same shape as Get-HotFix (InstalledOn goes
// through the same ScriptProperty); only InstalledBy is the raw SID.
const fallbackTestHotfixJSON = `[{"Status":"Installed","Description":"Update","HotFixId":"KB5034441","Caption":"http://support.microsoft.com/?kbid=5034441","InstalledOn":{"value":"/Date(1705334400000)/","DateTime":"Wednesday, January 17, 2024 12:00:00 AM"},"InstalledBy":"S-1-5-18"}]`

func newFallbackConn(id uint32) *fallbackTestConnection {
	return &fallbackTestConnection{injectionTestConnection: newInjectionTestConnection(id, injectionTestHotfixJSON)}
}

func hotfixPkg(pkgs []Package, name string) *Package {
	for i := range pkgs {
		if pkgs[i].Format == "windows/hotfix" && pkgs[i].Name == name {
			return &pkgs[i]
		}
	}
	return nil
}

func TestWinPkgManagerList_GetHotfixSucceedsNoFallback(t *testing.T) {
	conn := newFallbackConn(10)
	conn.fallbackStdout = fallbackTestHotfixJSON
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := mgr.List()
	require.NoError(t, err)
	assert.NotNil(t, hotfixPkg(pkgs, "KB5034441"))
	assert.Equal(t, 0, conn.fallbackCmdRuns, "fallback must not run when Get-HotFix succeeds")
}

func TestWinPkgManagerList_GetHotfixTimeoutUsesFallback(t *testing.T) {
	conn := newFallbackConn(11)
	conn.getHotFixErr = context.DeadlineExceeded
	conn.fallbackStdout = fallbackTestHotfixJSON
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	pkgs, err := mgr.List()
	require.NoError(t, err)
	p := hotfixPkg(pkgs, "KB5034441")
	require.NotNil(t, p)
	assert.Equal(t, 1, conn.fallbackCmdRuns)

	// the fallback entry yields the same Package as the equivalent Get-HotFix entry
	viaGetHotFix, err := ParseWindowsHotfixes(bytes.NewBufferString(injectionTestHotfixJSON))
	require.NoError(t, err)
	want := HotFixesToPackages(viaGetHotFix)[0]
	assert.Equal(t, want.Name, p.Name)
	assert.Equal(t, want.Description, p.Description)
	assert.True(t, want.InstallDate.Equal(p.InstallDate), "install date must match Get-HotFix's: %v vs %v", want.InstallDate, p.InstallDate)
	assert.False(t, p.InstallDate.IsZero())
}

func TestWinPkgManagerList_GetHotfixAndFallbackFailIsError(t *testing.T) {
	conn := newFallbackConn(12)
	conn.getHotFixErr = context.DeadlineExceeded
	conn.fallbackErr = errors.New("WMI provider failure")
	mgr := &WinPkgManager{conn: conn, platform: injectionTestPlatform()}

	_, err := mgr.List()
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "could not fetch hotfixes")
	assert.Contains(t, err.Error(), "WMI provider failure", "the fallback's own failure must be visible too")
	assert.Equal(t, 1, conn.fallbackCmdRuns)
}

// appxFailingConnection fails the appx query and answers everything else like
// injectionTestConnection.
type appxFailingConnection struct {
	*injectionTestConnection
	appxRuns int
}

func (c *appxFailingConnection) RunCommand(command string) (*shared.Command, error) {
	if command == powershell.Wrap(WINDOWS_QUERY_APPX_PACKAGES) {
		c.mu.Lock()
		c.appxRuns++
		c.mu.Unlock()
		return nil, errors.New("appx query failed")
	}
	return c.injectionTestConnection.RunCommand(command)
}

func TestWinPkgManagerList_AppxFailureKeepsOtherPackages(t *testing.T) {
	conn := &appxFailingConnection{injectionTestConnection: newInjectionTestConnection(13, injectionTestHotfixJSON)}
	platform := injectionTestPlatform()
	platform.Version = "26200" // appx is queried on build > 10240 only
	mgr := &WinPkgManager{conn: conn, platform: platform}

	pkgs, err := mgr.List()
	require.NoError(t, err)
	assert.Equal(t, 1, conn.appxRuns, "the appx query must have run and failed")
	assert.NotNil(t, hotfixPkg(pkgs, "KB5034441"), "hotfixes must survive a failed appx query")
	for _, p := range pkgs {
		assert.NotEqual(t, "windows/appx", p.Format)
	}
}

func TestDotNetClrVersionScriptQuotesPath(t *testing.T) {
	// Synthetic: PowerShell expands $ inside double quotes.
	assert.Contains(t, dotNetClrVersionScript(`C:\$tools\v4\`), `(Get-Item 'C:\$tools\v4\clr.dll')`)
}
