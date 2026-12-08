// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/registry"
)

// The python.org 3.13.15 (64-bit) installer, read from a Windows 11 24H2 host
// after an all-users install (InstallAllUsers=1): the bundle's Uninstall entry
// is in the installing user's hive, its nine MSIs are under
// Installer\UserData\S-1-5-18\Products. A per-user install of the same
// installer writes the same ProductCodes, under that user's UserData SID.
const (
	pythonBundleKey         = "{bdda61aa-57d0-45c8-ae92-fa67d560e32f}"
	pythonBundleUpgradeCode = "{F96F59BD-3E48-5E4E-B1A4-6CAFADEFEAE8}"
	pythonVersion           = "3.13.15150.0"
	pythonPublisher         = "Python Software Foundation"
	pythonUserSid           = "S-1-5-21-1881327433-3187247732-2614697556-1000"
)

var pythonMsis = []struct{ component, productKey, packed string }{
	{"Standard Library", "{29A6183F-228C-4370-A85B-3201A078453E}", "F3816A92C82207348AB523100A8754E3"},
	{"Core Interpreter", "{6A138749-F2A9-4B24-B384-DC423B4057AC}", "947831A69A2F42B43B48CD24B30475CA"},
	{"Development Libraries", "{6BD0AB95-5A14-418B-9552-0636E3508078}", "59BA0DB641A5B814592560633E050887"},
	{"Documentation", "{76BFDF3B-8CBB-42C5-A76D-C745EEC564DE}", "B3FDFB67BBC85C247AD67C54EE5C46ED"},
	{"Test Suite", "{82EA641D-FA5D-4F76-AF39-619BFC40399D}", "D146AE28D5AF67F4FA9316B9CF0493D9"},
	{"Executables", "{B90F2CB7-E388-48FF-BA03-BE13F5445D45}", "7BC2F09B883EFF84AB30EB315F44D554"},
	{"Add to Path", "{CCE2CFC0-BE0F-42FE-B20B-9B6DB711A130}", "0CFC2ECCF0EBEF242BB0B9D67B111A03"},
	{"Tcl/Tk Support", "{DFDDB8BD-7449-4F42-971B-30AEC110337C}", "DB8BDDFD944724F479B103EA1C0133C7"},
	{"pip Bootstrap", "{F5E9FCCB-F42C-447B-9A6D-A1F10D16873C}", "BCCF9E5FC24FB744A9D61A1FD06178C3"},
}

// pythonInstall returns the bundle (first) and its nine MSI entries as the
// Uninstall keys report them: the bundle from the user's hive, the MSIs from
// HKLM, whichever context Windows Installer used.
func pythonInstall() []Package {
	pf := &inventory.Platform{Name: "windows", Arch: "x86_64", Family: []string{"windows"}}
	bundle := createPackage("Python 3.13.15 (64-bit)", pythonVersion, "windows/app", "x86_64", pythonPublisher, "", pf)
	bundle.InstallScope = installScopeUser
	bundle.InstallUser = pythonUserSid
	bundle.installIdentity = newInstallIdentity(pythonBundleKey, false, pythonBundleUpgradeCode,
		`"C:\Users\user\AppData\Local\Package Cache\{bdda61aa-57d0-45c8-ae92-fa67d560e32f}\python-3.13.15-amd64.exe"  /uninstall`)
	pkgs := []Package{*bundle}
	for _, m := range pythonMsis {
		p := createPackage("Python 3.13.15 "+m.component+" (64-bit)", pythonVersion, "windows/app", "x86_64", pythonPublisher, "", pf)
		p.InstallScope = installScopeMachine
		p.installIdentity = newInstallIdentity(m.productKey, true, "", "MsiExec.exe /I"+m.productKey)
		pkgs = append(pkgs, *p)
	}
	return pkgs
}

func pythonMachineProducts(skip ...string) map[string]bool {
	names := []string{}
	for _, m := range pythonMsis {
		keep := true
		for _, s := range skip {
			if s == m.component {
				keep = false
			}
		}
		if keep {
			names = append(names, m.packed)
		}
	}
	return msiProductsFromPackedNames(names)
}

func TestBurnBundleAllUsersInstallIsMachineScoped(t *testing.T) {
	pkgs := pythonInstall()
	applyBurnBundleMachineScope(pkgs, pythonMachineProducts())
	applyInstallIdentityQualifiers(pkgs, nil)

	assert.Equal(t, installScopeMachine, pkgs[0].InstallScope)
	assert.Empty(t, pkgs[0].InstallUser)
	assert.False(t, hasPurlQualifier(t, pkgs[0].PUrl, "install-scope"), "an all-users bundle carries no install-scope")
	assert.Equal(t, "burn", purlQualifier(t, pkgs[0].PUrl, "installer"), "the bundle keeps its identity")
	for _, p := range pkgs[1:] {
		assert.Equal(t, installScopeMachine, p.InstallScope, p.Name)
	}
}

func TestBurnBundlePerUserInstallStaysUserScoped(t *testing.T) {
	// A per-user install registers its MSIs under the user's UserData SID, so
	// none of them is in the per-machine set, although their Uninstall
	// entries are in HKLM.
	pkgs := pythonInstall()
	applyBurnBundleMachineScope(pkgs, map[string]bool{})
	applyInstallIdentityQualifiers(pkgs, nil)

	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
	assert.Equal(t, pythonUserSid, pkgs[0].InstallUser)
	assert.Equal(t, "user", purlQualifier(t, pkgs[0].PUrl, "install-scope"))
}

func TestBurnBundleWithOneUserScopedMemberStaysUserScoped(t *testing.T) {
	pkgs := pythonInstall()
	applyBurnBundleMachineScope(pkgs, pythonMachineProducts("Core Interpreter"))
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
	assert.Equal(t, pythonUserSid, pkgs[0].InstallUser)
}

func TestBurnBundleWithoutSiblingsStaysUserScoped(t *testing.T) {
	cases := map[string]func(p *Package){
		"other version":   func(p *Package) { p.Version = "3.13.14150.0" },
		"other publisher": func(p *Package) { p.Vendor = "Someone Else" },
		"other name":      func(p *Package) { p.Name = "Python 3.12.10 Core Interpreter (64-bit)" },
		"not an MSI":      func(p *Package) { p.installIdentity.windowsInstaller = false },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			pkgs := pythonInstall()
			for i := 1; i < len(pkgs); i++ {
				id := *pkgs[i].installIdentity
				pkgs[i].installIdentity = &id
				change(&pkgs[i])
			}
			applyBurnBundleMachineScope(pkgs, pythonMachineProducts())
			assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
		})
	}
}

func TestBurnBundleScopeUnchangedWhenProductsUnreadable(t *testing.T) {
	pkgs := pythonInstall()
	applyBurnBundleMachineScope(pkgs, nil)
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
}

func TestBurnBundleScopeLeavesNonBundlesAlone(t *testing.T) {
	// A user-hive entry that is not a Burn bundle (Squirrel) keeps its scope
	// even when same-named machine MSIs exist.
	pkgs := pythonInstall()
	pkgs[0].installIdentity = newInstallIdentity("python", false, "", `"C:\Users\user\AppData\Local\python\Update.exe" --uninstall`)
	assert.False(t, hasUserScopedBurnBundle(pkgs))
	applyBurnBundleMachineScope(pkgs, pythonMachineProducts())
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
}

func TestBurnBundleNameStem(t *testing.T) {
	assert.Equal(t, "python 3.13.15", burnBundleNameStem("Python 3.13.15 (64-bit)"))
	assert.Equal(t, "python 3.13.15", burnBundleNameStem("  Python  3.13.15  (x64) (64-bit)"))
	assert.Equal(t, "", burnBundleNameStem("(64-bit)"))
}

func TestMsiMachineProductsFromKeys(t *testing.T) {
	got := msiMachineProductsFromKeys(func() ([]registry.RegistryKeyChild, error) {
		return []registry.RegistryKeyChild{{Name: pythonMsis[1].packed}, {Name: "Features"}}, nil
	})
	assert.Equal(t, map[string]bool{"6A138749-F2A9-4B24-B384-DC423B4057AC": true}, got)

	assert.Nil(t, msiMachineProductsFromKeys(func() ([]registry.RegistryKeyChild, error) {
		return nil, errors.New("access denied")
	}))
}

func TestParseMsiMachineProducts(t *testing.T) {
	got, err := parseMsiMachineProducts([]byte(`["947831A69A2F42B43B48CD24B30475CA","F3816A92C82207348AB523100A8754E3"]`))
	require.NoError(t, err)
	assert.Len(t, got, 2)
	assert.True(t, got["6A138749-F2A9-4B24-B384-DC423B4057AC"])

	got, err = parseMsiMachineProducts([]byte(`"947831A69A2F42B43B48CD24B30475CA"`))
	require.NoError(t, err)
	assert.True(t, got["6A138749-F2A9-4B24-B384-DC423B4057AC"])

	_, err = parseMsiMachineProducts([]byte(`{"x":1}`))
	assert.Error(t, err)
}
