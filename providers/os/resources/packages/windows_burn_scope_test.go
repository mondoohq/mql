// Copyright Mondoo, Inc. 2024, 2026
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

var pythonMSIPackages = []struct{ component, productKey, packed string }{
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
	for _, m := range pythonMSIPackages {
		p := createPackage("Python 3.13.15 "+m.component+" (64-bit)", pythonVersion, "windows/app", "x86_64", pythonPublisher, "", pf)
		p.InstallScope = installScopeMachine
		p.installIdentity = newInstallIdentity(m.productKey, true, "", "MsiExec.exe /I"+m.productKey)
		pkgs = append(pkgs, *p)
	}
	return pkgs
}

func pythonMachineProducts(skip ...string) map[string]bool {
	names := []string{}
	for _, m := range pythonMSIPackages {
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
	return msiMachineProducts(msiInstallContextsFromRows([]msiUserDataRow{{S: "S-1-5-18", P: names}}))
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
	assert.False(t, isUserScopedBurnBundle(&pkgs[0]))
	applyBurnBundleMachineScope(pkgs, pythonMachineProducts())
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
}

func TestBurnBundleNameStem(t *testing.T) {
	assert.Equal(t, "python 3.13.15", burnBundleNameStem("Python 3.13.15 (64-bit)"))
	assert.Equal(t, "python 3.13.15", burnBundleNameStem("  Python  3.13.15  (x64) (64-bit)"))
	assert.Equal(t, "", burnBundleNameStem("(64-bit)"))
}

func TestMsiInstallContextsFromKeys(t *testing.T) {
	const user = "S-1-5-21-1055753122-2441703785-2551084625-1000"
	got := msiInstallContextsFromKeys(func(sub string) ([]registry.RegistryKeyChild, error) {
		switch sub {
		case "":
			return []registry.RegistryKeyChild{{Name: "S-1-5-18"}, {Name: user}, {Name: "S-1-5-20"}}, nil
		case `S-1-5-18\Products`:
			return []registry.RegistryKeyChild{{Name: pythonMSIPackages[0].packed}, {Name: "not-a-guid"}}, nil
		case user + `\Products`:
			return []registry.RegistryKeyChild{{Name: pythonMSIPackages[1].packed}}, nil
		}
		return nil, errors.New("no Products key")
	})
	assert.Equal(t, map[string][]string{
		"29A6183F-228C-4370-A85B-3201A078453E": {"S-1-5-18"},
		"6A138749-F2A9-4B24-B384-DC423B4057AC": {user},
	}, got)
	assert.Equal(t, map[string]bool{"29A6183F-228C-4370-A85B-3201A078453E": true}, msiMachineProducts(got))
	assert.Nil(t, msiMachineProducts(nil))

	assert.Nil(t, msiInstallContextsFromKeys(func(string) ([]registry.RegistryKeyChild, error) {
		return nil, errors.New("access denied")
	}))
}

func TestParseMsiUserDataRows(t *testing.T) {
	rows, err := parseMsiUserDataRows([]byte(`[{"S":"S-1-5-18","P":["947831A69A2F42B43B48CD24B30475CA"]},{"S":"S-1-5-20","P":[]}]`))
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"6A138749-F2A9-4B24-B384-DC423B4057AC": {"S-1-5-18"}}, msiInstallContextsFromRows(rows))

	rows, err = parseMsiUserDataRows([]byte(`{"S":"S-1-5-18","P":["947831A69A2F42B43B48CD24B30475CA"]}`))
	require.NoError(t, err)
	assert.Len(t, rows, 1)

	_, err = parseMsiUserDataRows([]byte(`"x"`))
	assert.Error(t, err)
}

func TestMsiInstalledForOneUserIsUserScoped(t *testing.T) {
	// A per-user python.org install: the nine MSIs' Uninstall entries are in
	// HKLM (read as machine), their UserData context is the user's SID.
	pkgs := pythonInstall()
	contexts := map[string][]string{}
	for _, m := range pythonMSIPackages {
		contexts[normalizeGUID(m.productKey)] = []string{pythonUserSid}
	}
	applyMsiUserContext(pkgs, contexts)
	applyBurnBundleMachineScope(pkgs, msiMachineProducts(contexts))
	applyInstallIdentityQualifiers(pkgs, nil)
	for _, p := range pkgs {
		assert.Equal(t, installScopeUser, p.InstallScope, p.Name)
		assert.Equal(t, pythonUserSid, p.InstallUser, p.Name)
		assert.Equal(t, "user", purlQualifier(t, p.PUrl, "install-scope"), p.Name)
	}
}

func TestMsiContextLeavesMachineAndSharedInstallsAlone(t *testing.T) {
	pkgs := pythonInstall()
	contexts := map[string][]string{
		normalizeGUID(pythonMSIPackages[0].productKey): {"S-1-5-18"},
		normalizeGUID(pythonMSIPackages[1].productKey): {pythonUserSid, "S-1-5-21-1-2-3-1002"},
		normalizeGUID(pythonMSIPackages[2].productKey): {"S-1-5-20"},
		normalizeGUID(pythonMSIPackages[3].productKey): {"not-a-sid"},
	}
	applyMsiUserContext(pkgs, contexts)
	for _, p := range pkgs[1:] {
		assert.Equal(t, installScopeMachine, p.InstallScope, p.Name)
		assert.Empty(t, p.InstallUser, p.Name)
	}
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope, "the bundle is not an MSI: untouched by this rule")
}

// pythonAfterSystemUpgrade is the same host after python-3.13.17-amd64.exe ran
// as SYSTEM over the all-users 3.13.15 install: eight MSIs moved to 3.13.17
// under new ProductCodes, "Add to Path" stayed at 3.13.15 (not selected by the
// new install), the new bundle registered in LocalSystem's hive (read as
// machine scope), and the old bundle entry stayed in the administrator's hive.
func pythonAfterSystemUpgrade() ([]Package, map[string]bool) {
	pf := &inventory.Platform{Name: "windows", Arch: "x86_64", Family: []string{"windows"}}
	newBundle := createPackage("Python 3.13.17 (64-bit)", "3.13.17150.0", "windows/app", "x86_64", pythonPublisher, "", pf)
	newBundle.InstallScope = installScopeMachine
	newBundle.installIdentity = newInstallIdentity("{9b3415f5-afcc-46ea-9954-a8000df10f86}", false, pythonBundleUpgradeCode, "")

	pkgs := pythonInstall()[:1] // the stale 3.13.15 bundle, user hive
	pkgs = append(pkgs, *newBundle)
	upgraded := map[string]string{
		"pip Bootstrap": "{0F113663-8C98-4AA8-866D-4F4E9743CD4B}", "Test Suite": "{2F453F5A-23E4-4AE8-A333-C7D4E5026A68}",
		"Tcl/Tk Support": "{558C4CF1-82E8-4C42-BC91-5F1E96E9C99C}", "Executables": "{7E8C62E5-B67D-4D2E-B056-88613B37793E}",
		"Development Libraries": "{7F743AA5-74BF-42E4-B1EB-051B5F054002}", "Core Interpreter": "{A785CE7C-D7B0-441D-9E02-26364E96B27C}",
		"Standard Library": "{DAC30545-E0EF-4714-BE89-50A8BB6A26BA}", "Documentation": "{E8717434-E3C0-4B3C-8132-FD1BC65A0AC9}",
	}
	machine := map[string]bool{}
	for component, code := range upgraded {
		p := createPackage("Python 3.13.17 "+component+" (64-bit)", "3.13.17150.0", "windows/app", "x86_64", pythonPublisher, "", pf)
		p.InstallScope = installScopeMachine
		p.installIdentity = newInstallIdentity(code, true, "", "MsiExec.exe /I"+code)
		pkgs = append(pkgs, *p)
		machine[normalizeGUID(code)] = true
	}
	addToPath := pythonMSIPackages[6]
	p := createPackage("Python 3.13.15 Add to Path (64-bit)", pythonVersion, "windows/app", "x86_64", pythonPublisher, "", pf)
	p.InstallScope = installScopeMachine
	p.installIdentity = newInstallIdentity(addToPath.productKey, true, "", "MsiExec.exe /I"+addToPath.productKey)
	pkgs = append(pkgs, *p)
	machine[normalizeGUID(addToPath.productKey)] = true
	return pkgs, machine
}

func TestBurnBundleLeftOverBySystemUpgradeIsDropped(t *testing.T) {
	pkgs, machine := pythonAfterSystemUpgrade()
	applyBurnBundleMachineScope(pkgs, machine)
	require.Equal(t, installScopeMachine, pkgs[0].InstallScope, "the leftover's one remaining member is per machine")
	pkgs = dropSupersededBurnBundles(pkgs)

	names := []string{}
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	assert.NotContains(t, names, "Python 3.13.15 (64-bit)", "the 3.13.15 bundle entry is a leftover")
	assert.Contains(t, names, "Python 3.13.17 (64-bit)")
	assert.Contains(t, names, "Python 3.13.15 Add to Path (64-bit)", "MSIs are never dropped by this rule")
	assert.Len(t, pkgs, 10)
}

func TestSupersededBurnBundleKeepsPerUserInstall(t *testing.T) {
	// A per-user 3.13.15 (its MSIs in the user's UserData) next to a machine
	// 3.13.17 bundle: two real installs, both kept.
	pkgs, _ := pythonAfterSystemUpgrade()
	applyBurnBundleMachineScope(pkgs, map[string]bool{})
	pkgs = dropSupersededBurnBundles(pkgs)
	assert.Equal(t, "Python 3.13.15 (64-bit)", pkgs[0].Name)
	assert.Equal(t, installScopeUser, pkgs[0].InstallScope)
	assert.Len(t, pkgs, 11)
}

func TestSupersededBurnBundleNeedsSameUpgradeCodeAndNumericVersions(t *testing.T) {
	cases := map[string]func(newBundle *Package){
		"other upgrade code": func(p *Package) {
			p.installIdentity = newInstallIdentity("{9b3415f5-afcc-46ea-9954-a8000df10f86}", false, "{00000000-0000-0000-0000-000000000001}", "")
		},
		"other publisher":       func(p *Package) { p.Vendor = "Someone Else" },
		"non-numeric version":   func(p *Package) { p.Version = "3.13.17-rc1" },
		"newer bundle per user": func(p *Package) { p.InstallScope = installScopeUser },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			pkgs, machine := pythonAfterSystemUpgrade()
			applyBurnBundleMachineScope(pkgs, machine)
			change(&pkgs[1])
			pkgs = dropSupersededBurnBundles(pkgs)
			assert.Equal(t, "Python 3.13.15 (64-bit)", pkgs[0].Name)
			assert.Len(t, pkgs, 11)
		})
	}
}

// pythonAfterFullSystemUpgrade is pythonAfterSystemUpgrade with "Add to Path"
// selected by the new install too (PrependPath=1): every MSI moved to 3.13.17,
// so the old bundle entry has no MSI of its own left and stays per user.
func pythonAfterFullSystemUpgrade() ([]Package, map[string]bool) {
	pkgs, machine := pythonAfterSystemUpgrade()
	last := len(pkgs) - 1
	delete(machine, normalizeGUID(pkgs[last].installIdentity.uninstallKey))
	code := "{3C2D1C1B-0A2B-4C6D-8E9F-112233445566}"
	pkgs[last].Name = "Python 3.13.17 Add to Path (64-bit)"
	pkgs[last].Version = "3.13.17150.0"
	pkgs[last].installIdentity = newInstallIdentity(code, true, "", "MsiExec.exe /I"+code)
	machine[normalizeGUID(code)] = true
	return pkgs, machine
}

func TestOrphanedBurnBundleLeftOverBySystemUpgradeIsDropped(t *testing.T) {
	pkgs, machine := pythonAfterFullSystemUpgrade()
	applyBurnBundleMachineScope(pkgs, machine)
	require.Equal(t, installScopeUser, pkgs[0].InstallScope, "no MSI of the old bundle is left to re-scope it")
	pkgs = dropSupersededBurnBundles(pkgs)

	names := []string{}
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	assert.NotContains(t, names, "Python 3.13.15 (64-bit)", "an orphaned older bundle is a leftover")
	assert.Contains(t, names, "Python 3.13.17 (64-bit)")
	assert.Len(t, pkgs, 10)
}

func TestOrphanedBurnBundleNeedsANewerBundleWithMembers(t *testing.T) {
	cases := map[string]func(pkgs []Package){
		// The newer bundle's MSIs do not follow its name: nothing shows that
		// the older bundle's MSIs are gone rather than named differently.
		"newer bundle without members": func(pkgs []Package) {
			for i := 2; i < len(pkgs); i++ {
				pkgs[i].Name = "CPython component " + pkgs[i].Name
			}
		},
		"newer bundle is older": func(pkgs []Package) { pkgs[1].Version = "3.13.14150.0" },
		"other upgrade code": func(pkgs []Package) {
			pkgs[1].installIdentity = newInstallIdentity("{9b3415f5-afcc-46ea-9954-a8000df10f86}", false, "{00000000-0000-0000-0000-000000000001}", "")
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			pkgs, machine := pythonAfterFullSystemUpgrade()
			change(pkgs)
			applyBurnBundleMachineScope(pkgs, machine)
			pkgs = dropSupersededBurnBundles(pkgs)
			assert.Equal(t, "Python 3.13.15 (64-bit)", pkgs[0].Name)
			assert.Len(t, pkgs, 11)
		})
	}
}

func TestPerUserBurnBundleWithItsPackagesIsKeptBesideANewerOne(t *testing.T) {
	// One user's per-user 3.13.15 (bundle and MSIs) next to a newer
	// machine install: the per-user bundle still has its MSIs, so it is kept.
	pkgs := pythonInstall()
	for i := 1; i < len(pkgs); i++ {
		pkgs[i].InstallScope = installScopeUser
		pkgs[i].InstallUser = pythonUserSid
	}
	newer, _ := pythonAfterFullSystemUpgrade()
	pkgs = append(pkgs, newer[1:]...)
	pkgs = dropSupersededBurnBundles(pkgs)
	assert.Equal(t, "Python 3.13.15 (64-bit)", pkgs[0].Name)
	assert.Len(t, pkgs, 20)
}
