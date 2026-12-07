// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/registry"
)

const (
	webAppID  = "dadckofbdkccdemmkofcgkcbpjbnafgf"
	webAppCmd = `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default --uninstall-app-id=` + webAppID
)

func TestIsChromiumWebAppUninstall(t *testing.T) {
	tests := []struct {
		name, in, wantID string
		wantOK           bool
	}{
		{"chromium source example", `"C:\Users\account\AppData\Local\Microsoft\Chromium\Application\chrome.exe" --profile-directory=Default --uninstall-app-id=dadckofbdkccdemmkofcgkcbpjbnafgf`, webAppID, true},
		{"user data dir with spaces", `"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe" --user-data-dir="C:\Users\Jane Doe\Brave Data" --profile-directory="Profile 1" --uninstall-app-id=` + webAppID, webAppID, true},
		{"browser setup uninstall", `"C:\Program Files\Google\Chrome\Application\140.0.1\Installer\setup.exe" --uninstall --system-level --verbose-logging`, "", false},
		{"msiexec", `MsiExec.exe /X{AC76BA86-7AD7-1033-7B44-AC0F074E4100}`, "", false},
		{"empty id", `"C:\x\chrome.exe" --uninstall-app-id=`, "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok := isChromiumWebAppUninstall(tt.in)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantID, id)
		})
	}
}

func TestWebAppBrowser(t *testing.T) {
	exe := func(dir string) string {
		return `"` + dir + `\Application\x.exe" --uninstall-app-id=` + webAppID
	}
	tests := []struct{ name, uninstall, publisher, want string }{
		{"chrome", exe(`C:\Program Files\Google\Chrome`), "", "chrome"},
		{"chrome beta", exe(`C:\Program Files\Google\Chrome Beta`), "", "chrome"},
		{"chrome sxs", exe(`C:\Users\u\AppData\Local\Google\Chrome SxS`), "", "chrome"},
		{"chromium", exe(`C:\Users\u\AppData\Local\Microsoft\Chromium`), "", "chromium"},
		{"edge", exe(`C:\Program Files (x86)\Microsoft\Edge`), "", "edge"},
		{"edge dev", exe(`C:\Program Files (x86)\Microsoft\Edge Dev`), "", "edge"},
		{"brave", exe(`C:\Program Files\BraveSoftware\Brave-Browser-Nightly`), "", "brave"},
		{"vivaldi", exe(`C:\Users\u\AppData\Local\Vivaldi`), "", "vivaldi"},
		{"helium", exe(`C:\Users\u\AppData\Local\imput\Helium`), "", "helium"},
		{"unknown browser", exe(`C:\Program Files\Acme\Surf`), "", "chromium"},
		{"a user named brave is not brave", exe(`C:\Users\brave\AppData\Local\Acme\Surf`), "", "chromium"},
		{"publisher fallback", `C:\tools\launcher.exe --uninstall-app-id=` + webAppID, `BraveSoftware\Brave-Browser`, "brave"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, webAppBrowser(tt.uninstall, tt.publisher))
		})
	}
}

func webAppPlatform() *inventory.Platform {
	return &inventory.Platform{Name: "windows", Arch: "AMD64", Family: []string{"windows"}}
}

func TestGetPackageFromRegistryKeyItems_WebApp(t *testing.T) {
	items := []registry.RegistryKeyItem{
		regStr("DisplayName", "Adobe Acrobat"),
		regStr("DisplayVersion", "1.0"),
		regStr("Publisher", `Google\Chrome`),
		regStr("UninstallString", webAppCmd),
	}
	pkg, _ := getPackageFromRegistryKeyItems(items, webAppPlatform(), "AMD64")
	require.NotNil(t, pkg)
	assert.Equal(t, "web-app", pkg.Format)
	assert.Equal(t, "pkg:web-app/chrome/Adobe%20Acrobat@1.0?app_id="+webAppID+"&arch=AMD64", pkg.PUrl)
	assert.Equal(t, "Adobe Acrobat", pkg.Name)
	assert.Equal(t, "1.0", pkg.Version)
	assert.Equal(t, `Google\Chrome`, pkg.Vendor)
	assert.Empty(t, pkg.CPEs)

	// the same entry without the switch stays an ordinary Windows app
	items[3] = regStr("UninstallString", `"C:\Program Files\Adobe\Acrobat\uninstall.exe"`)
	pkg, _ = getPackageFromRegistryKeyItems(items, webAppPlatform(), "AMD64")
	require.NotNil(t, pkg)
	assert.Equal(t, "windows/app", pkg.Format)
	assert.True(t, strings.HasPrefix(pkg.PUrl, "pkg:windows/windows/Adobe%20Acrobat@1.0"), pkg.PUrl)
	assert.NotEmpty(t, pkg.CPEs)
}

func TestParseWindowsAppPackages_WebApp(t *testing.T) {
	// a real desktop product and a web app with the same name and version
	// in the same user scope, plus a machine-wide web app
	input := `[
	 {"DisplayName":"Adobe Acrobat","DisplayVersion":"1.0","Publisher":"Adobe","UninstallString":"\"C:\\Program Files\\Adobe\\uninstall.exe\"","PSPath":"Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Acrobat","InstallScope":"user","InstallUser":"S-1-5-21-1-2-3-1001"},
	 {"DisplayName":"Adobe Acrobat","DisplayVersion":"1.0","Publisher":"Google\\Chrome","UninstallString":"\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --profile-directory=Default --uninstall-app-id=` + webAppID + `","PSPath":"Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\0123456789abcdef0123456789abcdef","InstallScope":"user","InstallUser":"S-1-5-21-1-2-3-1001"}
	]`
	pkgs, err := ParseWindowsAppPackages(webAppPlatform(), strings.NewReader(input))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)

	pkgs = collapsePackages(pkgs)
	require.Len(t, pkgs, 2, "a real Foo 1.0 and a web app Foo 1.0 must not collapse")
	applyInstallIdentityQualifiers(pkgs, nil)

	var app, web *Package
	for i := range pkgs {
		if pkgs[i].Format == "web-app" {
			web = &pkgs[i]
		} else {
			app = &pkgs[i]
		}
	}
	require.NotNil(t, web)
	require.NotNil(t, app)
	assert.Equal(t, "pkg:web-app/chrome/Adobe%20Acrobat@1.0?app_id="+webAppID+"&arch=AMD64&install-scope=user", web.PUrl)
	assert.Nil(t, web.Windows)
	assert.True(t, strings.HasPrefix(app.PUrl, "pkg:windows/windows/Adobe%20Acrobat@1.0?"), app.PUrl)
	assert.Contains(t, app.PUrl, "install-scope=user")
	assert.NotContains(t, app.PUrl, "web-app")
}
