// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/detector"
)

func TestFmriParser(t *testing.T) {
	// pkg://solaris/entire@0.5.11-0.175.2.0.0.34.0:20140303T182643Z
	// Name: entire
	// Publisher: solaris
	// Version: 0.5.11
	// Branch: 0.175.2.0.0.34.0

	sp, err := ParseSolarisFmri("pkg://solaris/entire@0.5.11,5.11-0.175.1.0.0.24.2:20120919T190135Z")
	require.NoError(t, err)
	assert.Equal(t, "entire", sp.Name)
	assert.Equal(t, "solaris", sp.Publisher)
	assert.Equal(t, "0.5.11", sp.Version)
	assert.Equal(t, "5.11-0.175.1.0.0.24.2", sp.Branch)

	// pkg://solaris/x11/library/libxscrnsaver@1.2.2,5.11-0.175.1.0.0.24.1317:20120904T180021Z
	// 	 vagrant@solaris-vagrant:~$ pkg info x11/library/libxscrnsaver
	//           Name: x11/library/libxscrnsaver
	//        Summary: libXss - X11 Screen Saver extension client library
	//    Description: Xlib-based client API for the MIT-SCREEN-SAVER extension to the
	//                 X11 protocol
	//       Category: System/X11
	//          State: Installed
	//      Publisher: solaris
	//        Version: 1.2.2
	//  Build Release: 5.11
	//         Branch: 0.175.1.0.0.24.1317
	// Packaging Date: September  4, 2012 06:00:21 PM
	//           Size: 101.36 kB
	//           FMRI: pkg://solaris/x11/library/libxscrnsaver@1.2.2,5.11-0.175.1.0.0.24.1317:20120904T180021Z

	sp, err = ParseSolarisFmri("pkg://solaris/x11/library/libxscrnsaver@1.2.2,5.11-0.175.1.0.0.24.1317:20120904T180021Z")
	require.NoError(t, err)
	assert.Equal(t, "x11/library/libxscrnsaver", sp.Name)
	assert.Equal(t, "solaris", sp.Publisher)
	assert.Equal(t, "1.2.2", sp.Version)
	assert.Equal(t, "5.11-0.175.1.0.0.24.1317", sp.Branch)

	// Solaris 11.4+ uses hyphen instead of comma between version and branch
	// pkg://solaris/compress/p7zip@16.2.3-11.4.42.0.0.111.0:20211203T173845Z
	sp, err = ParseSolarisFmri("pkg://solaris/compress/p7zip@16.2.3-11.4.42.0.0.111.0:20211203T173845Z")
	require.NoError(t, err)
	assert.Equal(t, "compress/p7zip", sp.Name)
	assert.Equal(t, "solaris", sp.Publisher)
	assert.Equal(t, "16.2.3", sp.Version)
	assert.Equal(t, "11.4.42.0.0.111.0", sp.Branch)

	// Some packages have no branch, going directly from version to timestamp
	// pkg://solaris/runtime/java/jre-8@1.8.0.311.11:20211005T165404Z
	sp, err = ParseSolarisFmri("pkg://solaris/runtime/java/jre-8@1.8.0.311.11:20211005T165404Z")
	require.NoError(t, err)
	assert.Equal(t, "runtime/java/jre-8", sp.Name)
	assert.Equal(t, "solaris", sp.Publisher)
	assert.Equal(t, "1.8.0.311.11", sp.Version)
	assert.Equal(t, "", sp.Branch)

	// A publisher prefix may contain periods and hyphens. Verbatim from
	// `pkg list -Hv` on Solaris 11.4.86 with a local repository added as
	// publisher my-pub.test.
	sp, err = ParseSolarisFmri("pkg://my-pub.test/site/hello@1.2.3-0.1:20260929T210609Z")
	require.NoError(t, err)
	assert.Equal(t, "my-pub.test", sp.Publisher)
	assert.Equal(t, "site/hello", sp.Name)
	assert.Equal(t, "1.2.3", sp.Version)
	assert.Equal(t, "0.1", sp.Branch)
	assert.Equal(t, "1.2.3-0.1", sp.ListVersion)
}

func TestIpsListVersion(t *testing.T) {
	cases := []struct {
		fmri string
		want string
	}{
		// Measured: pkg list -Hv on Solaris 11.4.86 and 11.4.81, 2026-12-05.
		// The kernel's component version is 11.4 on both SRUs.
		{"pkg://solaris/system/kernel@11.4-11.4.86.0.1.201.2:20251007T193533Z", "11.4-11.4.86.0.1.201.2"},
		{"pkg://solaris/system/kernel@11.4-11.4.81.0.1.195.2:20250509T195005Z", "11.4-11.4.81.0.1.195.2"},
		{"pkg://solaris/library/security/openssl-3@3.0.16-11.4.84.0.1.201.0:20250711T231437Z", "3.0.16-11.4.84.0.1.201.0"},
		// Synthetic: the 11.0/11.1 form, where pkg list drops the 5.11 build
		// release; no live host of that release was available.
		{"pkg://solaris/entire@0.5.11,5.11-0.175.1.0.0.24.2:20120919T190135Z", "0.5.11-0.175.1.0.0.24.2"},
		// Synthetic: a build release without a branch.
		{"pkg://solaris/site/tool@1.0,5.11:20120919T190135Z", "1.0"},
		// Synthetic: an FMRI without a branch, from the existing parser case.
		{"pkg://solaris/runtime/java/jre-8@1.8.0.311.11:20211005T165404Z", "1.8.0.311.11"},
	}
	for _, c := range cases {
		sp, err := ParseSolarisFmri(c.fmri)
		require.NoError(t, err)
		assert.Equal(t, c.want, sp.ListVersion, c.fmri)
	}
}

// Measured: pkg list -Hv on Solaris 11.4.81, 2026-12-05, with compress/gzip
// frozen by `pkg freeze`.
func TestSolarisPackageParserFrozen(t *testing.T) {
	pkgList := `pkg://solaris/compress/bzip2@1.0.8-11.4.81.0.1.195.0:20250417T005636Z        i--
pkg://solaris/compress/gzip@1.12-11.4.81.0.1.195.0:20250417T005638Z          if-
pkg://solaris/library/security/openssl-3@3.0.16-11.4.81.0.1.195.0:20250417T051900Z i--`

	m := ParseSolarisPackages(&inventory.Platform{Name: "solaris"}, strings.NewReader(pkgList))
	assert.Equal(t, []Package{
		{Name: "compress/bzip2", Version: "1.0.8-11.4.81.0.1.195.0", Format: SolarisPkgFormat, PUrl: "pkg:generic/solaris/compress%2Fbzip2@1.0.8-11.4.81.0.1.195.0"},
		{Name: "compress/gzip", Version: "1.12-11.4.81.0.1.195.0", Format: SolarisPkgFormat, PUrl: "pkg:generic/solaris/compress%2Fgzip@1.12-11.4.81.0.1.195.0", Pinned: true},
		{Name: "library/security/openssl-3", Version: "3.0.16-11.4.81.0.1.195.0", Format: SolarisPkgFormat, PUrl: "pkg:generic/solaris/library%2Fsecurity%2Fopenssl-3@3.0.16-11.4.81.0.1.195.0"},
	}, m)
}

func TestSolarisPackagePurl(t *testing.T) {
	// Measured: os-release and uname -m of Solaris 11.4.86, 2026-12-05.
	pf := &inventory.Platform{
		Name:    "solaris",
		Version: "11.4",
		Build:   "11.4.86.0.1.201.2",
		Arch:    "i86pc",
		Labels:  map[string]string{detector.LabelDistroID: "solaris"},
	}
	cases := []struct {
		fmri, publisher, name, version, want string
	}{
		// Measured: pkg list -Hv on Solaris 11.4.86, 2026-12-05.
		{
			"pkg://solaris/system/kernel@11.4-11.4.86.0.1.201.2:20251007T193533Z",
			"solaris", "system/kernel", "11.4-11.4.86.0.1.201.2",
			"pkg:generic/solaris/system%2Fkernel@11.4-11.4.86.0.1.201.2?arch=i86pc&distro=solaris-11.4",
		},
		// Measured: a local repository added as a publisher on the same host.
		{
			"pkg://my-pub.test/site/hello@1.2.3-0.1:20260929T210609Z",
			"my-pub.test", "site/hello", "1.2.3-0.1",
			"pkg:generic/my-pub.test/site%2Fhello@1.2.3-0.1?arch=i86pc&distro=solaris-11.4",
		},
	}
	for _, c := range cases {
		pkgs := ParseSolarisPackages(pf, strings.NewReader(c.fmri+" i--\n"))
		require.Len(t, pkgs, 1, c.fmri)
		assert.Equal(t, c.want, pkgs[0].PUrl)

		// a consumer gets the full IPS name and the publisher back
		parsed, err := packageurl.FromString(pkgs[0].PUrl)
		require.NoError(t, err)
		assert.Equal(t, c.publisher, parsed.Namespace)
		assert.Equal(t, c.name, parsed.Name)
		assert.Equal(t, c.version, parsed.Version)
	}
}

func ipsUpdatesConn(t *testing.T, cmds map[string]*mock.Command) *SolarisPkgManager {
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "solaris"},
	}, mock.WithData(&mock.TomlData{Commands: cmds}))
	require.NoError(t, err)
	return &SolarisPkgManager{conn: conn}
}

// Measured: pkg list -Huv and pkg list -Hnv on Solaris 11.4.86, 2026-12-05,
// trimmed to four of the 471 packages with updates.
func TestSolarisPkgManagerAvailable(t *testing.T) {
	pm := ipsUpdatesConn(t, map[string]*mock.Command{
		ipsCLocale + "pkg list -Huv": {Stdout: `pkg://solaris/compress/gzip@1.14-11.4.84.0.1.201.0:20250711T190727Z          i--
pkg://solaris/entire@11.4-11.4.86.0.1.201.2:20251007T203536Z                 i--
pkg://solaris/library/security/openssl-3@3.0.16-11.4.84.0.1.201.0:20250711T231437Z i--
pkg://solaris/system/kernel@11.4-11.4.86.0.1.201.2:20251007T193533Z          i--
`},
		ipsCLocale + "pkg list -Hnv 'compress/gzip' 'entire' 'library/security/openssl-3' 'system/kernel'": {Stdout: `pkg://solaris/compress/gzip@1.14-11.4.95.0.1.227.0:20260810T173147Z          ---
pkg://solaris/entire@11.4-11.4.96.0.1.227.1:20261001T050455Z                 ---
pkg://solaris/library/security/openssl-3@3.0.22.1-11.4.95.0.1.227.1:20260908T213630Z ---
pkg://solaris/system/kernel@11.4-11.4.96.0.1.227.1:20261001T034500Z          ---
`},
	})

	updates, err := pm.Available()
	require.NoError(t, err)
	assert.Equal(t, map[string]PackageUpdate{
		"compress/gzip":              {Name: "compress/gzip", Version: "1.14-11.4.84.0.1.201.0", Available: "1.14-11.4.95.0.1.227.0", Repo: "solaris"},
		"entire":                     {Name: "entire", Version: "11.4-11.4.86.0.1.201.2", Available: "11.4-11.4.96.0.1.227.1", Repo: "solaris"},
		"library/security/openssl-3": {Name: "library/security/openssl-3", Version: "3.0.16-11.4.84.0.1.201.0", Available: "3.0.22.1-11.4.95.0.1.227.1", Repo: "solaris"},
		"system/kernel":              {Name: "system/kernel", Version: "11.4-11.4.86.0.1.201.2", Available: "11.4-11.4.96.0.1.227.1", Repo: "solaris"},
	}, updates)
}

func TestSolarisPkgManagerAvailableNone(t *testing.T) {
	// Synthetic: no host had zero updates; the message is pkg's own
	// (pkg/client/client_api on Solaris 11.4.86).
	pm := ipsUpdatesConn(t, map[string]*mock.Command{
		ipsCLocale + "pkg list -Huv": {
			Stderr:     "\npkg list: no packages have newer versions available\n",
			ExitStatus: 1,
		},
	})
	updates, err := pm.Available()
	require.NoError(t, err)
	assert.Empty(t, updates)
}

func TestSolarisPkgManagerAvailableFailure(t *testing.T) {
	// Synthetic: any other failure of pkg list -u is a check that did not
	// finish, never "no updates".
	pm := ipsUpdatesConn(t, map[string]*mock.Command{
		ipsCLocale + "pkg list -Huv": {
			Stderr:     "pkg: Unable to contact valid package repository",
			ExitStatus: 1,
		},
	})
	updates, err := pm.Available()
	require.ErrorIs(t, err, ErrUpdateCheckFailed)
	assert.Empty(t, updates)

	// Synthetic: pkg list -n fails for one name (exit status 3): the update
	// it did print is kept, together with the error.
	pm = ipsUpdatesConn(t, map[string]*mock.Command{
		ipsCLocale + "pkg list -Huv": {Stdout: `pkg://solaris/compress/gzip@1.14-11.4.84.0.1.201.0:20250711T190727Z          i--
pkg://site/tool@1.0-0.1:20250711T190727Z          i--
`},
		ipsCLocale + "pkg list -Hnv 'compress/gzip' 'tool'": {
			Stdout:     "pkg://solaris/compress/gzip@1.14-11.4.95.0.1.227.0:20260810T173147Z          ---\n",
			Stderr:     "pkg list: no known packages matching:\n  tool",
			ExitStatus: 3,
		},
	})
	updates, err = pm.Available()
	require.ErrorIs(t, err, ErrUpdateCheckFailed)
	assert.Equal(t, "1.14-11.4.95.0.1.227.0", updates["compress/gzip"].Available)
	assert.NotContains(t, updates, "tool")
}

// Synthetic: the same name offered by two publishers; the installed
// package's publisher decides.
func TestIpsUpdatesPublisher(t *testing.T) {
	installed := parseIpsList(strings.NewReader("pkg://site/web/server@2.0-0.1:20250711T190727Z i--\n"))
	newest := parseIpsList(strings.NewReader(`pkg://site/web/server@2.1-0.1:20250811T190727Z ---
pkg://solaris/web/server@9.0-11.4.95.0.1.227.0:20260810T173147Z ---
`))
	assert.Equal(t, "2.1-0.1", ipsUpdates(installed, newest)["web/server"].Available)
}

func TestSolarisPackageParser(t *testing.T) {
	pkgList := `FMRI                                                                         IFO
pkg://solaris/archiver/gnu-tar@1.26,5.11-0.175.1.0.0.24.0:20120904T170545Z   i--
pkg://solaris/compress/bzip2@1.0.6,5.11-0.175.1.0.0.24.0:20120904T170602Z    i--
pkg://solaris/compress/gzip@1.4,5.11-0.175.1.0.0.24.0:20120904T170603Z       i--
pkg://solaris/compress/p7zip@9.20.1,5.11-0.175.1.0.0.24.0:20120904T170605Z   i--`

	m := ParseSolarisPackages(&inventory.Platform{Name: "solaris"}, strings.NewReader(pkgList))

	assert.Equal(t, 4, len(m), "detected the right amount of packages")
	p := Package{
		Name:    "archiver/gnu-tar",
		Version: "1.26-0.175.1.0.0.24.0",
		Format:  SolarisPkgFormat,
		PUrl:    "pkg:generic/solaris/archiver%2Fgnu-tar@1.26-0.175.1.0.0.24.0",
	}
	assert.Contains(t, m, p, "pkg detected")

	p = Package{
		Name:    "compress/bzip2",
		Version: "1.0.6-0.175.1.0.0.24.0",
		Format:  SolarisPkgFormat,
		PUrl:    "pkg:generic/solaris/compress%2Fbzip2@1.0.6-0.175.1.0.0.24.0",
	}
	assert.Contains(t, m, p, "pkg detected")

	p = Package{
		Name:    "compress/p7zip",
		Version: "9.20.1-0.175.1.0.0.24.0",
		Format:  SolarisPkgFormat,
		PUrl:    "pkg:generic/solaris/compress%2Fp7zip@9.20.1-0.175.1.0.0.24.0",
	}
	assert.Contains(t, m, p, "pkg detected")
}

func TestSolaris111Manager(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/packages_solaris111.toml")
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "solaris",
		},
	}, mock.WithPath(filepath))
	require.NoError(t, err)

	pms, err := ResolveSystemPkgManagers(conn)
	require.NoError(t, err)
	pkgManager := pms[0]

	pkgList, err := pkgManager.List()
	require.NoError(t, err)

	assert.Equal(t, 146, len(pkgList))
	p := Package{
		Name:    "compress/p7zip",
		Version: "9.20.1-0.175.1.0.0.24.0",
		Format:  SolarisPkgFormat,
		PUrl:    "pkg:generic/solaris/compress%2Fp7zip@9.20.1-0.175.1.0.0.24.0",
	}
	assert.Contains(t, pkgList, p, "pkg detected")
}

func TestSolaris114Manager(t *testing.T) {
	filepath, _ := filepath.Abs("./testdata/packages_solaris114.toml")
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name: "solaris",
		},
	}, mock.WithPath(filepath))
	require.NoError(t, err)

	pms, err := ResolveSystemPkgManagers(conn)
	require.NoError(t, err)
	pkgManager := pms[0]

	pkgList, err := pkgManager.List()
	require.NoError(t, err)

	assert.Equal(t, 471, len(pkgList))
	p := Package{
		Name:    "compress/p7zip",
		Version: "16.2.3-11.4.42.0.0.111.0",
		Format:  SolarisPkgFormat,
		PUrl:    "pkg:generic/solaris/compress%2Fp7zip@16.2.3-11.4.42.0.0.111.0",
	}
	assert.Contains(t, pkgList, p, "pkg detected")
}

// A failing or unavailable `pkg` must surface an error. Reporting an empty list
// would read as "this system has no packages installed".
func TestSolarisPkgManagerCommandFailure(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"pkg list -Hv": {
				Stderr:     "bash: pkg: command not found",
				ExitStatus: 127,
			},
		},
	}))
	require.NoError(t, err)

	pkgs, err := (&SolarisPkgManager{conn: conn}).List()
	require.Error(t, err)
	assert.Empty(t, pkgs)
}
