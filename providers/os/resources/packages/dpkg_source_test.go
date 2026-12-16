// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// The fixtures under testdata/source/dpkg were copied from a debian:12
// container (arm64) that had nginx.org's and Docker's apt repositories added
// and nginx, docker-ce-cli and libc6 installed from them and from Debian:
//
//   - lists/*_InRelease are the release files apt downloaded, unchanged.
//   - lists/*_Packages are whole stanzas cut from the indexes apt downloaded:
//     the installed version and older ones.
//   - keyrings/ are the key files the sources trusted. The Debian one is
//     owned by debian-archive-keyring; nginx's and Docker's by no package.
//   - info/debian-archive-keyring.list is dpkg's file list of that package.
//   - sources/ are the sources files as the setup wrote them.
const dpkgFixtures = "testdata/source/dpkg"

// debianSourcesFS lays the fixtures out where apt and dpkg keep them.
func debianSourcesFS(t *testing.T) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	copyDir := func(src, dst string) {
		entries, err := os.ReadDir(path.Join(dpkgFixtures, src))
		require.NoError(t, err)
		for _, e := range entries {
			data, err := os.ReadFile(path.Join(dpkgFixtures, src, e.Name()))
			require.NoError(t, err)
			target := path.Join(dst, e.Name())
			require.NoError(t, afero.WriteFile(fs, target, data, 0o644))
		}
	}
	copyDir("lists", aptListsDir)
	// The host had an index for every component its sources enable. Only the
	// indexes that list the packages under test are kept as fixtures; the
	// others are present and list none of them.
	for _, n := range []string{
		"deb.debian.org_debian_dists_bookworm_main_binary-arm64_Packages",
		"deb.debian.org_debian_dists_bookworm-updates_main_binary-arm64_Packages",
	} {
		require.NoError(t, afero.WriteFile(fs, path.Join(aptListsDir, n), nil, 0o644))
	}
	copyDir("info", dpkgInfoDir)
	copyDir("sources", "/etc/apt/sources.list.d")
	for _, k := range []struct{ name, dir string }{
		{"debian-archive-bookworm-security-automatic.gpg", "/usr/share/keyrings"},
		{"nginx-archive-keyring.gpg", "/usr/share/keyrings"},
		{"docker.asc", "/etc/apt/keyrings"},
	} {
		data, err := os.ReadFile(path.Join(dpkgFixtures, "keyrings", k.name))
		require.NoError(t, err)
		require.NoError(t, afero.WriteFile(fs, path.Join(k.dir, k.name), data, 0o644))
	}
	return fs
}

// newTestAptLists builds the lists reader the way Sources does, over a file
// system alone.
func newTestAptLists(fs afero.Fs, keys openPGPKeys, known bool, sources aptSources) *aptLists {
	l := newAptLists(newLocalSourceFiles(fs), aptSources{})
	l.setTrust(keys, known, sources)
	return l
}

func debPkg(name, version, arch string) Package {
	return Package{Name: name, Version: version, Arch: arch, Format: DpkgPkgFormat}
}

func TestDpkgSourcesFromFixtures(t *testing.T) {
	fs := debianSourcesFS(t)
	keys, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "all"})
	require.True(t, known, "the Debian keyring package's key files must be read")

	pkgs := []Package{
		debPkg("libc6", "2.36-9+deb12u7", "arm64"),
		debPkg("nginx", "1.30.5-1~bookworm", "arm64"),
		debPkg("docker-ce-cli", "5:29.8.2-1~debian.12~bookworm", "arm64"),
		debPkg("acme-agent", "1.2.3", "all"),
		// a Debian package the security index does not list at this version:
		// the snapshot the fixture comes from has deb12u7, the host had
		// deb12u14 from a point release
		debPkg("libc6", "2.36-9+deb12u14", "arm64"),
		// an nginx.org build no longer in its index, while Debian's index
		// does not list nginx at all in these fixtures: only the vendor index
		// names it, and nothing marks the version as Debian's
		debPkg("nginx", "1.22.0-1~bookworm", "arm64"),
	}
	installed := map[string]struct{}{}
	for _, p := range pkgs {
		installed[p.Name] = struct{}{}
	}
	idx := newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).read(installed)
	require.True(t, idx.complete, "every component the fixture sources enable has an index")
	got := dpkgSources(pkgs, idx, "debian")

	assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: "Debian", URL: "http://deb.debian.org/debian-security"}, got[0], "libc6 from the Debian security archive")
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "nginx", URL: "http://nginx.org/packages/debian"}, got[1], "nginx from nginx.org")
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "Docker", URL: "https://download.docker.com/linux/debian"}, got[2], "docker-ce-cli from Docker")
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, got[3], "a package no index lists was installed from a file")
	assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS}, got[4], "an outdated Debian package is still Debian's")
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "nginx", URL: "http://nginx.org/packages/debian"}, got[5], "a build only the vendor's index names, older than its newest, is the vendor's")
}

func TestDpkgSourcesWithoutOSKeys(t *testing.T) {
	fs := debianSourcesFS(t)
	// a distribution with no entry in dpkgOSKeyringPackages
	keys, known := readDpkgOSKeys(newLocalSourceFiles(fs), "someotherdistro", map[string]string{"debian-archive-keyring": "all"})
	assert.False(t, known)

	pkgs := []Package{debPkg("nginx", "1.30.5-1~bookworm", "arm64")}
	idx := newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).read(map[string]struct{}{"nginx": {}})
	got := dpkgSources(pkgs, idx, "debian")
	// the repository is still named, but nothing says whose it is
	assert.Nil(t, got[0].OSProvided)
	assert.Equal(t, ChannelUnknown, got[0].Channel)
	assert.Equal(t, "nginx", got[0].Name)
}

func TestDpkgSourcesWithoutIndexes(t *testing.T) {
	// most container images: dpkg's status, no apt indexes
	got := dpkgSources([]Package{debPkg("libc6", "2.36-9+deb12u14", "arm64")}, aptIndexes{}, "debian")
	assert.Equal(t, unknownSource(), got[0])
	assert.Nil(t, got[0].OSProvided)
}

func TestDpkgSourceDecisions(t *testing.T) {
	osRel := &aptRelease{origin: "Debian", trustKnown: true, osSigned: true}
	vendorRel := &aptRelease{origin: "nginx", trustKnown: true}
	unknownRel := &aptRelease{origin: "Example", trustKnown: false}

	tests := []struct {
		name    string
		pkg     Package
		entries []aptIndexEntry
		want    Source
	}{
		{
			name:    "exact match in an OS index wins over a vendor index",
			pkg:     debPkg("nginx", "1.22.1-9+deb12u10", "amd64"),
			entries: []aptIndexEntry{{"1.22.1-9+deb12u10", "amd64", vendorRel}, {"1.22.1-9+deb12u10", "amd64", osRel}},
			want:    Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: "Debian"},
		},
		{
			name:    "architecture must match",
			pkg:     debPkg("nginx", "1.30.5-1~bookworm", "amd64"),
			entries: []aptIndexEntry{{"1.30.5-1~bookworm", "arm64", vendorRel}},
			want:    unknownSource(),
		},
		{
			name:    "the version with its epoch is compared",
			pkg:     debPkg("docker-ce-cli", "5:29.8.2-1~debian.12~bookworm", "amd64"),
			entries: []aptIndexEntry{{"29.8.2-1~debian.12~bookworm", "amd64", vendorRel}},
			want:    unknownSource(),
		},
		{
			name:    "a vendor version older than the index still matches when the vendor keeps it",
			pkg:     debPkg("nginx", "1.30.4-1~bookworm", "amd64"),
			entries: []aptIndexEntry{{"1.30.4-1~bookworm", "amd64", vendorRel}, {"1.30.5-1~bookworm", "amd64", vendorRel}},
			want:    Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "nginx"},
		},
		{
			name:    "an exact match in an index of unknown trust is reported without a verdict",
			pkg:     debPkg("tool", "1.0", "amd64"),
			entries: []aptIndexEntry{{"1.0", "amd64", unknownRel}},
			want:    Source{Channel: ChannelUnknown, Name: "Example"},
		},
		{
			name:    "a name only an index of unknown trust lists is not attributed",
			pkg:     debPkg("tool", "0.9", "amd64"),
			entries: []aptIndexEntry{{"1.0", "amd64", unknownRel}},
			want:    unknownSource(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkg := tc.pkg
			assert.Equal(t, tc.want, dpkgSource(&pkg, tc.entries, true, "debian"))
		})
	}
}

// TestDpkgSourceOutdatedVendorBuild covers a package whose installed version no
// index lists any more because the vendor moved on and the host ran
// `apt update` without `apt upgrade`. The version strings are from a debian:13
// container with packages.sury.org configured, and from the Debian trixie
// indexes it downloaded.
func TestDpkgSourceOutdatedVendorBuild(t *testing.T) {
	debian := &aptRelease{origin: "Debian", label: "Debian", trustKnown: true, osSigned: true}
	security := &aptRelease{origin: "Debian", label: "Debian-Security", trustKnown: true, osSigned: true}
	sury := &aptRelease{origin: "deb.sury.org", trustKnown: true, url: "https://packages.sury.org/apache2"}
	otherSury := &aptRelease{origin: "deb.sury.org", trustKnown: true, url: "https://packages.sury.org/php"}
	nginxOrg := &aptRelease{origin: "nginx", trustKnown: true}
	unknownRel := &aptRelease{origin: "Example", trustKnown: false}

	suryApache := Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "deb.sury.org", URL: "https://packages.sury.org/apache2"}
	osOnly := Source{OSProvided: osProvided(true), Channel: ChannelOS}

	// Debian's maintainers stay on a vendor's rebuild of Debian's packaging
	withMaintainer := func(p Package) Package {
		p.maintainer = "Debian Apache Maintainers <debian-apache@lists.debian.org>"
		return p
	}

	tests := []struct {
		name    string
		pkg     Package
		entries []aptIndexEntry
		want    Source
	}{
		{
			name: "apache2 above Debian's build and below the vendor's newest",
			pkg:  withMaintainer(debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64")),
			entries: []aptIndexEntry{
				{"2.4.71-1~deb13u1", "arm64", debian},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: suryApache,
		},
		{
			name: "php8.4 with an architecture independent vendor build",
			pkg:  debPkg("php8.4", "8.4.28-3+debsuryorg13.1+1", "all"),
			entries: []aptIndexEntry{
				{"8.4.27-1~deb13u1", "all", debian},
				{"8.4.28-1~deb13u1", "all", security},
				{"8.4.28-5+debsuryorg13.1+1", "all", otherSury},
			},
			want: Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "deb.sury.org", URL: "https://packages.sury.org/php"},
		},
		{
			name: "a name only the vendor lists, installed older than its only build",
			pkg:  debPkg("mondoo", "14.20.1", "all"),
			entries: []aptIndexEntry{
				{"14.22.0", "all", &aptRelease{origin: "Mondoo", trustKnown: true}},
			},
			want: Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "Mondoo"},
		},
		{
			name: "an outdated Debian nginx is not nginx.org's",
			pkg:  debPkg("nginx", "1.26.3-3+deb13u10", "arm64"),
			entries: []aptIndexEntry{
				{"1.26.3-3+deb13u12", "arm64", security},
				{"1.29.4-1~trixie", "arm64", nginxOrg},
			},
			want: unknownSource(),
		},
		{
			name: "a version with no distribution marker is still not above Debian's newest build",
			pkg:  debPkg("nginx", "1.26.3-3", "arm64"),
			entries: []aptIndexEntry{
				{"1.26.3-3+deb13u12", "arm64", security},
				{"1.29.4-1~trixie", "arm64", nginxOrg},
			},
			want: unknownSource(),
		},
		{
			name: "a distribution marker rules the vendor out even above Debian's builds",
			pkg:  debPkg("nginx", "1.28.0-1~deb13u1", "arm64"),
			entries: []aptIndexEntry{
				{"1.26.3-3+deb13u12", "arm64", security},
				{"1.29.4-1~trixie", "arm64", nginxOrg},
			},
			want: unknownSource(),
		},
		{
			name: "an outdated Debian package nothing but Debian lists stays the operating system's",
			pkg:  debPkg("apache2", "2.4.65-1~deb13u1", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.71-1~deb13u1", "arm64", debian},
			},
			want: osOnly,
		},
		{
			name: "Debian's security update overtook the vendor's outdated build, which has the vendor's shape",
			pkg:  withMaintainer(debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64")),
			entries: []aptIndexEntry{
				{"2.4.71-1~deb13u1", "arm64", debian},
				{"2.4.72-1~deb13u1", "arm64", security},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: suryApache,
		},
		{
			name: "php8.4-cli passes by order and by shape",
			pkg:  debPkg("php8.4-cli", "8.4.28-3+debsuryorg13.1+1", "arm64"),
			entries: []aptIndexEntry{
				{"8.4.27-1~deb13u1", "arm64", debian},
				{"8.4.28-1~deb13u1", "arm64", security},
				{"8.4.28-5+debsuryorg13.1+1", "arm64", otherSury},
			},
			want: Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "deb.sury.org", URL: "https://packages.sury.org/php"},
		},
		{
			// 1.26.3-3 is the version trixie released with (snapshot.debian.org),
			// without the +debNNuN suffix of its updates; nginx.org's builds
			// are N.N.N-N~trixie
			name: "an outdated Debian nginx at its release version is not nginx.org's: the shape differs",
			pkg:  debPkg("nginx", "1.26.3-3", "arm64"),
			entries: []aptIndexEntry{
				{"1.26.3-3+deb13u10", "arm64", debian},
				{"1.26.3-3+deb13u12", "arm64", security},
				{"1.28.0-1~trixie", "arm64", nginxOrg},
				{"1.30.9-1~trixie", "arm64", nginxOrg},
			},
			want: unknownSource(),
		},
		{
			name: "a vendor whose builds have the distribution's shape is not told apart by shape",
			pkg:  debPkg("tool", "1.2.3-1", "arm64"),
			entries: []aptIndexEntry{
				{"1.2.5-1", "arm64", security},
				{"1.2.4-2", "arm64", sury},
			},
			want: unknownSource(),
		},
		{
			name: "several vendor builds with different shapes, one of them matching",
			pkg:  debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1~deb13u1", "arm64", security},
				{"2.4.60-1", "arm64", sury},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: suryApache,
		},
		{
			name: "upstream gained a version component, so the shape changed and the package stays unknown",
			pkg:  debPkg("tool", "2.4.71-1+vendor1", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1~deb13u1", "arm64", security},
				{"2.4.72.1-1+vendor1", "arm64", sury},
			},
			want: unknownSource(),
		},
		{
			name: "the epoch is dropped from the shape",
			pkg:  debPkg("apache2", "1:2.4.71-1+debsuryorg13.1+2", "arm64"),
			entries: []aptIndexEntry{
				{"1:2.4.72-1~deb13u1", "arm64", security},
				{"1:2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: suryApache,
		},
		{
			name: "two vendor releases listing the name are a tie",
			pkg:  debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.71-1~deb13u1", "arm64", debian},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", otherSury},
			},
			want: unknownSource(),
		},
		{
			name: "a version above the vendor's newest build came from elsewhere",
			pkg:  debPkg("apache2", "2.4.73-1+debsuryorg13.1+1", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.71-1~deb13u1", "arm64", debian},
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: unknownSource(),
		},
		{
			name: "an epoch above the vendor's build is above it",
			pkg:  debPkg("apache2", "1:2.4.1-1", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: unknownSource(),
		},
		{
			name: "the vendor's build for another architecture is not evidence",
			pkg:  debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1+debsuryorg13.1+1", "amd64", sury},
			},
			want: unknownSource(),
		},
		{
			name: "a release of unknown trust listing the name leaves it unknown",
			pkg:  debPkg("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
				{"2.4.72-1", "arm64", unknownRel},
			},
			want: unknownSource(),
		},
		{
			name: "a version that does not parse leaves it unknown",
			pkg:  debPkg("apache2", "not a version", "arm64"),
			entries: []aptIndexEntry{
				{"2.4.72-1+debsuryorg13.1+1", "arm64", sury},
			},
			want: unknownSource(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkg := tc.pkg
			assert.Equal(t, tc.want, dpkgSource(&pkg, tc.entries, true, "debian"))
		})
	}

	t.Run("a package no index lists stays direct", func(t *testing.T) {
		pkg := debPkg("mondoo", "14.20.1", "all")
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, dpkgSource(&pkg, nil, true, "debian"))
	})
}

func TestParseAptReleaseFile(t *testing.T) {
	data, err := os.ReadFile(path.Join(dpkgFixtures, "lists", "nginx.org_packages_debian_dists_bookworm_InRelease"))
	require.NoError(t, err)
	origin, label, signed, sig := parseAptReleaseFile(data)
	assert.Equal(t, "nginx", origin)
	assert.Equal(t, "nginx", label)
	require.NotEmpty(t, sig, "the clearsigned release must yield its signature")

	keys := openPGPKeys{}
	nginxKey, err := os.ReadFile(path.Join(dpkgFixtures, "keyrings", "nginx-archive-keyring.gpg"))
	require.NoError(t, err)
	keys.addKeyring(nginxKey)
	assert.True(t, keys.verifies(signed, sig), "nginx.org's release is signed by nginx's key")

	debianKeys := openPGPKeys{}
	debianKey, err := os.ReadFile(path.Join(dpkgFixtures, "keyrings", "debian-archive-bookworm-security-automatic.gpg"))
	require.NoError(t, err)
	debianKeys.addKeyring(debianKey)
	assert.False(t, debianKeys.verifies(signed, sig), "and not by Debian's")

	// the signature is checked, not only the key ID it names: a release
	// whose signed text was changed after signing is not the key owner's
	tampered := bytes.Replace(signed, []byte("Origin: nginx"), []byte("Origin: Debian"), 1)
	require.NotEqual(t, signed, tampered)
	assert.False(t, keys.verifies(tampered, sig), "a changed release does not verify")
}

func TestOpenPGPKeysArmored(t *testing.T) {
	// Docker publishes its key armored, as docker.asc
	data, err := os.ReadFile(path.Join(dpkgFixtures, "keyrings", "docker.asc"))
	require.NoError(t, err)
	keys := openPGPKeys{}
	keys.addKeyring(data)
	release, err := os.ReadFile(path.Join(dpkgFixtures, "lists", "download.docker.com_linux_debian_dists_bookworm_InRelease"))
	require.NoError(t, err)
	_, _, signed, sig := parseAptReleaseFile(release)
	assert.True(t, keys.verifies(signed, sig), "Docker signs with a subkey and names only its key ID")
}

func TestReadDpkgOSKeysSkipsRemovedKeys(t *testing.T) {
	fs := afero.NewMemMapFs()
	list := "/usr/share/keyrings/debian-archive-removed-keys.gpg\n"
	require.NoError(t, afero.WriteFile(fs, path.Join(dpkgInfoDir, "debian-archive-keyring.list"), []byte(list), 0o644))
	// a real key at the removed-keys path must still not be trusted
	data, err := os.ReadFile(path.Join(dpkgFixtures, "keyrings", "debian-archive-bookworm-security-automatic.gpg"))
	require.NoError(t, err)
	require.NoError(t, afero.WriteFile(fs, "/usr/share/keyrings/debian-archive-removed-keys.gpg", data, 0o644))
	_, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "all"})
	assert.False(t, known)
}

func TestAptPackagesFile(t *testing.T) {
	tests := []struct{ file, base, compression string }{
		{"deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages", "deb.debian.org_debian_dists_bookworm_main_binary-amd64_", ""},
		{"deb.debian.org_debian_dists_bookworm_main_binary-arm64_Packages.lz4", "deb.debian.org_debian_dists_bookworm_main_binary-arm64_", ".lz4"},
		{"archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages.gz", "archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_", ".gz"},
	}
	for _, tc := range tests {
		base, compression, ok := aptPackagesFile(tc.file)
		assert.True(t, ok, tc.file)
		assert.Equal(t, tc.base, base, tc.file)
		assert.Equal(t, tc.compression, compression, tc.file)
	}
	for _, notIndex := range []string{
		"deb.debian.org_debian_dists_bookworm_InRelease",
		"deb.debian.org_debian_dists_bookworm_main_i18n_Translation-en",
		"deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages.diff_Index",
		"lock",
	} {
		_, _, ok := aptPackagesFile(notIndex)
		assert.False(t, ok, notIndex)
	}
}

func TestAptListHost(t *testing.T) {
	assert.Equal(t, "nginx.org/packages/debian", aptListHost("nginx.org_packages_debian_dists_bookworm_"))
	assert.Equal(t, "download.docker.com/linux/debian", aptListHost("download.docker.com_linux_debian_dists_bookworm_"))
	// a flat repository has no dists part
	assert.Equal(t, "repo.example/debian", aptListHost("repo.example_debian_._"))
	// apt escapes "_" in the URL before it turns "/" into "_"
	assert.Equal(t, "repo.example/my_repo", aptListHost("repo.example_my%5frepo_dists_stable_"))
	// a token in the query string is not a name to report
	assert.Equal(t, "pkgs.example.com/deb", aptListHost("pkgs.example.com_deb%3ftoken%3dabc_dists_stable_"))
	assert.Equal(t, "pkgs.example.com/deb", aptListHost("pkgs.example.com_deb?token=abc_dists_stable_"))
	assert.NotContains(t, aptListHost("user:secret%40repo.example_deb_dists_stable_"), "secret")
}

func TestReadAptSources(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/apt/sources.list", []byte(
		"# comment\n"+
			"deb http://deb.debian.org/debian bookworm main contrib # trailing comment\n"+
			"deb-src http://deb.debian.org/debian bookworm main\n"+
			"deb [arch=amd64 signed-by=/etc/apt/keyrings/x.gpg] https://user:s3cret@repo.example/apt/ stable main\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/apt/sources.list.d/vendor.sources", []byte(
		"Types: deb\nURIs: https://pkgs.example.com/deb?token=abc\nSuites: stable\nComponents: main\n\n"+
			"Types: deb\nURIs: https://disabled.example.com/deb\nSuites: stable\nComponents: main\nEnabled: no\n"), 0o644))
	// the Debian EC2 image points apt at a mirror list
	require.NoError(t, afero.WriteFile(fs, "/etc/apt/sources.list.d/mirror.list", []byte(
		"deb mirror+file:///etc/apt/mirrors/debian.list bookworm main\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/apt/mirrors/debian.list", []byte(
		"https://cdn-aws.deb.debian.org/debian\n"), 0o644))

	// a mirror list outside apt's configuration is not read
	require.NoError(t, afero.WriteFile(fs, "/etc/apt/sources.list.d/elsewhere.list", []byte(
		"deb mirror+file:///etc/shadow bookworm main\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/shadow", []byte("https://secret.example/x\n"), 0o600))

	got := readAptSources(newLocalSourceFiles(fs))
	assert.NotContains(t, got.urls, "_etc_shadow")
	assert.Equal(t, "http://deb.debian.org/debian", got.urls["deb.debian.org_debian"])
	assert.Equal(t, "https://repo.example/apt", got.urls["repo.example_apt"])
	assert.Equal(t, "https://pkgs.example.com/deb", got.urls["pkgs.example.com_deb"])
	assert.Equal(t, "https://cdn-aws.deb.debian.org/debian", got.urls["_etc_apt_mirrors_debian.list"])
	assert.NotContains(t, got.urls, "disabled.example.com_deb", "a disabled stanza enables nothing")
	for _, v := range got.urls {
		assert.NotContains(t, v, "s3cret")
		assert.NotContains(t, v, "token")
	}
	// deb-src lines name source packages, not installable ones
	assert.Len(t, got.entries, 5)
	assert.Equal(t, []string{"main", "contrib"}, got.entries[0].components)
}

func TestAptURIListPrefix(t *testing.T) {
	// each expectation is the file name prefix apt 2.6 printed with --print-uris
	tests := map[string]string{
		"http://deb.debian.org/debian":                       "deb.debian.org_debian",
		"http://ports.ubuntu.com/ubuntu-ports/":              "ports.ubuntu.com_ubuntu-ports",
		"http://user:pw@example.invalid:8080/a_b~c/d=e/":     "example.invalid:8080_a%5fb%7ec_d%3de",
		"mirror+file:///etc/apt/mirrors/x.list":              "_etc_apt_mirrors_x.list",
		"https://download.opensuse.org/repositories/shells:": "download.opensuse.org_repositories_shells:",
	}
	for uri, want := range tests {
		assert.Equal(t, want, aptURIListPrefix(uri), uri)
	}
}

func TestAptListsComplete(t *testing.T) {
	fs := afero.NewMemMapFs()
	write := func(name string) {
		require.NoError(t, afero.WriteFile(fs, path.Join(aptListsDir, name), []byte(""), 0o644))
	}
	write("archive.ubuntu.com_ubuntu_dists_noble_InRelease")
	write("archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages")
	sources := aptSources{entries: []aptSourceEntry{{
		uri: "http://archive.ubuntu.com/ubuntu/", suites: []string{"noble"}, components: []string{"main", "universe"},
	}}}

	// an Ubuntu cloud image: main is indexed, universe is not until apt-get update
	l := newTestAptLists(fs, openPGPKeys{}, true, sources)
	assert.False(t, l.complete())
	assert.Equal(t, unknownSource(), dpkgSource(&Package{Name: "x", Version: "1", Format: DpkgPkgFormat}, nil, false, "debian"),
		"a name missing from a partial set of indexes is not proof of a local install")

	write("archive.ubuntu.com_ubuntu_dists_noble_universe_binary-amd64_Packages.lz4")
	l = newTestAptLists(fs, openPGPKeys{}, true, sources)
	assert.True(t, l.complete())

	// a flat repository has no components
	write("repo.example_debian_._Packages")
	l = newTestAptLists(fs, openPGPKeys{}, true, aptSources{entries: []aptSourceEntry{{uri: "https://repo.example/debian", suites: []string{"./"}}}})
	assert.True(t, l.complete())

	// no sources to compare against: not known to be complete
	assert.False(t, newTestAptLists(fs, openPGPKeys{}, true, aptSources{}).complete())
}

// ubuntuUpdatesRelease is the head and the Packages lines of the release file
// of a pocket that has published nothing yet. Measured: Ubuntu 27.04 daily
// (tenacious), the tenacious-updates InRelease of 2026-10-16, read on the host
// with grep on 2026-12-10. Every Packages index it lists is 0 bytes with the
// SHA512 of the empty string, so apt stores none of them.
const ubuntuUpdatesRelease = `Origin: Ubuntu
Label: Ubuntu
Suite: tenacious-updates
Version: 27.04
Codename: tenacious
Date: Fri, 16 Oct 2026  0:58:42 UTC
Architectures: amd64 amd64v3 arm64 armhf i386 ppc64el riscv64 s390x
Components: main restricted universe multiverse
Description: Ubuntu Tenacious Updates
SHA512:
 cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e                0 Contents-amd64
 cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e                0 main/binary-amd64/Packages
 2e5247dde5799863460d50de4380c6fc7c7d5bd46ad677030a6da236e482bfc9a616b312d9c63ec2c42d9f2942c7bd0c0f142572df973c654c4bc11ece688d37               20 main/binary-amd64/Packages.gz
 cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e                0 main/binary-i386/Packages
 cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e                0 universe/binary-amd64/Packages
 cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e                0 universe/binary-i386/Packages
Acquire-By-Hash: yes
`

func TestAptListsCompleteWithEmptyIndexes(t *testing.T) {
	const (
		archive = "us-west-2.ec2.archive.ubuntu.com_ubuntu_dists_"
		uri     = "http://us-west-2.ec2.archive.ubuntu.com/ubuntu/"
	)
	newFS := func(updatesRelease string) afero.Fs {
		fs := afero.NewMemMapFs()
		write := func(name, data string) {
			require.NoError(t, afero.WriteFile(fs, path.Join(aptListsDir, name), []byte(data), 0o644))
		}
		// Measured: the same host's lists directory after apt-get update. The
		// release pocket has an index per component and architecture (cut to
		// nothing here), tenacious-updates only its InRelease.
		write(archive+"tenacious_InRelease", "")
		for _, n := range []string{"main_binary-amd64", "main_binary-i386", "universe_binary-amd64", "universe_binary-i386"} {
			write(archive+"tenacious_"+n+"_Packages", "")
		}
		write(archive+"tenacious-updates_InRelease", updatesRelease)
		return fs
	}
	sources := aptSources{entries: []aptSourceEntry{{
		uri: uri, suites: []string{"tenacious", "tenacious-updates"}, components: []string{"main", "universe"},
	}}}
	lists := func(fs afero.Fs, arches ...string) *aptLists {
		l := newTestAptLists(fs, openPGPKeys{}, true, sources)
		l.arches = arches
		return l
	}

	// the release file lists the pocket's indexes as empty, so the pocket is
	// complete with no packages in it
	assert.True(t, lists(newFS(ubuntuUpdatesRelease), "amd64", "i386").complete())
	assert.True(t, lists(newFS(ubuntuUpdatesRelease), "amd64").complete())

	// Synthetic: the architectures of the installed packages are unknown; no
	// target showed this.
	assert.False(t, lists(newFS(ubuntuUpdatesRelease)).complete())

	// Synthetic: the amd64 index has packages but is missing from the lists
	// directory, an apt-get update that failed halfway; no target showed this.
	nonEmpty := strings.Replace(ubuntuUpdatesRelease,
		"                0 main/binary-amd64/Packages\n",
		"            12345 main/binary-amd64/Packages\n", 1)
	require.NotEqual(t, ubuntuUpdatesRelease, nonEmpty)
	assert.False(t, lists(newFS(nonEmpty), "amd64", "i386").complete())

	// Synthetic: the release file lists no index for the installed
	// architecture; no target showed this.
	assert.False(t, lists(newFS(ubuntuUpdatesRelease), "arm64").complete())

	// Synthetic: no release file for the pocket at all; no target showed this.
	fs := newFS("")
	require.NoError(t, fs.Remove(path.Join(aptListsDir, archive+"tenacious-updates_InRelease")))
	assert.False(t, lists(fs, "amd64").complete())
}

func TestAptReleaseIndexSizes(t *testing.T) {
	sizes := aptReleaseIndexSizes([]byte(ubuntuUpdatesRelease))
	assert.Equal(t, map[string]int64{
		"Contents-amd64":                 0,
		"main/binary-amd64/Packages":     0,
		"main/binary-amd64/Packages.gz":  20,
		"main/binary-i386/Packages":      0,
		"universe/binary-amd64/Packages": 0,
		"universe/binary-i386/Packages":  0,
	}, sizes)

	// Synthetic: a release file with no file lists; no target showed this.
	assert.Empty(t, aptReleaseIndexSizes([]byte("Origin: Ubuntu\nLabel: Ubuntu\n")))
}

func TestAptListsParseRemote(t *testing.T) {
	fs := debianSourcesFS(t)
	keys, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "all"})
	l := newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs)))
	// what aptRemoteIndexCmd prints: each index behind a "#", then only the
	// identifying lines of installed names
	out := "#/var/lib/apt/lists/nginx.org_packages_debian_dists_bookworm_nginx_binary-arm64_Packages\n" +
		"Package: nginx\nVersion: 1.30.5-1~bookworm\nArchitecture: arm64\n" +
		"Package: nginx\nVersion: 1.30.4-1~bookworm\nArchitecture: arm64\n" +
		"#/var/lib/apt/lists/deb.debian.org_debian-security_dists_bookworm-security_main_binary-arm64_Packages\n" +
		"Package: libc6\nVersion: 2.36-9+deb12u7\nArchitecture: arm64\n"
	idx, err := l.parseRemote(strings.NewReader(out), map[string]struct{}{"nginx": {}, "libc6": {}})
	require.NoError(t, err)
	got := dpkgSources([]Package{
		debPkg("nginx", "1.30.5-1~bookworm", "arm64"),
		debPkg("libc6", "2.36-9+deb12u7", "arm64"),
	}, idx, "debian")
	assert.Equal(t, ChannelVendorRepository, got[0].Channel)
	assert.Equal(t, "nginx", got[0].Name)
	assert.Equal(t, ChannelOS, got[1].Channel)
	require.NotNil(t, got[1].OSProvided)
	assert.True(t, *got[1].OSProvided)
}

// sshConnection runs aptRemoteIndexCmd like an SSH connection to a Debian host
// would, and records whether it was asked to.
type sshConnection struct {
	fsConnection
	typ    shared.ConnectionType
	out    string
	status int
	ran    bool
}

func (c *sshConnection) Type() shared.ConnectionType { return c.typ }
func (c *sshConnection) Capabilities() shared.Capabilities {
	return shared.Capability_RunCommand | shared.Capability_File
}

func (c *sshConnection) RunCommand(command string) (*shared.Command, error) {
	c.ran = command == aptRemoteIndexCmd
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(c.out), Stderr: &bytes.Buffer{}, ExitStatus: c.status}, nil
}

func TestAptListsReadRemote(t *testing.T) {
	fs := debianSourcesFS(t)
	keys, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "all"})
	out := "#/var/lib/apt/lists/nginx.org_packages_debian_dists_bookworm_nginx_binary-arm64_Packages\n" +
		"Package: nginx\nVersion: 1.30.5-1~bookworm\nArchitecture: arm64\n"

	ssh := &sshConnection{fsConnection: fsConnection{fs: fs}, typ: shared.Type_SSH, out: out}
	idx, ok := newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).readRemote(ssh, map[string]struct{}{"nginx": {}})
	require.True(t, ok)
	assert.True(t, ssh.ran, "an SSH connection filters the indexes on the host")
	assert.Len(t, idx.byName["nginx"], 1)

	// a local, container or image connection reads the files
	local := &sshConnection{fsConnection: fsConnection{fs: fs}, typ: shared.Type_Local, out: out}
	_, ok = newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).readRemote(local, map[string]struct{}{"nginx": {}})
	assert.False(t, ok)
	assert.False(t, local.ran)

	// a command that fails falls back to reading the files
	failed := &sshConnection{fsConnection: fsConnection{fs: fs}, typ: shared.Type_SSH, status: 127}
	_, ok = newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).readRemote(failed, map[string]struct{}{"nginx": {}})
	assert.False(t, ok)
}

func TestReadDpkgOSKeysOnlyReadsInstalledKeyringPackages(t *testing.T) {
	fs := debianSourcesFS(t)
	// the keyring package's file list is on disk, but dpkg does not list the
	// package as installed: its keys are not the system's
	_, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"bash": "arm64"})
	assert.False(t, known)

	// a multiarch package records its files under <name>:<arch>.list
	data, err := afero.ReadFile(fs, path.Join(dpkgInfoDir, "debian-archive-keyring.list"))
	require.NoError(t, err)
	require.NoError(t, fs.Remove(path.Join(dpkgInfoDir, "debian-archive-keyring.list")))
	require.NoError(t, afero.WriteFile(fs, path.Join(dpkgInfoDir, "debian-archive-keyring:arm64.list"), data, 0o644))
	_, known = readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "arm64"})
	assert.True(t, known)
}

// A package a distribution upgrade left behind is in no index. The versions
// and maintainers are those of the real packages: libssl1.1 and gcc-10-base
// from Debian 11, python3.11 from Debian 12, openssl from Ubuntu 20.04.
func TestDpkgSourceUpgradeLeftovers(t *testing.T) {
	const gccMaintainer = "Debian GCC Maintainers <debian-gcc@lists.debian.org>"
	tests := []struct {
		name          string
		pkg           Package
		platform      string
		builtByDistro bool // true: expect unknown; false: expect direct
	}{
		{"debian security revision", Package{Name: "libssl1.1", Version: "1.1.1n-0+deb11u5"}, "debian", true},
		{"debian ~deb revision", Package{Name: "libssl3", Version: "3.0.9-1~deb12u1"}, "debian", true},
		{"debian +debNN rebuild", Package{Name: "python3.11", Version: "3.11.2-6+deb12u6"}, "debian", true},
		{"debian team maintainer", Package{Name: "gcc-10-base", Version: "10.2.1-6", maintainer: gccMaintainer}, "debian", true},
		{"debian maintainer address", Package{Name: "python3.11", Version: "3.11.2", maintainer: "Matthias Klose <doko@debian.org>"}, "debian", true},
		{"original maintainer", Package{Name: "x", Version: "1", maintainer: "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", originalMaintainer: gccMaintainer}, "ubuntu", true},
		{"ubuntu revision", Package{Name: "openssl", Version: "1.1.1f-1ubuntu2.20"}, "ubuntu", true},
		{"ubuntu backport revision", Package{Name: "x", Version: "2.2.2-1~22.04.1"}, "ubuntu", true},
		{"debian revision on ubuntu is no evidence", Package{Name: "x", Version: "1.1.1n-0+deb11u5"}, "ubuntu", false},
		{"ubuntu revision on debian is no evidence", Package{Name: "x", Version: "1.1.1f-1ubuntu2.20"}, "debian", false},
		{"vendor package", Package{Name: "inspec", Version: "6.8.2-1", maintainer: "Chef Software, Inc. <maintainers@chef.io>"}, "debian", false},
		{"vendor package on ubuntu", Package{Name: "inspec", Version: "6.8.2-1", maintainer: "Chef Software, Inc. <maintainers@chef.io>"}, "ubuntu", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.pkg.Format = DpkgPkgFormat
			got := dpkgSource(&tc.pkg, nil, true, tc.platform)
			if tc.builtByDistro {
				assert.Equal(t, unknownSource(), got)
				return
			}
			assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, got)
		})
	}
}

func TestDpkgStatusKeepsMaintainers(t *testing.T) {
	status := "Package: gcc-10-base\nStatus: install ok installed\nMaintainer: Debian GCC Maintainers <debian-gcc@lists.debian.org>\nOriginal-Maintainer: Debian GCC Maintainers <debian-gcc@lists.debian.org>\nArchitecture: amd64\nVersion: 10.2.1-6\nDescription: GCC, the GNU Compiler Collection (base package)\n\n"
	pkgs, err := ParseDpkgPackages(nil, strings.NewReader(status))
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "Debian GCC Maintainers <debian-gcc@lists.debian.org>", pkgs[0].maintainer)
	assert.Equal(t, unknownSource(), dpkgSource(&pkgs[0], nil, true, "debian"))
}

func TestOpenPGPKeysMultipleArmoredBlocks(t *testing.T) {
	// AlmaLinux 8 ships its expired 2021 key and its 2023 key as two armored
	// blocks in one file.
	data, err := os.ReadFile(path.Join(rpmFixtures, "keys", "alma8-RPM-GPG-KEY-AlmaLinux"))
	require.NoError(t, err)

	t.Run("every block is read", func(t *testing.T) {
		keys := openPGPKeys{}
		keys.addKeyring(data)
		for _, id := range []string{"488FCF7C3ABB34F8", "51D6647EC21AD6EA", "2AE81E8ACED7258B"} {
			assert.Contains(t, keys, id)
		}
		assert.True(t, keys.signedBy([]string{"2AE81E8ACED7258B"}))
		assert.True(t, keys.hasKeyID("ced7258b"))
	})

	t.Run("the packet fallback reads every block", func(t *testing.T) {
		keys := openPGPKeys{}
		keys.addKeyPackets(data, nil)
		for _, id := range []string{"488FCF7C3ABB34F8", "51D6647EC21AD6EA", "2AE81E8ACED7258B"} {
			assert.Contains(t, keys, id)
		}
	})

	t.Run("a revoked key in the second block drops only that key", func(t *testing.T) {
		all := openPGPKeys{}
		all.addKeyring(data)
		revoked := map[string]bool{hexString(all["2AE81E8ACED7258B"].Fingerprint): true}

		keys := openPGPKeys{}
		keys.addKeyringExcept(data, revoked)
		assert.NotContains(t, keys, "2AE81E8ACED7258B")
		assert.Contains(t, keys, "488FCF7C3ABB34F8")
		assert.Contains(t, keys, "51D6647EC21AD6EA")
	})
}

func TestDpkgSourcesBaseRelease(t *testing.T) {
	keyMirror := []string{"AAAA111122223333"}
	keyVendor := []string{"BBBB111122223333"}
	hostPkgs := []Package{
		debPkg("dpkg", "1.22.21", "amd64"),
		debPkg("libc6", "2.41-12", "amd64"),
		debPkg("base-files", "13.8", "amd64"),
		debPkg("haproxy", "3.0.11-1", "amd64"),
		debPkg("apache2", "2.4.65-1", "amd64"),
	}
	list := func(r *aptRelease, names ...string) map[string][]aptIndexEntry {
		out := map[string][]aptIndexEntry{}
		for _, n := range names {
			for _, p := range hostPkgs {
				if p.Name == n {
					out[n] = append(out[n], aptIndexEntry{version: p.Version, arch: p.Arch, release: r})
				}
			}
		}
		return out
	}
	merge := func(ms ...map[string][]aptIndexEntry) aptIndexes {
		idx := aptIndexes{any: true, complete: true, byName: map[string][]aptIndexEntry{}}
		for _, m := range ms {
			for k, v := range m {
				idx.byName[k] = append(idx.byName[k], v...)
			}
		}
		return idx
	}
	osSource := func(name string) Source {
		return Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: name}
	}
	vendorSource := func(name string) Source {
		return Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: name}
	}
	anchors := []string{"dpkg", "libc6", "base-files"}

	tests := []struct {
		name string
		pkgs []Package
		idx  func() aptIndexes
		want map[string]Source
	}{
		{
			name: "a mirror that lists the base system is the operating system's, whoever signed it",
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", trustKnown: true, issuers: keyMirror}
				return merge(list(m, append(anchors, "haproxy")...))
			},
			want: map[string]Source{"haproxy": osSource("Pulp 3"), "libc6": osSource("Pulp 3")},
		},
		{
			name: "a second suite of the mirror with no anchor, signed by the same key, is the operating system's",
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", trustKnown: true, issuers: keyMirror}
				sec := &aptRelease{origin: "Pulp 3 security", trustKnown: true, issuers: []string{"CCCC111122223333", keyMirror[0]}}
				return merge(list(m, anchors...), list(sec, "haproxy"))
			},
			want: map[string]Source{"haproxy": osSource("Pulp 3 security"), "dpkg": osSource("Pulp 3")},
		},
		{
			name: "a vendor release with another key stays a vendor's next to a mirror",
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", trustKnown: true, issuers: keyMirror}
				v := &aptRelease{origin: "Apache", trustKnown: true, issuers: keyVendor}
				return merge(list(m, anchors...), list(v, "apache2"))
			},
			want: map[string]Source{"apache2": vendorSource("Apache"), "libc6": osSource("Pulp 3")},
		},
		{
			name: "a release that lists only base-files does not qualify",
			idx: func() aptIndexes {
				v := &aptRelease{origin: "Armbian", trustKnown: true, issuers: keyVendor}
				return merge(list(v, "base-files", "haproxy"))
			},
			want: map[string]Source{"haproxy": vendorSource("Armbian"), "base-files": vendorSource("Armbian")},
		},
		{
			name: "an unsigned release that lists the base system is the operating system's",
			idx: func() aptIndexes {
				m := &aptRelease{host: "repo.example/debian", trustKnown: true}
				return merge(list(m, append(anchors, "haproxy")...))
			},
			want: map[string]Source{"haproxy": osSource("repo.example/debian")},
		},
		{
			name: "an unsigned release without the base system is unchanged",
			idx: func() aptIndexes {
				m := &aptRelease{host: "repo.example/debian", trustKnown: true}
				v := &aptRelease{origin: "Local", trustKnown: true}
				return merge(list(m, anchors...), list(v, "haproxy"))
			},
			want: map[string]Source{"haproxy": vendorSource("Local")},
		},
		{
			name: "a base release is the operating system's when the keys are unknown",
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", issuers: keyMirror}
				return merge(list(m, append(anchors, "haproxy")...))
			},
			want: map[string]Source{"haproxy": osSource("Pulp 3")},
		},
		{
			name: "a release without the base system stays unknown when the keys are unknown",
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", issuers: keyMirror}
				v := &aptRelease{origin: "Apache", issuers: keyVendor}
				return merge(list(m, anchors...), list(v, "apache2"))
			},
			want: map[string]Source{"apache2": {Channel: ChannelUnknown, Name: "Apache"}},
		},
		{
			name: "a signed Debian release next to vendor releases is unchanged",
			idx: func() aptIndexes {
				d := &aptRelease{origin: "Debian", trustKnown: true, osSigned: true, issuers: []string{"DDDD111122223333"}}
				v := &aptRelease{origin: "Apache", trustKnown: true, issuers: keyVendor}
				return merge(list(d, append(anchors, "haproxy")...), list(v, "apache2"))
			},
			want: map[string]Source{"haproxy": osSource("Debian"), "apache2": vendorSource("Apache")},
		},
		{
			name: "fewer than two anchors installed: the rule does not apply",
			pkgs: []Package{debPkg("libc6", "2.41-12", "amd64"), debPkg("haproxy", "3.0.11-1", "amd64")},
			idx: func() aptIndexes {
				m := &aptRelease{origin: "Pulp 3", trustKnown: true, issuers: keyMirror}
				return merge(list(m, "libc6", "haproxy"))
			},
			want: map[string]Source{"haproxy": vendorSource("Pulp 3")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkgs := hostPkgs
			if tc.pkgs != nil {
				pkgs = tc.pkgs
			}
			got := dpkgSources(pkgs, tc.idx(), "debian")
			for i, p := range pkgs {
				if want, ok := tc.want[p.Name]; ok {
					assert.Equal(t, want, got[i], p.Name)
				}
			}
		})
	}
}
