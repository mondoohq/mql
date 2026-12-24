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
	pkgs[5].maintainer = mNginxOrg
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
			entries: []aptIndexEntry{{"1.22.1-9+deb12u10", "amd64", vendorRel, ""}, {"1.22.1-9+deb12u10", "amd64", osRel, ""}},
			want:    Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: "Debian"},
		},
		{
			name:    "architecture must match",
			pkg:     debPkg("nginx", "1.30.5-1~bookworm", "amd64"),
			entries: []aptIndexEntry{{"1.30.5-1~bookworm", "arm64", vendorRel, ""}},
			want:    unknownSource(),
		},
		{
			name:    "the version with its epoch is compared",
			pkg:     debPkg("docker-ce-cli", "5:29.8.2-1~debian.12~bookworm", "amd64"),
			entries: []aptIndexEntry{{"29.8.2-1~debian.12~bookworm", "amd64", vendorRel, ""}},
			want:    unknownSource(),
		},
		{
			name:    "a vendor version older than the index still matches when the vendor keeps it",
			pkg:     debPkg("nginx", "1.30.4-1~bookworm", "amd64"),
			entries: []aptIndexEntry{{"1.30.4-1~bookworm", "amd64", vendorRel, ""}, {"1.30.5-1~bookworm", "amd64", vendorRel, ""}},
			want:    Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "nginx"},
		},
		{
			name:    "an exact match in an index of unknown trust is reported without a verdict",
			pkg:     debPkg("tool", "1.0", "amd64"),
			entries: []aptIndexEntry{{"1.0", "amd64", unknownRel, ""}},
			want:    Source{Channel: ChannelUnknown, Name: "Example"},
		},
		{
			name:    "a name only an index of unknown trust lists is not attributed",
			pkg:     debPkg("tool", "0.9", "amd64"),
			entries: []aptIndexEntry{{"1.0", "amd64", unknownRel, ""}},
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

// TestDpkgSourceNameOnlyInOSIndex covers an installed version no index lists
// while only the operating system's indexes list the name. The versions and
// maintainers are copied from the indexes of nginx.org (trixie, mainline),
// Debian 13 (trixie, sid via sources.debian.org), Ubuntu 24.04 (noble and
// noble-updates) and packages.redis.io (noble). The installed side is the
// state of a host whose vendor repository was removed after the install, or
// whose .deb was installed by hand.
func TestDpkgSourceNameOnlyInOSIndex(t *testing.T) {
	debian := &aptRelease{origin: "Debian", label: "Debian", trustKnown: true, osSigned: true}
	ubuntu := &aptRelease{origin: "Ubuntu", label: "Ubuntu", trustKnown: true, osSigned: true}
	e := func(version, arch string, r *aptRelease, maintainer string) aptIndexEntry {
		return aptIndexEntry{version: version, arch: arch, release: r, maintainer: maintainer}
	}
	tests := []struct {
		name     string
		platform string
		pkg      Package
		entries  []aptIndexEntry
		want     Source
	}{
		{
			name:     "an nginx.org build of a name Debian ships is not Debian's",
			platform: "debian",
			pkg:      Package{Name: "nginx", Version: "1.29.8-1~trixie", Arch: "amd64", maintainer: mNginxOrg},
			entries:  []aptIndexEntry{e("1.26.3-3+deb13u10", "amd64", debian, mDebNginx)},
			want:     unknownSource(),
		},
		{
			name:     "a Debian build older than the index is still Debian's",
			platform: "debian",
			pkg:      Package{Name: "apache2", Version: "2.4.65-1~deb13u1", Arch: "amd64", maintainer: mDebApache},
			entries:  []aptIndexEntry{e("2.4.71-1~deb13u1", "amd64", debian, mDebApache)},
			want:     Source{OSProvided: osProvided(true), Channel: ChannelOS},
		},
		{
			name:     "a Debian build without a release mark is Debian's by its maintainer",
			platform: "debian",
			pkg:      Package{Name: "apache2", Version: "2.4.72-1", Arch: "amd64", maintainer: mDebApache},
			entries:  []aptIndexEntry{e("2.4.71-1~deb13u1", "amd64", debian, mDebApache)},
			want:     Source{OSProvided: osProvided(true), Channel: ChannelOS},
		},
		{
			name:     "a Redis build of a name Ubuntu ships is not Ubuntu's",
			platform: "ubuntu",
			pkg:      Package{Name: "redis-server", Version: "6:8.12.2-1rl1~noble1", Arch: "amd64", maintainer: "Redis Ltd. <redis@redis.io>"},
			entries:  []aptIndexEntry{e("5:7.0.15-1ubuntu0.24.04.6", "amd64", ubuntu, "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>")},
			want:     unknownSource(),
		},
		{
			name:     "an Ubuntu build older than the index is still Ubuntu's",
			platform: "ubuntu",
			pkg: Package{Name: "redis-server", Version: "5:7.0.15-1build2", Arch: "amd64",
				maintainer: "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", originalMaintainer: "Chris Lamb <lamby@debian.org>"},
			entries: []aptIndexEntry{e("5:7.0.15-1ubuntu0.24.04.6", "amd64", ubuntu, "")},
			want:    Source{OSProvided: osProvided(true), Channel: ChannelOS},
		},
		{
			name:     "no maintainer and no mark is null",
			platform: "debian",
			pkg:      Package{Name: "nginx", Version: "1.29.8-1~trixie", Arch: "amd64"},
			entries:  []aptIndexEntry{e("1.26.3-3+deb13u10", "amd64", debian, mDebNginx)},
			want:     unknownSource(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkg := tc.pkg
			pkg.Format = DpkgPkgFormat
			assert.Equal(t, tc.want, dpkgSource(&pkg, tc.entries, true, tc.platform))
		})
	}
}

// Maintainers as the real indexes and dpkg status spell them.
const (
	mDebApache = "Debian Apache Maintainers <debian-apache@lists.debian.org>"
	mDebPHP    = "Debian PHP Maintainers <team+pkg-php@tracker.debian.org>"
	mDebPECL   = "Debian PHP PECL Maintainers <team+php-pecl@tracker.debian.org>"
	mDebPG     = "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>"
	mDebNginx  = "Debian Nginx Maintainers <pkg-nginx-maintainers@alioth-lists.debian.net>"
	mDebDKMS   = "Dynamic Kernel Module System Team <dkms@packages.debian.org>"
	mNVIDIA    = "NVIDIA <cudatools@nvidia.com>"
	mDebNVIDIA = "Debian NVIDIA Maintainers <pkg-nvidia-devel@lists.alioth.debian.org>"
	mDebCrowd  = "Cyril Brulebois <cyril@debamax.com>"
	mCrowd     = "Crowdsec Team <debian@crowdsec.net>"
	mNginxOrg  = "NGINX Packaging <nginx-packaging@f5.com>"
	mMondoo    = "Mondoo <hello@mondoo.com>"
	mMariaDB   = "MariaDB Developers <developers@lists.mariadb.org>"
)

// TestDpkgSourceOutdatedVendorBuild covers a package whose installed version no
// index lists any more. The version strings and maintainers are copied from the
// real indexes of Debian 12 and 13 (the release-day build, the stable updates
// and the security archive), packages.sury.org, apt.postgresql.org, NVIDIA's
// CUDA repository, CrowdSec, nginx.org and releases.mondoo.com. A case says
// where its installed version is a state a host could be in rather than one
// observed.
func TestDpkgSourceOutdatedVendorBuild(t *testing.T) {
	debian := &aptRelease{origin: "Debian", label: "Debian", trustKnown: true, osSigned: true}
	security := &aptRelease{origin: "Debian", label: "Debian-Security", trustKnown: true, osSigned: true}
	sury := &aptRelease{origin: "deb.sury.org", trustKnown: true, url: "https://packages.sury.org/apache2"}
	otherSury := &aptRelease{origin: "deb.sury.org", trustKnown: true, url: "https://packages.sury.org/php"}
	pgdg := &aptRelease{origin: "apt.postgresql.org", trustKnown: true}
	cuda := &aptRelease{origin: "NVIDIA", trustKnown: true}
	crowdsec := &aptRelease{origin: "crowdsec", trustKnown: true}
	nginxOrg := &aptRelease{origin: "nginx", trustKnown: true}
	mondoo := &aptRelease{origin: "Mondoo", trustKnown: true}
	unknownRel := &aptRelease{origin: "Example", trustKnown: false}

	e := func(version, arch string, r *aptRelease, maintainer string) aptIndexEntry {
		return aptIndexEntry{version: version, arch: arch, release: r, maintainer: maintainer}
	}
	installed := func(name, version, arch, maintainer string) Package {
		p := debPkg(name, version, arch)
		p.maintainer = maintainer
		return p
	}
	vendor := func(r *aptRelease) Source {
		return Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: r.name(), URL: r.url}
	}
	osOnly := Source{OSProvided: osProvided(true), Channel: ChannelOS}

	// what the Debian 13 indexes list for apache2 and php8.4-cli
	apacheOS := []aptIndexEntry{e("2.4.71-1~deb13u1", "arm64", debian, ""), e("2.4.72-1~deb13u1", "arm64", security, "")}
	phpOS := []aptIndexEntry{e("8.4.27-1~deb13u1", "arm64", debian, ""), e("8.4.28-1~deb13u1", "arm64", security, "")}
	apacheSury := e("2.4.72-1+debsuryorg13.1+1", "arm64", sury, mDebApache)
	cat := func(parts ...[]aptIndexEntry) []aptIndexEntry {
		var out []aptIndexEntry
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	one := func(x aptIndexEntry) []aptIndexEntry { return []aptIndexEntry{x} }

	tests := []struct {
		name     string
		platform string
		pkg      Package
		entries  []aptIndexEntry
		want     Source
	}{
		// the vendor's outdated builds
		{
			name:    "apache2 overtaken by Debian's security update is the vendor's",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury)),
			want:    vendor(sury),
		},
		{
			name:    "php8.4-cli is the vendor's",
			pkg:     installed("php8.4-cli", "8.4.28-3+debsuryorg13.1+1", "arm64", mDebPHP),
			entries: cat(phpOS, one(e("8.4.28-5+debsuryorg13.1+1", "arm64", otherSury, mDebPHP))),
			want:    vendor(otherSury),
		},
		{
			name:    "a name only the vendor lists, installed older than its only build",
			pkg:     installed("mondoo", "14.20.1", "all", mMondoo),
			entries: one(e("14.22.0", "all", mondoo, mMondoo)),
			want:    vendor(mondoo),
		},
		{
			// the installed version is hypothetical; the three vendor builds are
			// CrowdSec's, which write a version three ways
			name:    "several vendor builds with different shapes, one of them matching",
			pkg:     installed("crowdsec", "1.4.0", "amd64", mCrowd),
			entries: cat(one(e("1.4.6-6~deb12u1+b1", "amd64", debian, mDebCrowd)), []aptIndexEntry{e("1.2.0-1", "amd64", crowdsec, mCrowd), e("1.2.1", "amd64", crowdsec, mCrowd), e("1.4.1", "amd64", crowdsec, mCrowd), e("1.7.5-msa1", "amd64", crowdsec, mCrowd)}),
			want:    vendor(crowdsec),
		},
		// the distribution's packages must not become a vendor's
		{
			name:    "a Debian 12 php8.2-imagick left behind on Debian 13 is not sury's",
			pkg:     installed("php8.2-imagick", "3.7.0-4", "amd64", mDebPECL),
			entries: one(e("3.8.1-5+debsuryorg13.1+1", "amd64", otherSury, mDebPECL)),
			want:    unknownSource(),
		},
		{
			name:    "a Debian 12 php8.2-apcu left behind on Debian 13 is not sury's",
			pkg:     installed("php8.2-apcu", "5.1.22+4.0.11-2", "amd64", mDebPECL),
			entries: one(e("5.1.28-5+debsuryorg13.1+1", "amd64", otherSury, mDebPECL)),
			want:    unknownSource(),
		},
		{
			name:    "a Debian 12 libpcre16-3 left behind on Debian 13 is not sury's",
			pkg:     installed("libpcre16-3", "2:8.39-15", "amd64", "Matthew Vernon <matthew@debian.org>"),
			entries: one(e("2:8.45-1+debsuryorg13.1+php+1", "amd64", otherSury, "Perl 5 Compatible Regular Expression Library <pcre3@packages.debian.org>")),
			want:    unknownSource(),
		},
		{
			name:    "a Debian 12 postgresql-15-cron binary rebuild is not PGDG's",
			pkg:     installed("postgresql-15-cron", "1.4.2-2+b1", "amd64", mDebPG),
			entries: []aptIndexEntry{e("1.6.8-1.pgdg13+2", "amd64", pgdg, mDebPG), e("1.6.8-1.pgdg13+3", "amd64", pgdg, mDebPG), e("1.6.8-2.pgdg13+1", "amd64", pgdg, mDebPG)},
			want:    unknownSource(),
		},
		{
			name:    "dkms of Debian 12 with Debian's update listed is not NVIDIA's",
			pkg:     installed("dkms", "3.0.10-8", "all", mDebDKMS),
			entries: []aptIndexEntry{e("3.0.10-8+deb12u1", "all", debian, mDebDKMS), e("3.4.4-1", "all", cuda, mNVIDIA), e("3.4.5-1", "all", cuda, mNVIDIA)},
			want:    unknownSource(),
		},
		{
			// the maintainer is made to agree: only the shape of the stripped
			// update excludes it
			name:    "dkms of Debian 12 is excluded by the update's stripped shape alone",
			pkg:     installed("dkms", "3.0.10-8", "all", mNVIDIA),
			entries: []aptIndexEntry{e("3.0.10-8+deb12u1", "all", debian, mDebDKMS), e("3.4.4-1", "all", cuda, mNVIDIA), e("3.4.5-1", "all", cuda, mNVIDIA)},
			want:    unknownSource(),
		},
		{
			name:    "dkms of Debian 13 with Debian's update listed is not NVIDIA's",
			pkg:     installed("dkms", "3.2.0-1", "all", mDebDKMS),
			entries: []aptIndexEntry{e("3.2.2-1~deb13u1", "all", debian, mDebDKMS), e("3.4.4-1", "all", cuda, mNVIDIA), e("3.4.5-1", "all", cuda, mNVIDIA)},
			want:    unknownSource(),
		},
		{
			// NVIDIA's index lists Debian's maintainers for this package, so the
			// maintainer agrees and the stripped shape of Debian's updates
			// decides
			name: "nvidia-settings of Debian 12 is not NVIDIA's",
			pkg:  installed("nvidia-settings", "525.85.05-1", "amd64", mDebNVIDIA),
			entries: []aptIndexEntry{
				e("525.85.05-3~deb12u1", "amd64", debian, mDebNVIDIA), e("535.247.01-1~deb12u1", "amd64", security, mDebNVIDIA),
				e("545.23.06-1", "amd64", cuda, mDebNVIDIA), e("620.70.10-1", "amd64", cuda, mDebNVIDIA),
			},
			want: unknownSource(),
		},
		{
			name: "crowdsec of Debian 12 is not CrowdSec's: another maintainer",
			pkg:  installed("crowdsec", "1.4.6-4", "amd64", mDebCrowd),
			entries: []aptIndexEntry{
				e("1.4.6-6~deb12u1+b1", "amd64", debian, mDebCrowd),
				e("1.2.0-1", "amd64", crowdsec, mCrowd), e("1.8.3", "amd64", crowdsec, mCrowd),
			},
			want: unknownSource(),
		},
		{
			// the maintainer is made to agree and a vendor build has the plain
			// shape: only Debian's update with its binary rebuild, stripped,
			// excludes it
			name: "crowdsec of Debian 12 is excluded by the stripped update and rebuild alone",
			pkg:  installed("crowdsec", "1.4.6-4", "amd64", mCrowd),
			entries: []aptIndexEntry{
				e("1.4.6-6~deb12u1+b1", "amd64", debian, mDebCrowd),
				e("1.2.0-1", "amd64", crowdsec, mCrowd), e("1.8.3", "amd64", crowdsec, mCrowd),
			},
			want: unknownSource(),
		},
		{
			name:    "a backport whose index is gone is not PGDG's",
			pkg:     installed("postgresql-15-pgsphere", "1.4.2-1~bpo12+1", "amd64", mDebPG),
			entries: []aptIndexEntry{e("1.1.1+2021-11-10-2+b1", "amd64", debian, ""), e("1.5.2-2.pgdg12+1", "amd64", pgdg, mDebPG)},
			want:    unknownSource(),
		},
		{
			// the Debian 13 nginx at its release version, Debian's maintainer
			name: "an outdated Debian nginx at its release version is not nginx.org's",
			pkg:  installed("nginx", "1.26.3-3", "amd64", mDebNginx),
			entries: []aptIndexEntry{
				e("1.26.3-3+deb13u10", "amd64", debian, ""), e("1.26.3-3+deb13u12", "amd64", security, ""),
				e("1.28.0-1~trixie", "amd64", nginxOrg, mNginxOrg), e("1.30.9-1~trixie", "amd64", nginxOrg, mNginxOrg),
			},
			want: unknownSource(),
		},
		{
			// the maintainer is made to agree: the shape differs
			name: "an outdated Debian nginx is excluded by its shape alone",
			pkg:  installed("nginx", "1.26.3-3", "amd64", mNginxOrg),
			entries: []aptIndexEntry{
				e("1.26.3-3+deb13u10", "amd64", debian, ""), e("1.26.3-3+deb13u12", "amd64", security, ""),
				e("1.28.0-1~trixie", "amd64", nginxOrg, mNginxOrg), e("1.30.9-1~trixie", "amd64", nginxOrg, mNginxOrg),
			},
			want: unknownSource(),
		},
		{
			name: "an outdated Debian nginx with the update's mark is not nginx.org's",
			pkg:  installed("nginx", "1.26.3-3+deb13u10", "amd64", mDebNginx),
			entries: []aptIndexEntry{
				e("1.26.3-3+deb13u12", "amd64", security, ""),
				e("1.30.9-1~trixie", "amd64", nginxOrg, mNginxOrg),
			},
			want: unknownSource(),
		},
		{
			name:    "an outdated Debian package only Debian lists stays the operating system's",
			pkg:     installed("apache2", "2.4.65-1~deb13u1", "arm64", mDebApache),
			entries: apacheOS,
			want:    osOnly,
		},
		// the evidence the rule asks for
		{
			name:    "the installed package has no maintainer",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", ""),
			entries: cat(apacheOS, one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "the vendor's stanza has no maintainer",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(e("2.4.72-1+debsuryorg13.1+1", "arm64", sury, ""))),
			want:    unknownSource(),
		},
		{
			name:    "another maintainer than the vendor's",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", "Someone Else <else@example.org>"),
			entries: cat(apacheOS, one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "two vendor releases listing the name are a tie",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury), one(e("2.4.72-1+debsuryorg13.1+1", "arm64", otherSury, mDebApache))),
			want:    unknownSource(),
		},
		{
			name:    "a version newer than the vendor's newest build",
			pkg:     installed("apache2", "2.4.73-1+debsuryorg13.1+1", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "an epoch above the vendor's build is above it",
			pkg:     installed("apache2", "1:2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "the vendor's build for another architecture is not evidence",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(e("2.4.72-1+debsuryorg13.1+1", "amd64", sury, mDebApache))),
			want:    unknownSource(),
		},
		{
			name:    "a release of unknown trust listing the name leaves it unknown",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury), one(e("2.4.72-1", "arm64", unknownRel, mDebApache))),
			want:    unknownSource(),
		},
		{
			name:    "the installed version does not parse",
			pkg:     installed("apache2", "not a version", "arm64", mDebApache),
			entries: cat(apacheOS, one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "an operating system version does not parse",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(one(e("x:2.4.71-1", "arm64", debian, "")), one(apacheSury)),
			want:    unknownSource(),
		},
		{
			name:    "a vendor version does not parse",
			pkg:     installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries: cat(apacheOS, one(e("2.4.72-1+deb sury", "arm64", sury, mDebApache))),
			want:    unknownSource(),
		},
		// versions that carry a distribution's mark
		{
			name:     "a PPA build for Ubuntu carries the distribution's mark, so the rule is inert",
			platform: "ubuntu",
			pkg:      installed("php8.4-cli", "8.4.28-2+ubuntu24.04.1+deb.sury.org+1", "amd64", mDebPHP),
			entries:  one(e("8.4.28-2+ubuntu24.04.1+deb.sury.org+2", "amd64", otherSury, mDebPHP)),
			want:     unknownSource(),
		},
		{
			name:    "a vendor version with a ~debNN mark is never attributed by the rule",
			pkg:     installed("mariadb-server", "1:11.4.13+maria~deb12", "amd64", mMariaDB),
			entries: one(e("1:11.4.14+maria~deb12", "amd64", &aptRelease{origin: "MariaDB", trustKnown: true}, mMariaDB)),
			want:    unknownSource(),
		},
		// platforms the distribution-revision check does not cover
		{
			name:     "raspbian",
			platform: "raspbian",
			pkg:      installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries:  cat(apacheOS, one(apacheSury)),
			want:     unknownSource(),
		},
		{
			name:     "kali",
			platform: "kali",
			pkg:      installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries:  cat(apacheOS, one(apacheSury)),
			want:     unknownSource(),
		},
		{
			name:     "linuxmint",
			platform: "linuxmint",
			pkg:      installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries:  cat(apacheOS, one(apacheSury)),
			want:     unknownSource(),
		},
		{
			name:     "an unknown (empty) platform accepts either distribution's marks",
			platform: "",
			pkg:      installed("apache2", "2.4.71-1+debsuryorg13.1+2", "arm64", mDebApache),
			entries:  cat(apacheOS, one(apacheSury)),
			want:     vendor(sury),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkg := tc.pkg
			platform := tc.platform
			if platform == "" && tc.name != "an unknown (empty) platform accepts either distribution's marks" {
				platform = "debian"
			}
			assert.Equal(t, tc.want, dpkgSource(&pkg, tc.entries, true, platform))
		})
	}

	t.Run("a package no index lists stays direct", func(t *testing.T) {
		pkg := installed("mondoo", "14.20.1", "all", mMondoo)
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, dpkgSource(&pkg, nil, true, "debian"))
	})
}

func TestDebVersionShape(t *testing.T) {
	for in, want := range map[string]string{
		"2.4.71-1+debsuryorg13.1+2":     "#-#+debsuryorg#+#",
		"2.4.72-1~deb13u1":              "#-#~deb#u#",
		"1:2.4.72-1~deb13u1":            "#-#~deb#u#",
		"1.30.9-1~trixie":               "#-#~trixie",
		"1.4.6-6~deb12u1+b1":            "#-#~deb#u#+b#",
		"14.22.0":                       "#",
		"2:8.45-1+debsuryorg13.1+php+1": "#-#+debsuryorg#+php+#",
		"2.2.4-1":                       "#-#",
		"2025.01-1":                     "#-#",
		"2026.09.2-1":                   "#-#",
	} {
		assert.Equal(t, want, debVersionShape(in), in)
	}
	for in, want := range map[string]string{
		"3.0.10-8+deb12u1":   "3.0.10-8",
		"1.4.6-6~deb12u1+b1": "1.4.6-6",
		"1.4.2-2+b1":         "1.4.2-2",
		"1.4.2-1~bpo12+1":    "1.4.2-1",
		"1.1.1f-1ubuntu2":    "1.1.1f-1",
		"1.30.9-1~trixie":    "1.30.9-1~trixie",
	} {
		assert.Equal(t, want, stripDistributionSuffix(in), in)
	}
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

// TestAptIndexReadsMaintainerOnlyForVendorReleases checks both readers: the
// Maintainer of a stanza is kept for an installed name of a release the
// operating system did not sign, and only there.
func TestAptIndexReadsMaintainerOnlyForVendorReleases(t *testing.T) {
	fs := debianSourcesFS(t)
	keys, known := readDpkgOSKeys(newLocalSourceFiles(fs), "debian", map[string]string{"debian-archive-keyring": "all"})
	installed := map[string]struct{}{"nginx": {}, "libc6": {}}
	check := func(t *testing.T, idx aptIndexes) {
		t.Helper()
		require.NotEmpty(t, idx.byName["nginx"])
		for _, e := range idx.byName["nginx"] {
			assert.Equal(t, "NGINX Packaging <nginx-packaging@f5.com>", e.maintainer)
		}
		require.NotEmpty(t, idx.byName["libc6"])
		for _, e := range idx.byName["libc6"] {
			assert.Empty(t, e.maintainer, "the operating system's stanzas keep no maintainer")
		}
	}
	t.Run("files", func(t *testing.T) {
		check(t, newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs))).read(installed))
	})
	t.Run("filtered on the host", func(t *testing.T) {
		out := "#/var/lib/apt/lists/nginx.org_packages_debian_dists_bookworm_nginx_binary-arm64_Packages\n" +
			"Package: nginx\nVersion: 1.30.5-1~bookworm\nArchitecture: arm64\nMaintainer: NGINX Packaging <nginx-packaging@f5.com>\n" +
			"#/var/lib/apt/lists/deb.debian.org_debian-security_dists_bookworm-security_main_binary-arm64_Packages\n" +
			"Package: libc6\nVersion: 2.36-9+deb12u7\nArchitecture: arm64\nMaintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>\n"
		l := newTestAptLists(fs, keys, known, readAptSources(newLocalSourceFiles(fs)))
		idx, err := l.parseRemote(strings.NewReader(out), installed)
		require.NoError(t, err)
		check(t, idx)
	})
}

// TestAptIndexFieldsBeforePackage checks that a stanza whose first field is not
// Package: gives its earlier fields to no name, in both readers: they must not
// land on the previous package. The remote program is tested in a container
// with mawk, gawk and busybox awk; here its output for such a stanza is what
// parseRemote reads.
func TestAptIndexFieldsBeforePackage(t *testing.T) {
	const stanzas = "Package: first-pkg\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: First <first@example.org>\n\n" +
		"Maintainer: Second <second@example.org>\nVersion: 2.0-1\nArchitecture: amd64\nPackage: second-pkg\n\n"
	installed := map[string]struct{}{"first-pkg": {}, "second-pkg": {}}
	rel := &aptRelease{origin: "Example", trustKnown: true}
	check := func(t *testing.T, byName map[string][]aptIndexEntry) {
		t.Helper()
		require.Len(t, byName["first-pkg"], 1)
		assert.Equal(t, aptIndexEntry{version: "1.0-1", arch: "amd64", release: rel, maintainer: "First <first@example.org>"}, byName["first-pkg"][0])
		require.Len(t, byName["second-pkg"], 1)
		assert.Empty(t, byName["second-pkg"][0].maintainer, "no foreign maintainer")
		assert.Empty(t, byName["second-pkg"][0].version, "no version from before Package:")
	}
	t.Run("files", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/idx", []byte(stanzas), 0o644))
		out := map[string][]aptIndexEntry{}
		require.NoError(t, readAptPackagesIndex(fs, "/idx", "", installed, rel, out))
		check(t, out)
	})
	t.Run("remote", func(t *testing.T) {
		fs := debianSourcesFS(t)
		l := newTestAptLists(fs, nil, false, aptSources{})
		// what the program prints for the two stanzas: nothing of the second
		// one before its Package: line (checked in a container below)
		out := "#/var/lib/apt/lists/nginx.org_packages_debian_dists_bookworm_nginx_binary-arm64_Packages\n" +
			"Package: first-pkg\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: First <first@example.org>\n" +
			"Package: second-pkg\n"
		idx, err := l.parseRemote(strings.NewReader(out), installed)
		require.NoError(t, err)
		for _, es := range idx.byName {
			for i := range es {
				es[i].release = rel
			}
		}
		check(t, idx.byName)
	})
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
