// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func readRegistriesFixture(t *testing.T, name string) registriesConf {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "containers-registries", name))
	require.NoError(t, err)
	c, err := parseRegistriesConf(string(b))
	require.NoError(t, err)
	return c
}

// Fedora's containers-common 0.69.2 ships its settings as vendor drop-ins
// under /usr/share/containers/registries.conf.d, with a registries.conf that
// holds only comments.
func TestRegistriesConfFedora(t *testing.T) {
	conf := registriesConf{}
	for _, name := range []string{"fedora/registries.conf", "fedora/00-vendor.conf", "fedora/000-shortnames.conf"} {
		mergeRegistriesConf(&conf, readRegistriesFixture(t, name))
	}
	require.NotNil(t, conf.UnqualifiedSearchRegistries)
	assert.Equal(t, []string{"registry.fedoraproject.org", "registry.access.redhat.com", "docker.io"}, *conf.UnqualifiedSearchRegistries)
	assert.Equal(t, "enforcing", conf.ShortNameMode)
	assert.Equal(t, "registry.fedoraproject.org/fedora", conf.Aliases["fedora"])
	assert.Greater(t, len(conf.Aliases), 100)
	assert.Empty(t, conf.Registries)
}

// A later file replaces the settings it sets, replaces the registry with the
// same prefix, adds new ones, and removes an alias set to "".
func TestMergeRegistriesConf(t *testing.T) {
	conf := registriesConf{}
	mergeRegistriesConf(&conf, readRegistriesFixture(t, "fedora/00-vendor.conf"))
	mergeRegistriesConf(&conf, readRegistriesFixture(t, "fedora/000-shortnames.conf"))
	mergeRegistriesConf(&conf, readRegistriesFixture(t, "mirrors.conf"))

	assert.Equal(t, "disabled", conf.ShortNameMode)
	require.NotNil(t, conf.UnqualifiedSearchRegistries, "a file that does not set it keeps the earlier list")
	assert.Len(t, *conf.UnqualifiedSearchRegistries, 3)
	_, ok := conf.Aliases["fedora"]
	assert.False(t, ok, "an empty alias removes it")
	assert.Equal(t, "quay.io/example/busybox", conf.Aliases["busybox"])

	require.Len(t, conf.Registries, 3)
	// by prefix
	assert.Equal(t, "*.untrusted.example", conf.Registries[0].Prefix)
	assert.True(t, conf.Registries[0].Blocked)
	assert.Equal(t, "", conf.Registries[0].Location)

	docker := conf.Registries[1]
	assert.Equal(t, "docker.io", docker.Prefix)
	require.Len(t, docker.Mirrors, 2)
	assert.Equal(t, "mirror.example.com/dockerhub", docker.Mirrors[0].Location, "a trailing slash is trimmed")
	assert.Equal(t, "digest-only", docker.Mirrors[0].PullFromMirror)
	assert.True(t, docker.Mirrors[1].Insecure)

	local := conf.Registries[2]
	assert.Equal(t, "registry.example.local:5000", local.Prefix, "the prefix defaults to the location")
	assert.True(t, local.Insecure)

	// a later drop-in replaces the docker.io entry as a whole
	mergeRegistriesConf(&conf, registriesConf{Registries: []registryConf{{Prefix: "docker.io", Location: "docker.io", Blocked: true}}})
	require.Len(t, conf.Registries, 3)
	assert.True(t, conf.Registries[1].Blocked)
	assert.Empty(t, conf.Registries[1].Mirrors)

	// an empty list set later clears the search registries
	empty := []string{}
	mergeRegistriesConf(&conf, registriesConf{UnqualifiedSearchRegistries: &empty})
	assert.Empty(t, *conf.UnqualifiedSearchRegistries)
}

// The version 1 format, as in containers-registries.conf(5)
func TestParseRegistriesConfV1(t *testing.T) {
	conf := readRegistriesFixture(t, "v1.conf")
	require.NotNil(t, conf.UnqualifiedSearchRegistries)
	assert.Equal(t, []string{"registry1.com", "registry2.com"}, *conf.UnqualifiedSearchRegistries)

	merged := registriesConf{}
	mergeRegistriesConf(&merged, conf)
	require.Len(t, merged.Registries, 2)
	assert.Equal(t, "registry.untrusted.com", merged.Registries[0].Prefix)
	assert.True(t, merged.Registries[0].Blocked)
	assert.False(t, merged.Registries[0].Insecure)
	assert.Equal(t, "registry3.com", merged.Registries[1].Prefix)
	assert.True(t, merged.Registries[1].Insecure, "listed as insecure")
	assert.True(t, merged.Registries[1].Blocked, "and as blocked")
}

func TestParseRegistriesConfErrors(t *testing.T) {
	_, err := parseRegistriesConf("unqualified-search-registries = [\"docker.io\"]\n[registries.search]\nregistries = [\"quay.io\"]\n")
	assert.Error(t, err, "version 1 and 2 settings in one file")
	_, err = parseRegistriesConf("[[registry]\nlocation = ")
	assert.Error(t, err)

	conf, err := parseRegistriesConf("")
	require.NoError(t, err)
	assert.Nil(t, conf.UnqualifiedSearchRegistries, "an empty file sets nothing")
}

func TestIsRegistriesConfDFileName(t *testing.T) {
	assert.True(t, isRegistriesConfDFileName("crio.conf"))
	assert.True(t, isRegistriesConfDFileName(".hidden.conf"), "the containers tools read hidden drop-ins")
	assert.False(t, isRegistriesConfDFileName("crio.conf.rpmsave"))

	// in byte order: "." sorts before digits, and "-" before "0"
	assert.Equal(t, []string{
		"/etc/containers/registries.conf.d/.local.conf",
		"/usr/share/containers/registries.conf.d/00-vendor.conf",
		"/usr/share/containers/registries.conf.d/000-shortnames.conf",
		"/etc/containers/registries.conf.d/crio.conf",
	}, selectConfDFilesWith(containersRegistriesDropInDirs, [][]string{
		nil,
		{"crio.conf", ".local.conf", "00-vendor.conf.bak"},
		nil,
		{"00-vendor.conf", "000-shortnames.conf", "crio.conf"},
	}, isRegistriesConfDFileName), "an /etc drop-in hides the vendor file of the same name")
}

// The drop-in the CRI-O package installs on Ubuntu sets only the search list
func TestRegistriesConfCrio(t *testing.T) {
	conf := readRegistriesFixture(t, "crio.conf")
	require.NotNil(t, conf.UnqualifiedSearchRegistries)
	assert.Equal(t, []string{"docker.io"}, *conf.UnqualifiedSearchRegistries)
	assert.Equal(t, "", conf.ShortNameMode)
	assert.Empty(t, conf.Registries)
}

// Synthetic: each rule containers/image applies to a file before merging it.
// The error texts are those of containers/image, so they match what podman
// and CRI-O print.
func TestParseRegistriesConfRefused(t *testing.T) {
	cases := []struct {
		name, conf, err string
	}{
		{
			name: "mirror-by-digest-only with pull-from-mirror",
			conf: "[[registry]]\nprefix = \"docker.io\"\nlocation = \"docker.io\"\nmirror-by-digest-only = true\n[[registry.mirror]]\nlocation = \"mirror.example.com\"\npull-from-mirror = \"digest-only\"\n",
			err:  `cannot set mirror usage mirror-by-digest-only for the registry ("docker.io") and pull-from-mirror for per-mirror ("mirror.example.com") at the same time`,
		},
		{
			name: "unknown pull-from-mirror value",
			conf: "[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"mirror.example.com\"\npull-from-mirror = \"digests\"\n",
			err:  `unsupported pull-from-mirror value "digests" for mirror "mirror.example.com"`,
		},
		{
			name: "pull-from-mirror on the registry",
			conf: "[[registry]]\nlocation = \"docker.io\"\npull-from-mirror = \"all\"\n",
			err:  `pull-from-mirror must not be set for a non-mirror registry "docker.io"`,
		},
		{
			name: "mirror without a location",
			conf: "[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\ninsecure = true\n",
			err:  "invalid condition: mirror location is unset",
		},
		{
			name: "neither prefix nor location",
			conf: "[[registry]]\ninsecure = true\n",
			err:  "invalid condition: both location and prefix are unset",
		},
		{
			name: "prefix without location that is not a wildcard",
			conf: "[[registry]]\nprefix = \"example.com/team\"\nblocked = true\n",
			err:  "invalid condition: location is unset and prefix is not in the format: *.example.com",
		},
		{
			name: "URI scheme in the location",
			conf: "[[registry]]\nlocation = \"https://registry.example.com\"\n",
			err:  "invalid location 'https://registry.example.com': URI schemes are not supported",
		},
		{
			name: "URI scheme in a mirror",
			conf: "[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"http://mirror.example.com\"\n",
			err:  "invalid location 'http://mirror.example.com': URI schemes are not supported",
		},
		{
			name: "URI scheme in a version 1 list",
			conf: "[registries.insecure]\nregistries = [\"http://registry.example.com\"]\n",
			err:  "invalid location 'http://registry.example.com': URI schemes are not supported",
		},
		{
			name: "same location with different insecure settings",
			conf: "[[registry]]\nprefix = \"example.com/a\"\nlocation = \"registry.example.com\"\n[[registry]]\nprefix = \"example.com/b\"\nlocation = \"registry.example.com\"\ninsecure = true\n",
			err:  "registry 'registry.example.com' is defined multiple times with conflicting 'insecure' setting",
		},
		{
			name: "same location with different blocked settings",
			conf: "[[registry]]\nprefix = \"example.com/a\"\nlocation = \"registry.example.com\"\n[[registry]]\nprefix = \"example.com/b\"\nlocation = \"registry.example.com\"\nblocked = true\n",
			err:  "registry 'registry.example.com' is defined multiple times with conflicting 'blocked' setting",
		},
		{
			name: "search registry that is not a host",
			conf: "unqualified-search-registries = [\"quay.io/team\"]\n",
			err:  `Invalid unqualified-search-registries entry "quay.io/team"`,
		},
		{
			name: "unknown short-name mode",
			conf: "short-name-mode = \"strict\"\n",
			err:  `invalid short-name mode: "strict"`,
		},
		{
			name: "wildcard prefix with a path",
			conf: "[[registry]]\nprefix = \"*.example.com/team\"\nblocked = true\n",
			err:  `Wildcarded prefix should be in the format: *.example.com. Current prefix "*.example.com/team" is incorrectly formatted`,
		},
		{
			name: "every malformed alias is reported",
			conf: "[aliases]\n\"quay.io/busybox\" = \"quay.io/example/busybox\"\n\"alpine\" = \"alpine:3.20\"\n\"ubi\" = \"ubi9\"\n\"Fedora\" = \"registry.fedoraproject.org/fedora\"\n",
			err: "validating short-name aliases: cannot parse short name: \"Fedora\": repository name must be lowercase\n" +
				"invalid alias \"alpine:3.20\": must not contain tag\n" +
				"invalid short name \"quay.io/busybox\": must not contain registry\n" +
				"invalid alias \"ubi9\": must contain registry and repository",
		},
		{
			name: "alias with a digest",
			conf: "[aliases]\n\"busybox\" = \"quay.io/example/busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
			err:  `validating short-name aliases: invalid alias "quay.io/example/busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": must not contain digest`,
		},
		{
			name: "short name with a tag",
			conf: "[aliases]\n\"busybox:latest\" = \"quay.io/example/busybox\"\n",
			err:  `validating short-name aliases: invalid short name "busybox:latest": must not contain tag`,
		},
		{
			name: "version 1 and 2 in one file",
			conf: "short-name-mode = \"enforcing\"\n[registries.search]\nregistries = [\"quay.io\"]\n",
			err:  "mixing registries.conf version 1 and 2 settings is not supported",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseRegistriesConf(tc.conf)
			require.Error(t, err)
			assert.Equal(t, tc.err, err.Error())
		})
	}
}

// Synthetic: configurations the tools load, next to the refused ones above.
func TestParseRegistriesConfAccepted(t *testing.T) {
	// pull-from-mirror without mirror-by-digest-only, a wildcard prefix
	// without a location, and the same location for two prefixes with the
	// same settings
	conf, err := parseRegistriesConf(`unqualified-search-registries = ["registry.example.com:5000/", "localhost"]
short-name-mode = "enforcing"

[[registry]]
prefix = "docker.io"
location = "docker.io"
[[registry.mirror]]
location = "mirror.example.com"
pull-from-mirror = "tag-only"

[[registry]]
prefix = "*.example.org"
blocked = true

[[registry]]
prefix = "example.com/a"
location = "registry.example.com"
insecure = true
[[registry]]
prefix = "example.com/b"
location = "registry.example.com"
insecure = true

[[registry]]
prefix = "example.com/a"
location = "other.example.com"

[aliases]
"team/tool" = "localhost:5000/team/tool"
"reset" = ""
`)
	require.NoError(t, err)
	assert.Equal(t, []string{"registry.example.com:5000", "localhost"}, *conf.UnqualifiedSearchRegistries, "a trailing slash is trimmed")
	require.Len(t, conf.Registries, 4)
	assert.Equal(t, "example.com/a", conf.Registries[2].Prefix)
	assert.Equal(t, "registry.example.com", conf.Registries[2].Location, "the first entry for a prefix wins")
}

// Synthetic: a drop-in in the version 1 format is refused, while
// registries.conf itself may still use it.
func TestParseRegistriesDropInV1(t *testing.T) {
	v1 := "[registries.search]\nregistries = [\"quay.io\"]\n"
	_, err := parseRegistriesDropIn(v1, false)
	require.NoError(t, err)
	_, err = parseRegistriesDropIn(v1, true)
	require.Error(t, err)
	assert.Equal(t, "registry must be in v2 format but is in v1", err.Error())
}

// Synthetic: the aliases cache is checked like the configuration's aliases.
func TestParseShortNameAliasesCache(t *testing.T) {
	aliases, err := parseShortNameAliasesCache("[aliases]\n\"busybox\" = \"docker.io/library/busybox\"\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"busybox": "docker.io/library/busybox"}, aliases)

	_, err = parseShortNameAliasesCache("[aliases]\n\"busybox\" = \"busybox\"\n")
	require.Error(t, err)
	assert.Equal(t, `validating short-name aliases: invalid alias "busybox": must contain registry and repository`, err.Error())
}

// Synthetic: the drop-in from the issue makes every field an error that names
// the file and the rule, classified as malformed data.
func TestContainersRegistriesRefusedDropIn(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/containers/registries.conf", []byte("unqualified-search-registries = [\"docker.io\"]\n"))
	writeMemFSFile(t, mockFS, "/etc/containers/registries.conf.d/50-test.conf", []byte(`[[registry]]
prefix = "docker.io"
location = "docker.io"
mirror-by-digest-only = true

[[registry.mirror]]
location = "mirror.example.com"
pull-from-mirror = "digest-only"
`))
	r := &mqlContainersRegistries{MqlRuntime: memFSRuntime(t, mockFS)}

	_, err := r.list()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
	assert.Contains(t, err.Error(), `loading registries configuration "/etc/containers/registries.conf.d/50-test.conf": cannot set mirror usage mirror-by-digest-only`)

	_, err = r.unqualifiedSearchRegistries()
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))

	// the same registry without the conflict loads
	writeMemFSFile(t, mockFS, "/etc/containers/registries.conf.d/50-test.conf", []byte("[[registry]]\nlocation = \"docker.io\"\nmirror-by-digest-only = true\n[[registry.mirror]]\nlocation = \"mirror.example.com\"\n"))
	r = &mqlContainersRegistries{MqlRuntime: memFSRuntime(t, mockFS)}
	list, err := r.list()
	require.NoError(t, err)
	assert.Len(t, list, 1)
}

func TestShortNameAliasesCachePath(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		// Measured: quay.io/podman/stable (Fedora 45, Podman 6.2.1), root, 2026-12-04.
		// A root `podman pull` with a short name recorded its alias in this file.
		{"root", "0\n\n\n/root\n", "/var/cache/containers/short-name-aliases.conf"},
		// Synthetic: root with XDG_CACHE_HOME set still uses /var/cache.
		{"root with XDG_CACHE_HOME", "0\n\n/root/.xdg\n/root\n", "/var/cache/containers/short-name-aliases.conf"},
		// Measured: the same container over SSH as the podman user (uid 1000),
		// whose rootless `podman pull` recorded its alias in this file.
		{"user", "1000\n\n\n/home/podman\n", "/home/podman/.cache/containers/short-name-aliases.conf"},
		// Synthetic: XDG_CACHE_HOME wins over HOME.
		{"user with XDG_CACHE_HOME", "1000\n\n/tmp/xdg\n/home/scanner\n", "/tmp/xdg/containers/short-name-aliases.conf"},
		// Synthetic: inside Podman's user namespace euid is 0, the recorded uid decides.
		{"rootless user namespace", "0\n1000\n\n/home/scanner\n", "/home/scanner/.cache/containers/short-name-aliases.conf"},
		// Synthetic: a user without HOME or XDG_CACHE_HOME has no cache.
		{"user without home", "1000\n\n\n\n", ""},
		// Synthetic: output that does not parse falls back to root's cache.
		{"garbage", "uid=1000\n", "/var/cache/containers/short-name-aliases.conf"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, shortNameAliasesCachePath(tc.out))
		})
	}
}

// aliasesCacheFS is a host where root pulled with a short name, so the
// aliases cache exists, and the configuration sets aliases of its own.
func aliasesCacheFS(t *testing.T) afero.Fs {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/containers/registries.conf", []byte(`unqualified-search-registries = ["registry.suse.com", "docker.io"]
short-name-mode = "enforcing"

[[registry]]
location = "registry.example.com"
insecure = true

[aliases]
"fedora" = "registry.fedoraproject.org/fedora"
`))
	writeMemFSFile(t, mockFS, containersShortNameAliasesCache, []byte("[aliases]\n\"alpine\" = \"docker.io/library/alpine\"\n"))
	return mockFS
}

// Synthetic: the cache directory is 0700 root, as a root `podman pull`
// leaves it, and a non-root scan may not even stat the file in it. Every
// field but aliases resolves; aliases is Forbidden with structured errors and
// null without.
func TestContainersRegistriesAliasesCacheRefused(t *testing.T) {
	denied := func(t *testing.T) *mqlContainersRegistries {
		fsys := &bootDirDeniedFs{Fs: aliasesCacheFS(t), dirs: []string{"/var/cache/containers"}}
		return &mqlContainersRegistries{MqlRuntime: memFSRuntime(t, fsys)}
	}
	checkOtherFields := func(t *testing.T, r *mqlContainersRegistries) {
		list, err := r.list()
		require.NoError(t, err)
		assert.Len(t, list, 1)
		mode, err := r.shortNameMode()
		require.NoError(t, err)
		assert.Equal(t, "enforcing", mode)
		search, err := r.unqualifiedSearchRegistries()
		require.NoError(t, err)
		assert.Equal(t, []any{"registry.suse.com", "docker.io"}, search)
		files, err := r.files()
		require.NoError(t, err)
		require.Len(t, files, 1, "the unread cache is not listed as applied")
		assert.Equal(t, "/etc/containers/registries.conf", files[0].(*mqlFile).Path.Data)
	}

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		r := denied(t)
		checkOtherFields(t, r)
		_, err := r.aliases()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.Contains(t, err.Error(), containersShortNameAliasesCache)
	})

	t.Run("legacy", func(t *testing.T) {
		withStructuredErrors(t, false)
		r := denied(t)
		checkOtherFields(t, r)
		aliases, err := r.aliases()
		require.NoError(t, err)
		assert.Nil(t, aliases)
		assert.True(t, r.Aliases.IsNull(), "unknown aliases are null, not empty")
	})

	t.Run("readable cache", func(t *testing.T) {
		withStructuredErrors(t, true)
		r := &mqlContainersRegistries{MqlRuntime: memFSRuntime(t, aliasesCacheFS(t))}
		aliases, err := r.aliases()
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"fedora": "registry.fedoraproject.org/fedora",
			"alpine": "docker.io/library/alpine",
		}, aliases)
		files, err := r.files()
		require.NoError(t, err)
		require.Len(t, files, 2)
		assert.Equal(t, containersShortNameAliasesCache, files[1].(*mqlFile).Path.Data)
	})

	t.Run("no cache", func(t *testing.T) {
		withStructuredErrors(t, true)
		fsys := aliasesCacheFS(t)
		require.NoError(t, fsys.Remove(containersShortNameAliasesCache))
		r := &mqlContainersRegistries{MqlRuntime: memFSRuntime(t, fsys)}
		aliases, err := r.aliases()
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"fedora": "registry.fedoraproject.org/fedora"}, aliases)
		files, err := r.files()
		require.NoError(t, err)
		assert.Len(t, files, 1)
	})
}
