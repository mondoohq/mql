// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"regexp"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/cassandraconf"
)

func TestCassandraVersionCommands(t *testing.T) {
	// The Debian and RPM packages install the launch script as
	// /usr/sbin/cassandra (Debian 9 to 13 with Cassandra 3.11.19 to 5.0.9,
	// RHEL 9 with 5.0.9), which is not on a non-root user's PATH
	// (/usr/local/bin:/usr/bin:/bin:/usr/games on Debian), so it is probed
	// by absolute path. The tarball layout keeps the launch script next to the conf
	// directory: /opt/cassandra/conf and /opt/cassandra/bin/cassandra
	// (Apache Cassandra 4.1.12 unpacked under /opt on RHEL 7, which puts
	// nothing on PATH). Package layouts install `cassandra` on PATH, so
	// /etc/cassandra yields no sibling binary.
	assert.Equal(t, []string{
		"/usr/sbin/cassandra",
		"/usr/bin/cassandra",
		"/opt/cassandra/bin/cassandra",
		"/usr/local/cassandra/bin/cassandra",
	}, cassandraBinaries([]string{
		"/etc/cassandra",
		"/etc/cassandra/conf",
		"/opt/cassandra/conf",
		"/usr/local/cassandra/conf",
		"/opt/homebrew/etc/cassandra",
	}))
}

// A Cassandra 5.0 node on Debian 12 with /etc/cassandra at 0750
// root:cassandra. As non-root, v13 reported no file and then the defaults:
// authenticator AllowAllAuthenticator, authenticationEnabled false and
// localJmx true, on a node running PasswordAuthenticator with remote JMX.
func cassandraDeniedRuntime(t *testing.T) *plugin.Runtime {
	return newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
		"/etc/cassandra":                             dirEntry("/etc/cassandra"),
		"/etc/cassandra/cassandra.yaml":              fileEntry("/etc/cassandra/cassandra.yaml", "authenticator: PasswordAuthenticator\n"),
		"/etc/cassandra/cassandra-env.sh":            fileEntry("/etc/cassandra/cassandra-env.sh", "LOCAL_JMX=no\n"),
		"/etc/cassandra/cassandra-rackdc.properties": fileEntry("/etc/cassandra/cassandra-rackdc.properties", "dc=dc1\n"),
	}}, "/etc/cassandra")
}

func TestCassandraRefusedDirReportsNullWithoutStructuredErrors(t *testing.T) {
	withStructuredErrors(t, false)
	runtime := cassandraDeniedRuntime(t)

	raw, err := CreateResource(runtime, "cassandra.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlCassandraConf)
	file := conf.GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data, "v13 reported no file, and still does")
	for name, v := range map[string]*plugin.TValue[string]{"authenticator": conf.GetAuthenticator(), "clientEncryptionProtocol": conf.GetClientEncryptionProtocol()} {
		require.NoError(t, v.Error, name)
		assert.True(t, v.IsNull(), "%s must be null, not a default: %q", name, v.Data)
	}
	enabled := conf.GetAuthenticationEnabled()
	assert.True(t, enabled.IsNull(), "authenticationEnabled must be null, not false")

	rawEnv, err := CreateResource(runtime, "cassandra.env", nil)
	require.NoError(t, err)
	env := rawEnv.(*mqlCassandraEnv)
	require.NoError(t, env.GetLocalJmx().Error)
	assert.True(t, env.GetLocalJmx().IsNull(), "localJmx must be null, not true")

	rawRackdc, err := CreateResource(runtime, "cassandra.rackdc", nil)
	require.NoError(t, err)
	assert.True(t, rawRackdc.(*mqlCassandraRackdc).GetDc().IsNull())
}

func TestCassandraRefusedDirIsForbiddenWithStructuredErrors(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := cassandraDeniedRuntime(t)

	// The resource itself is created: failing in id() would turn the
	// refusal into an unclassified RPC error.
	raw, err := CreateResource(runtime, "cassandra.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlCassandraConf)
	assert.True(t, errors.Is(conf.GetFile().Error, llx.ErrForbidden), "file: %v", conf.GetFile().Error)
	assert.True(t, errors.Is(conf.GetAuthenticator().Error, llx.ErrForbidden))

	rawEnv, err := CreateResource(runtime, "cassandra.env", nil)
	require.NoError(t, err)
	assert.True(t, errors.Is(rawEnv.(*mqlCassandraEnv).GetLocalJmx().Error, llx.ErrForbidden))
}

// An explicit path inside a refused directory is the same refusal.
func TestCassandraRefusedExplicitPath(t *testing.T) {
	withStructuredErrors(t, false)
	runtime := cassandraDeniedRuntime(t)
	raw, err := NewResource(runtime, "cassandra.conf", map[string]*llx.RawData{"path": llx.StringData("/etc/cassandra/cassandra.yaml")})
	require.NoError(t, err)
	authenticator := raw.(*mqlCassandraConf).GetAuthenticator()
	require.NoError(t, authenticator.Error)
	assert.True(t, authenticator.IsNull())

	withStructuredErrors(t, true)
	runtime = cassandraDeniedRuntime(t)
	raw, err = NewResource(runtime, "cassandra.conf", map[string]*llx.RawData{"path": llx.StringData("/etc/cassandra/cassandra.yaml")})
	require.NoError(t, err)
	assert.True(t, errors.Is(raw.(*mqlCassandraConf).GetAuthenticator().Error, llx.ErrForbidden))
}

// Cassandra not installed at all still reads as absent, not refused.
func TestCassandraAbsentIsNotARefusal(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}})
	raw, err := CreateResource(runtime, "cassandra.conf", nil)
	require.NoError(t, err)
	file := raw.(*mqlCassandraConf).GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data)
}

// Without Cassandra the setting fields are null, like file, rather than the
// server's defaults read as if from a file.
//
// Measured: Ubuntu 24.04 with no Cassandra installed, 2026-11-03. A live
// scan returned null for every field queried here, with and without
// StructuredErrors.
func TestCassandraAbsentReportsNullFields(t *testing.T) {
	for _, structured := range []bool{false, true} {
		withStructuredErrors(t, structured)
		runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}})

		raw, err := CreateResource(runtime, "cassandra.conf", nil)
		require.NoError(t, err)
		conf := raw.(*mqlCassandraConf)
		for name, v := range map[string]*plugin.TValue[string]{"authenticator": conf.GetAuthenticator(), "authorizer": conf.GetAuthorizer()} {
			require.NoError(t, v.Error, name)
			assert.True(t, v.IsNull(), "%s must be null, not a default: %q", name, v.Data)
		}
		require.NoError(t, conf.GetClientEncryptionEnabled().Error)
		assert.True(t, conf.GetClientEncryptionEnabled().IsNull(), "clientEncryptionEnabled must be null, not false")
		assert.True(t, conf.GetParams().IsNull(), "params must be null, not {}")

		rawEnv, err := CreateResource(runtime, "cassandra.env", nil)
		require.NoError(t, err)
		require.NoError(t, rawEnv.(*mqlCassandraEnv).GetLocalJmx().Error)
		assert.True(t, rawEnv.(*mqlCassandraEnv).GetLocalJmx().IsNull(), "localJmx must be null, not true")

		rawRackdc, err := CreateResource(runtime, "cassandra.rackdc", nil)
		require.NoError(t, err)
		assert.True(t, rawRackdc.(*mqlCassandraRackdc).GetPreferLocal().IsNull())
	}
}

// An explicit path that does not exist is a missing file, not a server on
// its defaults.
//
// Measured: Ubuntu 24.04, 2026-11-03. A live scan of
// cassandra.conf("/etc/does-not-exist.yaml") returned null params and
// authenticator, and with StructuredErrors the error
// "/etc/does-not-exist.yaml does not exist" on both.
func TestCassandraMissingExplicitPath(t *testing.T) {
	newConf := func(t *testing.T) *mqlCassandraConf {
		runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}})
		raw, err := NewResource(runtime, "cassandra.conf", map[string]*llx.RawData{"path": llx.StringData("/etc/does-not-exist.yaml")})
		require.NoError(t, err)
		return raw.(*mqlCassandraConf)
	}

	withStructuredErrors(t, false)
	conf := newConf(t)
	require.NoError(t, conf.GetAuthenticator().Error)
	assert.True(t, conf.GetAuthenticator().IsNull())
	assert.True(t, conf.GetParams().IsNull())

	withStructuredErrors(t, true)
	conf = newConf(t)
	assert.True(t, errors.Is(conf.GetParams().Error, llx.ErrNotFound), "params: %v", conf.GetParams().Error)
	assert.True(t, errors.Is(conf.GetAuthenticator().Error, llx.ErrNotFound), "authenticator: %v", conf.GetAuthenticator().Error)
}

// A file that exists but is empty is a server on its defaults.
//
// Synthetic: an empty cassandra.yaml; no target showed this.
func TestCassandraEmptyFileReportsDefaults(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
		"/etc/cassandra/cassandra.yaml": fileEntry("/etc/cassandra/cassandra.yaml", ""),
	}})
	raw, err := CreateResource(runtime, "cassandra.conf", nil)
	require.NoError(t, err)
	authenticator := raw.(*mqlCassandraConf).GetAuthenticator()
	require.NoError(t, authenticator.Error)
	assert.False(t, authenticator.IsNull())
	assert.NotEmpty(t, authenticator.Data)
}

// RHEL 7 with Cassandra 4.1.10 unpacked under its versioned name and no
// /opt/cassandra symlink.
func TestCassandraFindsVersionedTarball(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for _, p := range []string{"/opt/apache-cassandra-4.1.10/conf/cassandra.yaml", "/opt/apache-cassandra-4.0.1/conf/cassandra.yaml"} {
		require.NoError(t, afs.WriteFile(p, []byte("x"), 0o644))
	}
	paths := cassandraConfPaths(afs, "cassandra.yaml")
	assert.Equal(t, "/opt/apache-cassandra-4.1.10/conf/cassandra.yaml", paths[len(paths)-2])
	assert.Equal(t, "/opt/apache-cassandra-4.0.1/conf/cassandra.yaml", paths[len(paths)-1])
	assert.Contains(t, cassandraBinaries(cassandraConfDirsOn(afs)), "/opt/apache-cassandra-4.1.10/bin/cassandra")
}

func TestCassandraScriptedUserDefinedFunctionsEnabled(t *testing.T) {
	c := &mqlCassandraConf{}
	for _, tc := range []struct {
		name   string
		params map[string]any
		want   bool
	}{
		{"unset", map[string]any{}, false},
		{"4.1 name", map[string]any{"scripted_user_defined_functions_enabled": true}, true},
		{"4.0 name", map[string]any{"enable_scripted_user_defined_functions": true}, true},
		{"4.0 name as string", map[string]any{"enable_scripted_user_defined_functions": "true"}, true},
		{"4.1 name wins", map[string]any{
			"scripted_user_defined_functions_enabled": false,
			"enable_scripted_user_defined_functions":  true,
		}, false},
		{"null 4.1 name falls back", map[string]any{
			"scripted_user_defined_functions_enabled": nil,
			"enable_scripted_user_defined_functions":  true,
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.scriptedUserDefinedFunctionsEnabled(tc.params)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCassandraLauncherVars(t *testing.T) {
	fsWith := func(dirs ...string) *afero.Afero {
		afs := &afero.Afero{Fs: afero.NewMemMapFs()}
		for _, d := range dirs {
			require.NoError(t, afs.MkdirAll(d, 0o755))
		}
		return afs
	}

	for _, tc := range []struct {
		name    string
		afs     *afero.Afero
		envPath string
		want    map[string]string
	}{
		// Measured: Ubuntu 24.04, cassandra 4.1.12 deb, 2026-11-03.
		// /usr/share/cassandra/cassandra.in.sh sets both values; the running
		// JVM had -Djava.library.path=/usr/share/cassandra/lib/sigar-bin.
		{"Debian package", fsWith("/usr/share/cassandra/lib"), "/etc/cassandra/cassandra-env.sh",
			map[string]string{"CASSANDRA_HOME": "/usr/share/cassandra", "CASSANDRA_CONF": "/etc/cassandra"}},
		// Measured: cassandra-4.1.12-1.noarch.rpm unpacked with rpm2cpio,
		// 2026-11-03. cassandra.in.sh sets CASSANDRA_CONF=/etc/cassandra/conf.
		{"RPM conf subdirectory", fsWith("/usr/share/cassandra/lib"), "/etc/cassandra/conf/cassandra-env.sh",
			map[string]string{"CASSANDRA_HOME": "/usr/share/cassandra", "CASSANDRA_CONF": "/etc/cassandra/conf"}},
		// Measured: cassandra:5.0 container image, 2026-11-03. The image sets
		// CASSANDRA_HOME=/opt/cassandra and CASSANDRA_CONF=/etc/cassandra and
		// has no /usr/share/cassandra.
		{"container image", fsWith("/opt/cassandra/lib"), "/etc/cassandra/cassandra-env.sh",
			map[string]string{"CASSANDRA_HOME": "/opt/cassandra", "CASSANDRA_CONF": "/etc/cassandra"}},
		// Measured: Ubuntu 24.04, apache-cassandra-5.0.9-bin.tar.gz in /opt,
		// 2026-11-03. The running JVM had
		// -Djava.library.path=/opt/apache-cassandra-5.0.9/bin/../lib/sigar-bin.
		{"tarball", fsWith(), "/opt/apache-cassandra-5.0.9/conf/cassandra-env.sh",
			map[string]string{"CASSANDRA_HOME": "/opt/apache-cassandra-5.0.9", "CASSANDRA_CONF": "/opt/apache-cassandra-5.0.9/conf"}},
		// Synthetic: configuration under /etc with no known home on disk; no
		// target showed this.
		{"/etc without a known home", fsWith(), "/etc/cassandra/cassandra-env.sh",
			map[string]string{"CASSANDRA_CONF": "/etc/cassandra"}},
		// Synthetic: a Homebrew path is neither a tarball nor under /etc, so
		// the package homes are not consulted; no target showed this.
		{"Homebrew", fsWith("/usr/share/cassandra/lib"), "/opt/homebrew/etc/cassandra/cassandra-env.sh",
			map[string]string{"CASSANDRA_CONF": "/opt/homebrew/etc/cassandra"}},
		// Synthetic: no file located; no target showed this.
		{"no path", fsWith(), "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, cassandraLauncherVars(tc.afs, tc.envPath))
		})
	}
}

// Cassandra reads prefer_local with Boolean.parseBoolean, which ignores case.
func TestCassandraRackdcPreferLocal(t *testing.T) {
	c := &mqlCassandraRackdc{}
	for value, want := range map[string]bool{
		// Measured: Ubuntu 24.04, cassandra 4.1.12 deb, 2026-11-03. Each value
		// written to cassandra-rackdc.properties and read by the snitch's own
		// steps in jshell (Properties.load, Boolean.parseBoolean) and by a
		// live mql scan; both agreed.
		"true":  true,
		"True":  true,
		"TRUE":  true,
		"false": false,
		"true ": false, // Cassandra does not trim prefer_local
		// Measured: Properties.load and parseBoolean in jshell, OpenJDK 11,
		// 2026-11-03; no live mql scan of these values.
		"true\t": false,
		"yes":    false,
		// Synthetic: other values parseBoolean rejects, and empty; no target
		// showed these.
		"False": false,
		"1":     false,
		"":      false,
	} {
		got, err := c.preferLocal(map[string]any{"prefer_local": value})
		require.NoError(t, err)
		assert.Equal(t, want, got, "prefer_local=%q", value)
	}
	got, err := c.preferLocal(map[string]any{})
	require.NoError(t, err)
	assert.False(t, got, "unset")
}

// The snitch trims dc and rack.
//
// Measured: `dc=dc1  ` in cassandra-rackdc.properties on the cassandra
// 4.1.12 deb read as dc1 both by the snitch's steps in jshell and by a live
// mql scan, 2026-11-03. Synthetic: the tab after rack1; no target showed it.
func TestCassandraRackdcTrimsDcAndRack(t *testing.T) {
	c := &mqlCassandraRackdc{}
	params := map[string]any{"dc": "dc1  ", "rack": "rack1\t"}
	dc, err := c.dc(params)
	require.NoError(t, err)
	assert.Equal(t, "dc1", dc)
	rack, err := c.rack(params)
	require.NoError(t, err)
	assert.Equal(t, "rack1", rack)
}

// TestCassandraRenamedToggles reads the feature toggles Cassandra 4.1 renamed
// from enable_<feature> to <feature>_enabled (the @Replaces(oldName = ...)
// annotations in Config.java and EncryptionOptions.java of Cassandra 4.1).
//
// Measured: testdata/cassandra holds /etc/cassandra/cassandra.yaml as shipped
// in the cassandra:4.0 (4.0.21) and cassandra:4.1 (4.1.12) images, read
// 2026-12-04. Each sets every toggle to false under its own version's names;
// the cases flip them by editing those lines.
func TestCassandraRenamedToggles(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/cassandra/" + name)
		require.NoError(t, err)
		return string(b)
	}
	stock40, stock41 := read("cassandra-4.0.21.yaml"), read("cassandra-4.1.12.yaml")

	// old and new names of each toggle, keyed by the accessor reading it
	toggles := []struct {
		field    string
		old, new string
		get      func(c *mqlCassandraConf, p any) (bool, error)
	}{
		{"userDefinedFunctionsEnabled", "enable_user_defined_functions", "user_defined_functions_enabled", (*mqlCassandraConf).userDefinedFunctionsEnabled},
		{"scriptedUserDefinedFunctionsEnabled", "enable_scripted_user_defined_functions", "scripted_user_defined_functions_enabled", (*mqlCassandraConf).scriptedUserDefinedFunctionsEnabled},
		{"materializedViewsEnabled", "enable_materialized_views", "materialized_views_enabled", (*mqlCassandraConf).materializedViewsEnabled},
		{"sasiIndexesEnabled", "enable_sasi_indexes", "sasi_indexes_enabled", (*mqlCassandraConf).sasiIndexesEnabled},
		{"dropCompactStorageEnabled", "enable_drop_compact_storage", "drop_compact_storage_enabled", (*mqlCassandraConf).dropCompactStorageEnabled},
		{"transientReplicationEnabled", "enable_transient_replication", "transient_replication_enabled", (*mqlCassandraConf).transientReplicationEnabled},
		{"legacySslStoragePortEnabled", "enable_legacy_ssl_storage_port", "legacy_ssl_storage_port_enabled", (*mqlCassandraConf).legacySslStoragePortEnabled},
	}

	// set rewrites "<key>: false" to "<key>: <value>" at whatever indentation
	// the stock file has it, and fails when the key is not there.
	set := func(t *testing.T, content, key, value string) string {
		t.Helper()
		re := regexp.MustCompile(`(?m)^(\s*)` + regexp.QuoteMeta(key) + `: false$`)
		require.True(t, re.MatchString(content), "%s not in the stock file", key)
		return re.ReplaceAllString(content, "${1}"+key+": "+value)
	}
	remove := func(t *testing.T, content, key string) string {
		t.Helper()
		re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `: false\n`)
		require.True(t, re.MatchString(content), "%s not in the stock file", key)
		return re.ReplaceAllString(content, "")
	}

	for _, tg := range toggles {
		t.Run(tg.field, func(t *testing.T) {
			cases := []struct {
				name    string
				content string
				want    bool
			}{
				// Measured: the stock files as shipped.
				{"4.0 stock", stock40, false},
				{"4.1 stock", stock41, false},
				// Measured file, edited: only the 4.0 name, set.
				{"4.0 name only", set(t, stock40, tg.old, "true"), true},
				// Measured file, edited: only the 4.1 name, set.
				{"4.1 name only", set(t, stock41, tg.new, "true"), true},
				// Synthetic: a 4.0 file carried to 4.1 with both names, which
				// 4.1 loads only with cassandra.allow_new_old_config_keys.
				{"both, 4.1 name wins", set(t, stock41, tg.new, "false\n${1}"+tg.old+": true"), false},
				// Measured file, edited: the setting removed entirely.
				{"absent", remove(t, stock41, tg.new), false},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cfg, err := cassandraconf.ParseConf(tc.content)
					require.NoError(t, err)
					got, err := tg.get(&mqlCassandraConf{}, cfg.Params)
					require.NoError(t, err)
					assert.Equal(t, tc.want, got)
				})
			}
		})
	}
}

func TestCassandraVersionQuotesTarballPath(t *testing.T) {
	// Synthetic: a tarball unpacked under a name with a space.
	const dir = "/opt/apache-cassandra-4.1.10 copy"
	runtime := sshdMockRuntime(t, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}},
		map[string]*mock.Command{"'" + dir + "/bin/cassandra' -v": {Stdout: "4.1.10\n"}}, nil)
	assert.Equal(t, "4.1.10", cassandraVersionFrom(runtime.Connection.(shared.Connection), dir+"/bin/cassandra"))
}
