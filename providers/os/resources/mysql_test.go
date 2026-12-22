// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/mycnf"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
	"go.mondoo.com/mql/utils/syncx"
)

// mycnfRuntime builds a runtime backed by one of the captured installation
// fixtures under testdata.
func mycnfRuntime(t *testing.T, fixture string) *plugin.Runtime {
	t.Helper()

	fixturePath, err := filepath.Abs(filepath.Join("testdata", fixture))
	require.NoError(t, err)

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "debian",
			Family: []string{"debian", "linux", "unix"},
		},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func mysqlConf(t *testing.T, fixture string) *mqlMysqlConf {
	t.Helper()
	raw, err := CreateResource(mycnfRuntime(t, fixture), "mysql.conf", nil)
	require.NoError(t, err)
	return raw.(*mqlMysqlConf)
}

func mariadbConf(t *testing.T, fixture string) *mqlMariadbConf {
	t.Helper()
	raw, err := CreateResource(mycnfRuntime(t, fixture), "mariadb.conf", nil)
	require.NoError(t, err)
	return raw.(*mqlMariadbConf)
}

func serverOptions(t *testing.T, conf *mqlMysqlConf) map[string]any {
	t.Helper()
	opts := conf.GetServerOptions()
	require.NoError(t, opts.Error)
	return opts.Data
}

// ---------------------------------------------------------------------------
// the flavor gate
// ---------------------------------------------------------------------------

// mysql.conf must report nothing on a MariaDB host. Every one of these layouts
// puts a readable, parseable option file at a path mysql.conf probes, so
// without the flavor gate each would be reported as a MySQL configuration.
func TestMysqlConf_IsEmptyOnMariadbHosts(t *testing.T) {
	for _, tc := range []struct{ fixture, why string }{
		{"mysql_debian13_mariadb.toml", "/etc/mysql/my.cnf is the same path Ubuntu's MySQL uses"},
		{"mysql_almalinux9_mariadb.toml", "/etc/my.cnf is the same path Oracle's MySQL uses"},
		{"mysql_mariadb114.toml", "/etc/mysql/my.cnf parses cleanly and holds no MariaDB name until expanded"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			conf := mysqlConf(t, tc.fixture)

			file := conf.GetFile()
			require.NoError(t, file.Error)
			assert.Nil(t, file.Data, tc.why)

			// The null file must not cascade into errors on dependent fields.
			opts := conf.GetServerOptions()
			require.NoError(t, opts.Error)
			assert.Empty(t, opts.Data)

			sections := conf.GetSections()
			require.NoError(t, sections.Error)
			assert.Empty(t, sections.Data)
		})
	}
}

// The mirror of the above: mariadb.conf must report nothing on a MySQL host.
func TestMariadbConf_IsEmptyOnMysqlHosts(t *testing.T) {
	for _, fixture := range []string{"mysql_oracle80.toml", "mysql_ubuntu2404.toml", "mysql_rhel9_mysql.toml"} {
		t.Run(fixture, func(t *testing.T) {
			conf := mariadbConf(t, fixture)

			file := conf.GetFile()
			require.NoError(t, file.Error)
			assert.Nil(t, file.Data)

			opts := conf.GetServerOptions()
			require.NoError(t, opts.Error)
			assert.Empty(t, opts.Data)
		})
	}
}

func TestMysqlConf_ResolvesOnMysqlHosts(t *testing.T) {
	for _, tc := range []struct{ fixture, wantPath string }{
		{"mysql_oracle80.toml", "/etc/my.cnf"},
		{"mysql_ubuntu2404.toml", "/etc/mysql/my.cnf"},
		{"mysql_rhel9_mysql.toml", "/etc/my.cnf"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			conf := mysqlConf(t, tc.fixture)
			file := conf.GetFile()
			require.NoError(t, file.Error)
			require.NotNil(t, file.Data)
			assert.Equal(t, tc.wantPath, file.Data.Path.Data)
		})
	}
}

func TestMariadbConf_ResolvesOnMariadbHosts(t *testing.T) {
	for _, tc := range []struct{ fixture, wantPath string }{
		{"mysql_debian13_mariadb.toml", "/etc/mysql/my.cnf"},
		{"mysql_almalinux9_mariadb.toml", "/etc/my.cnf"},
		{"mysql_mariadb114.toml", "/etc/mysql/my.cnf"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			conf := mariadbConf(t, tc.fixture)
			file := conf.GetFile()
			require.NoError(t, file.Error)
			require.NotNil(t, file.Data)
			assert.Equal(t, tc.wantPath, file.Data.Path.Data)
		})
	}
}

// On RHEL 8 and later mysql-server pulls in mariadb-connector-c-config, whose
// [client-mariadb] group made mysql.conf report nothing on a running MySQL
// server. The server options come from the package's mysql-server.cnf.
func TestMysqlConf_RhelMysqlWithMariadbConnectorConfig(t *testing.T) {
	conf := mysqlConf(t, "mysql_rhel9_mysql.toml")
	opts := serverOptions(t, conf)
	assert.Equal(t, "/var/lib/mysql", opts["datadir"])
	assert.Equal(t, "/var/log/mysql/mysqld.log", opts["log_error"])
}

// RHEL 7's default mariadb-libs installs an /etc/my.cnf holding [mysqld] on a
// host with no database server. Neither resource may report it.
func TestConf_IsEmptyWithClientLibrariesOnly(t *testing.T) {
	mysql := mysqlConf(t, "mysql_rhel7_mariadb_libs.toml")
	file := mysql.GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data, "no server is installed")
	opts := mysql.GetServerOptions()
	require.NoError(t, opts.Error)
	assert.Empty(t, opts.Data)

	mariadb := mariadbConf(t, "mysql_rhel7_mariadb_libs.toml")
	mfile := mariadb.GetFile()
	require.NoError(t, mfile.Error)
	assert.Nil(t, mfile.Data)
}

// mycnfRuntimeWithBanner is mycnfRuntime with the server binary's --version
// banner available, as on a host where commands can run.
func mycnfRuntimeWithBanner(t *testing.T, fixture, command, banner string) *plugin.Runtime {
	t.Helper()

	fixturePath, err := filepath.Abs(filepath.Join("testdata", fixture))
	require.NoError(t, err)

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "debian",
			Family: []string{"debian", "linux", "unix"},
		},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath), mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			command: {Command: command, Stdout: banner + "\n"},
		},
	}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// On Debian, installing libmariadb3 next to Oracle MySQL points the
// /etc/mysql/my.cnf alternative at mariadb.cnf. mysqld then reads conf.d and
// mariadb.conf.d and never reads mysql.conf.d, where the hardening lives.
// mysql.conf used to fall through to /etc/mysql/mysql.cnf and report
// bind_address 127.0.0.1 and skip_name_resolve for a server listening on every
// interface with name resolution on.
func TestMysqlConf_DebianMyCnfAlternativeOwnedByMariadbCommon(t *testing.T) {
	runtime := mycnfRuntimeWithBanner(t, "mysql_debian12_mysql_libmariadb3.toml",
		"mysqld --version", "/usr/sbin/mysqld  Ver 8.4.11 for Linux on x86_64 (MySQL Community Server - GPL)")

	raw, err := CreateResource(runtime, "mysql.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMysqlConf)

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/etc/mysql/my.cnf", file.Data.Path.Data)

	opts := serverOptions(t, conf)
	assert.NotContains(t, opts, "bind_address", "mysql.conf.d is not read through mariadb.cnf")
	assert.NotContains(t, opts, "skip_name_resolve")

	bind := conf.GetBindAddress()
	require.NoError(t, bind.Error)
	assert.Equal(t, []any{"*"}, bind.Data)

	raw, err = CreateResource(runtime, "mariadb.conf", nil)
	require.NoError(t, err)
	mfile := raw.(*mqlMariadbConf).GetFile()
	require.NoError(t, mfile.Error)
	assert.Nil(t, mfile.Data, "the server is MySQL")
}

// Without the banner (no command execution) the option files cannot say which
// server reads /etc/mysql/my.cnf. mysql.conf must then report nothing rather
// than /etc/mysql/mysql.cnf, which the server does not read while my.cnf
// exists.
func TestMysqlConf_NeverFallsThroughToMysqlCnfWhileMyCnfExists(t *testing.T) {
	conf := mysqlConf(t, "mysql_debian12_mysql_libmariadb3.toml")

	file := conf.GetFile()
	require.NoError(t, file.Error)
	if file.Data != nil {
		assert.NotEqual(t, "/etc/mysql/mysql.cnf", file.Data.Path.Data)
	}
	opts := serverOptions(t, conf)
	assert.NotContains(t, opts, "bind_address")
}

func TestReadableCandidates(t *testing.T) {
	present := func(paths ...string) func(string) bool {
		return func(p string) bool { return slices.Contains(paths, p) }
	}

	assert.Equal(t,
		[]string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/usr/local/mysql/etc/my.cnf"},
		readableCandidates(mysqlConfPaths[:4], present("/etc/mysql/my.cnf")),
		"mysql.cnf is only read through my.cnf")
	assert.Equal(t,
		[]string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/usr/local/etc/my.cnf"},
		readableCandidates(mariadbConfPaths[:4], present("/etc/mysql/my.cnf")),
		"mariadb.cnf is only read through my.cnf")
	assert.Equal(t,
		[]string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mysql.cnf"},
		readableCandidates(mysqlConfPaths[:3], present()),
		"without the link the target stays a candidate")
}

// apt remove keeps a package's conffiles, so after removing MariaDB on Debian
// /etc/mysql/my.cnf still reaches mariadb.cnf and 50-server.cnf is still
// there. With no server binary left, neither resource may report that tree as
// a running server's configuration.
func TestConf_IsEmptyAfterServerRemoved(t *testing.T) {
	mariadb := mariadbConf(t, "mysql_debian13_mariadb_removed.toml")
	file := mariadb.GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data, "the MariaDB server is not installed")
	opts := mariadb.GetServerOptions()
	require.NoError(t, opts.Error)
	assert.Empty(t, opts.Data)

	mysql := mysqlConf(t, "mysql_debian13_mariadb_removed.toml")
	mfile := mysql.GetFile()
	require.NoError(t, mfile.Error)
	assert.Nil(t, mfile.Data)
}

// Naming a file explicitly bypasses the gate: a caller who says which file to
// read gets that file parsed whichever product it belongs to.
func TestMysqlConf_ExplicitPathBypassesTheGate(t *testing.T) {
	runtime := mycnfRuntime(t, "mysql_debian13_mariadb.toml")
	// path is an init argument rather than a field, so it has to go through
	// NewResource; CreateResource does not run a resource's init.
	raw, err := NewResource(runtime, "mysql.conf", map[string]*llx.RawData{
		"path": llx.StringData("/etc/mysql/mariadb.conf.d/50-server.cnf"),
	})
	require.NoError(t, err)
	conf := raw.(*mqlMysqlConf)

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/etc/mysql/mariadb.conf.d/50-server.cnf", file.Data.Path.Data)

	sections := conf.GetSections()
	require.NoError(t, sections.Error)
	assert.NotEmpty(t, sections.Data)
}

// ---------------------------------------------------------------------------
// include expansion and option resolution
// ---------------------------------------------------------------------------

func TestMysqlConf_OracleImageOptions(t *testing.T) {
	conf := mysqlConf(t, "mysql_oracle80.toml")
	opts := serverOptions(t, conf)

	assert.Equal(t, "/var/lib/mysql", opts["datadir"])
	assert.Equal(t, "/var/lib/mysql-files", opts["secure_file_priv"])
	assert.Equal(t, "mysql", opts["user"])

	// skip-name-resolve is written bare, so it resolves to enabled.
	assert.True(t, conf.GetSkipNameResolve().Data)

	client := conf.GetClientOptions()
	require.NoError(t, client.Error)
	assert.Equal(t, "/var/run/mysqld/mysqld.sock", client.Data["socket"])
}

func TestMysqlConf_UbuntuOptionsComeFromTheFragment(t *testing.T) {
	conf := mysqlConf(t, "mysql_ubuntu2404.toml")

	// The root file sets nothing; everything lives in mysql.conf.d/mysqld.cnf.
	opts := serverOptions(t, conf)
	assert.Equal(t, "mysql", opts["user"])
	assert.Equal(t, "127.0.0.1", opts["bind_address"])
	assert.Equal(t, "/var/log/mysql/error.log", opts["log_error"])

	assert.Equal(t, []any{"127.0.0.1"}, conf.GetBindAddress().Data)
	assert.Equal(t, "/var/log/mysql/error.log", conf.GetLogError().Data)

	files := conf.GetFiles()
	require.NoError(t, files.Error)
	paths := []string{}
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Contains(t, paths, "/etc/mysql/my.cnf")
	assert.Contains(t, paths, "/etc/mysql/mysql.conf.d/mysqld.cnf")
	assert.Contains(t, paths, "/etc/mysql/conf.d/mysqldump.cnf")
}

// The FreeBSD mysql84 port keeps its option file under /usr/local/etc/mysql.
func TestMysqlConf_FreeBSDPortLayout(t *testing.T) {
	conf := mysqlConf(t, "mysql_freebsd14_mysql84.toml")

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/usr/local/etc/mysql/my.cnf", file.Data.Path.Data)

	assert.Equal(t, []any{"127.0.0.1"}, conf.GetBindAddress().Data)
	assert.Equal(t, "/usr/local", conf.GetBasedir().Data)
	assert.Equal(t, "/var/db/mysql", conf.GetDatadir().Data)
	assert.Equal(t, "/tmp/mysql.sock", conf.GetSocket().Data)
	assert.Equal(t, "/var/db/mysql_secure", conf.GetSecureFilePriv().Data)

	// The same layout carries no MariaDB signal.
	mdb := mariadbConf(t, "mysql_freebsd14_mysql84.toml")
	require.NoError(t, mdb.GetFile().Error)
	assert.Nil(t, mdb.GetFile().Data)
}

// The FreeBSD mariadb ports share /usr/local/etc/mysql/my.cnf with the mysql
// ports; the conf.d fragment names the product.
func TestMariadbConf_FreeBSDPortLayout(t *testing.T) {
	conf := mariadbConf(t, "mysql_freebsd14_mariadb114.toml")

	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/usr/local/etc/mysql/my.cnf", file.Data.Path.Data)

	assert.Equal(t, []any{"127.0.0.1"}, conf.GetBindAddress().Data)
	assert.Equal(t, "/usr/local", conf.GetBasedir().Data)
	assert.Equal(t, "/var/log/mysql/mysqld.err", conf.GetLogError().Data)
	assert.Equal(t, "/var/run/mysql/mysql.sock", conf.GetSocket().Data)

	mysql := mysqlConf(t, "mysql_freebsd14_mariadb114.toml")
	require.NoError(t, mysql.GetFile().Error)
	assert.Nil(t, mysql.GetFile().Data)
}

// MariaDB 11 configures the server under [mariadbd] and ships no [mysqld]
// group, so server scope has to include it or the whole view comes back empty.
func TestMariadbConf_ServerScopeUsesMariadbdGroup(t *testing.T) {
	conf := mariadbConf(t, "mysql_debian13_mariadb.toml")
	opts := conf.GetServerOptions()
	require.NoError(t, opts.Error)

	assert.Equal(t, "127.0.0.1", opts.Data["bind_address"])
	assert.Equal(t, "/run/mysqld/mysqld.pid", opts.Data["pid_file"])
	assert.Equal(t, "/usr", opts.Data["basedir"])
	// [client-server] is server scope on MariaDB, and it is where the
	// packaged socket path lives.
	assert.Equal(t, "/run/mysqld/mysqld.sock", opts.Data["socket"])

	assert.Equal(t, []any{"127.0.0.1"}, conf.GetBindAddress().Data)
	assert.Equal(t, int64(10), conf.GetExpireLogsDays().Data)
}

// Debian's MariaDB packages install one fragment per compression provider, so
// a last-write-wins merge would report one plugin where five are loaded.
func TestMariadbConf_PluginLoadAccumulatesAcrossFragments(t *testing.T) {
	conf := mariadbConf(t, "mysql_debian13_mariadb.toml")
	plugins := conf.GetPluginLoad()
	require.NoError(t, plugins.Error)

	assert.ElementsMatch(t, []any{
		"provider_bzip2", "provider_lz4", "provider_lzma", "provider_lzo", "provider_snappy",
	}, plugins.Data)
}

func TestMariadbConf_GaleraOptionsAreSeparate(t *testing.T) {
	conf := mariadbConf(t, "mysql_debian13_mariadb.toml")

	// The packaged 60-galera.cnf declares [galera] with everything commented
	// out, so the group exists and carries nothing.
	galera := conf.GetGaleraOptions()
	require.NoError(t, galera.Error)
	assert.Empty(t, galera.Data)

	// wsrep settings resolve off the galera group, not off server scope.
	assert.False(t, conf.GetWsrepOn().Data)

	names := []string{}
	sections := conf.GetSections()
	require.NoError(t, sections.Error)
	for _, s := range sections.Data {
		names = append(names, s.(*mqlMariadbConfSection).Name.Data)
	}
	assert.Contains(t, names, "galera")
}

// The RPM layout is the reason the flavor gate runs after include expansion.
func TestMariadbConf_RpmLayoutExpandsFragments(t *testing.T) {
	conf := mariadbConf(t, "mysql_almalinux9_mariadb.toml")
	opts := conf.GetServerOptions()
	require.NoError(t, opts.Error)

	assert.Equal(t, "/var/lib/mysql", opts.Data["datadir"])
	assert.Equal(t, "/var/log/mariadb/mariadb.log", opts.Data["log_error"])
	assert.Equal(t, "/var/lib/mysql/mysql.sock", opts.Data["socket"])

	files := conf.GetFiles()
	require.NoError(t, files.Error)
	paths := []string{}
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Contains(t, paths, "/etc/my.cnf.d/mariadb-server.cnf")
	// enable_encryption.preset is not a .cnf and must not be read.
	for _, p := range paths {
		assert.NotContains(t, p, ".preset")
	}
}

// ---------------------------------------------------------------------------
// sections
// ---------------------------------------------------------------------------

func TestMysqlConf_Sections(t *testing.T) {
	conf := mysqlConf(t, "mysql_oracle80.toml")
	sections := conf.GetSections()
	require.NoError(t, sections.Error)

	byName := map[string]*mqlMysqlConfSection{}
	for _, s := range sections.Data {
		section := s.(*mqlMysqlConfSection)
		byName[section.Name.Data] = section
	}

	require.Contains(t, byName, "mysqld")
	mysqld := byName["mysqld"]
	assert.Equal(t, "/var/lib/mysql", mysqld.Options.Data["datadir"])
	assert.Contains(t, mysqld.Flags.Data, "skip_name_resolve")
	assert.Contains(t, mysqld.Flags.Data, "skip_host_cache")
	// A bare option reports its effective value in options.
	assert.Equal(t, "ON", mysqld.Options.Data["skip_name_resolve"])

	require.Len(t, mysqld.Files.Data, 1)
	assert.Equal(t, "/etc/my.cnf", mysqld.Files.Data[0].(*mqlFile).Path.Data)

	require.Contains(t, byName, "client")
	assert.Equal(t, "/var/run/mysqld/mysqld.sock", byName["client"].Options.Data["socket"])
}

// [mysqld_safe] and [mysqldump] are prefix neighbours of [mysqld], and the
// server reads neither as server scope.
func TestMariadbConf_MysqldSafeIsItsOwnSection(t *testing.T) {
	conf := mariadbConf(t, "mysql_debian13_mariadb.toml")
	sections := conf.GetSections()
	require.NoError(t, sections.Error)

	byName := map[string]*mqlMariadbConfSection{}
	for _, s := range sections.Data {
		section := s.(*mqlMariadbConfSection)
		byName[section.Name.Data] = section
	}

	require.Contains(t, byName, "mysqld_safe")
	safe := byName["mysqld_safe"]
	require.NotEmpty(t, safe.Options.Data, "the fixture must set something under [mysqld_safe]")

	server := conf.GetServerOptions()
	require.NoError(t, server.Error)
	for key, value := range safe.Options.Data {
		if serverValue, ok := server.Data[key]; ok {
			assert.NotEqual(t, value, serverValue,
				"option %q leaked from [mysqld_safe] into server scope", key)
		}
	}
}

// ---------------------------------------------------------------------------
// defaults for unset options
// ---------------------------------------------------------------------------

// An unset bind_address means the server listens on every interface, so an
// empty result would misreport an unrestricted listener as no listener.
func TestMysqlConf_DefaultsForUnsetOptions(t *testing.T) {
	conf := mysqlConf(t, "mysql_oracle80.toml")

	assert.Equal(t, int64(3306), conf.GetPort().Data, "port defaults to 3306")
	assert.Equal(t, []any{"*"}, conf.GetBindAddress().Data, "unset bind_address means every interface")

	// Unset booleans that default to off in every server version read
	// false, which is what the server runs with.
	assert.False(t, conf.GetSkipGrantTables().Data)
	assert.False(t, conf.GetRequireSecureTransport().Data)
	// local_infile defaults to on in MySQL 5.7, so false would be a guess
	// that passes `localInfile == false` on a server that allows it.
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, conf.GetLocalInfile().State)

	assert.Equal(t, int64(0), conf.GetMaxConnections().Data)
	assert.Empty(t, conf.GetSslCertFile().Data)
	assert.Empty(t, conf.GetTlsVersion().Data)
	assert.Empty(t, conf.GetCertificate().Data, "no ssl_cert means no certificates")
}

// ---------------------------------------------------------------------------
// runAsUser
// ---------------------------------------------------------------------------

func TestMysqlConf_RunAsUser(t *testing.T) {
	conf := mysqlConf(t, "mysql_user_option_files.toml")
	user := conf.GetRunAsUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "mysql", user.Data.Name.Data)
	assert.Equal(t, "/bin/false", user.Data.Shell.Data)
}

// An option file may name an account that does not exist on the host. The user
// resource's own lookup fails hard in that case, and failing the whole query
// over it would be worse than reporting null.
func TestMysqlConf_RunAsUserIsNullForAnUnknownAccount(t *testing.T) {
	// The oracle80 fixture sets user=mysql but registers no /etc/passwd.
	conf := mysqlConf(t, "mysql_oracle80.toml")
	user := conf.GetRunAsUser()
	require.NoError(t, user.Error)
	assert.Nil(t, user.Data)
}

// ---------------------------------------------------------------------------
// per-user option files
// ---------------------------------------------------------------------------

func TestMysqlConf_UserFiles(t *testing.T) {
	conf := mysqlConf(t, "mysql_user_option_files.toml")
	userFiles := conf.GetUserFiles()
	require.NoError(t, userFiles.Error)

	byPath := map[string]*mqlMysqlConfUserOptionFile{}
	for _, f := range userFiles.Data {
		entry := f.(*mqlMysqlConfUserOptionFile)
		byPath[entry.File.Data.Path.Data] = entry
	}

	require.Contains(t, byPath, "/root/.my.cnf")
	root := byPath["/root/.my.cnf"]
	assert.Equal(t, "ini", root.Format.Data)
	assert.Equal(t, "root", root.Owner.Data.Name.Data)

	// The finding is that a file holding a password is readable beyond its
	// owner. Both halves are queryable rather than pre-derived.
	perms := root.File.Data.GetPermissions()
	require.NoError(t, perms.Error)
	assert.True(t, perms.Data.Other_readable.Data, "fixture is mode 0644")

	sections := root.GetSections()
	require.NoError(t, sections.Error)
	require.Len(t, sections.Data, 1)
	client := sections.Data[0].(*mqlMysqlConfSection)
	assert.Equal(t, "client", client.Name.Data)
	// The password is reported by name so the finding stays queryable, but
	// its value never leaves the parser.
	assert.Equal(t, mycnf.RedactedValue, client.Options.Data["password"])
}

// A .mylogin.cnf is an encrypted credential store. It is reported so its mode
// can be audited, but decoding it would copy the credentials it holds into
// scan results.
func TestMysqlConf_MyloginFileIsReportedButNotDecoded(t *testing.T) {
	conf := mysqlConf(t, "mysql_user_option_files.toml")
	userFiles := conf.GetUserFiles()
	require.NoError(t, userFiles.Error)

	var mylogin *mqlMysqlConfUserOptionFile
	for _, f := range userFiles.Data {
		entry := f.(*mqlMysqlConfUserOptionFile)
		if entry.Format.Data == "mylogin" {
			mylogin = entry
		}
	}
	require.NotNil(t, mylogin, "the obfuscated store must still be reported")
	assert.Equal(t, "/home/app/.mylogin.cnf", mylogin.File.Data.Path.Data)
	assert.Equal(t, "app", mylogin.Owner.Data.Name.Data)

	sections := mylogin.GetSections()
	require.NoError(t, sections.Error)
	assert.Empty(t, sections.Data, "an obfuscated store must not be decoded")
}

// ---------------------------------------------------------------------------
// parse caching
// ---------------------------------------------------------------------------

// Every derived field shares one parse. The guard behind that is a dedicated
// flag rather than a check on one of the resource's own fields, because the
// empty and error paths set state bits such a check misreads as "not yet
// done", which sends the resource into an endless re-parse.
func TestMysqlConf_ParsesOnce(t *testing.T) {
	conf := mysqlConf(t, "mysql_ubuntu2404.toml")

	require.NoError(t, conf.GetServerOptions().Error)
	firstFiles := len(conf.filesIdx)
	require.NotZero(t, firstFiles)

	// Touching more derived fields must not read another file.
	require.NoError(t, conf.GetClientOptions().Error)
	require.NoError(t, conf.GetSections().Error)
	require.NoError(t, conf.GetDatadir().Error)
	require.NoError(t, conf.GetLogError().Error)

	assert.Equal(t, firstFiles, len(conf.filesIdx), "no field may trigger a second parse")
	assert.True(t, conf.resolved)
}

// The same guard has to hold on the not-installed path, where the outcome is
// empty rather than data.
func TestMysqlConf_ParsesOnceWhenNotInstalled(t *testing.T) {
	conf := mysqlConf(t, "mysql_mariadb114.toml")

	require.NoError(t, conf.GetFile().Error)
	require.NoError(t, conf.GetServerOptions().Error)
	require.NoError(t, conf.GetSections().Error)
	require.NoError(t, conf.GetPort().Error)

	assert.True(t, conf.resolved)
	assert.Empty(t, conf.rootPath)
}

// ---------------------------------------------------------------------------
// server version detection
// ---------------------------------------------------------------------------

// binaryStrings returns the version-related strings a real server binary holds:
// the printf format string the banner is rendered from, and the version as a
// separate constant. The two never appear assembled, which is why the banner
// cannot be mined out of the file (verified against Oracle MySQL 8.0, MariaDB
// 11.8, and Percona Server 8.0, whose only "Ver " occurrences are format
// strings).
func binaryStrings(banner string) string {
	_, afterTag, _ := strings.Cut(banner, "Ver ")
	versionConstant, _, _ := strings.Cut(afterTag, " ")
	return "  Ver %s for %s on %s (%s)\n  Ver %s-debug for %s on %s (%s)\n" + versionConstant + "\n"
}

// versionRuntime builds a runtime whose only content is a server binary and the
// banner that binary prints for --version. A scan of the file must not yield a
// version, so detection has to come from running it.
func versionRuntime(t *testing.T, binary, command, banner string) *plugin.Runtime {
	t.Helper()

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "debian",
			Family: []string{"debian", "linux", "unix"},
		},
	}
	ls, lsOut := rootOwnedLs(binary)
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			binary: {
				Path:    binary,
				Content: binaryStrings(banner),
			},
		},
		Commands: map[string]*mock.Command{
			command: {Command: command, Stdout: banner + "\n"},
			"id -u": {Command: "id -u", Stdout: "0\n"},
			ls:      {Command: ls, Stdout: lsOut},
		},
	}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func mysqlResource(t *testing.T, runtime *plugin.Runtime) *mqlMysql {
	t.Helper()
	raw, err := CreateResource(runtime, "mysql", nil)
	require.NoError(t, err)
	return raw.(*mqlMysql)
}

func mariadbResource(t *testing.T, runtime *plugin.Runtime) *mqlMariadb {
	t.Helper()
	raw, err := CreateResource(runtime, "mariadb", nil)
	require.NoError(t, err)
	return raw.(*mqlMariadb)
}

func TestMysql_Version(t *testing.T) {
	for _, tc := range []struct {
		name, banner, wantVersion, wantFlavor string
	}{
		{
			"oracle mysql",
			"/usr/sbin/mysqld  Ver 8.0.46 for Linux on aarch64 (MySQL Community Server - GPL)",
			"8.0.46", "mysql",
		},
		{
			"percona server",
			"/usr/sbin/mysqld  Ver 8.0.46-37 for Linux on aarch64 (Percona Server (GPL), Release 37, Revision 39e2b60e)",
			"8.0.46", "percona",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := versionRuntime(t, "/usr/sbin/mysqld", "mysqld --version", tc.banner)

			version := mysqlResource(t, runtime).GetVersion()
			require.NoError(t, version.Error)
			assert.Equal(t, tc.wantVersion, version.Data)

			flavor := mysqlResource(t, runtime).GetFlavor()
			require.NoError(t, flavor.Error)
			assert.Equal(t, tc.wantFlavor, flavor.Data)
		})
	}
}

// Measured: Solaris 11.4.86, database/mysql-80 8.0.43 from IPS, 2026-12-05.
// The server is only at /usr/mysql/8.0/bin/mysqld, off PATH. Fails without
// the Solaris paths in mycnf's mysqldBinaries: version and flavor read null,
// and with no banner mariadb.conf accepted MySQL's running server as its own.
func TestMysql_VersionSolaris(t *testing.T) {
	runtime := versionRuntime(t, "/usr/mysql/8.0/bin/mysqld", "/usr/mysql/8.0/bin/mysqld --version",
		"/usr/mysql/8.0/bin/mysqld  Ver 8.0.43 for solaris11 on i386 (MySQL Community Server (GPL))")

	version := mysqlResource(t, runtime).GetVersion()
	require.NoError(t, version.Error)
	assert.Equal(t, "8.0.43", version.Data)

	flavor := mysqlResource(t, runtime).GetFlavor()
	require.NoError(t, flavor.Error)
	assert.Equal(t, "mysql", flavor.Data)

	assert.Equal(t, mycnf.FlavorMySQL, installedServerFlavor(runtime))
}

// solarisSideBySideRuntime mocks a Solaris host with MySQL 8.0 and 8.4
// installed and the processes ps lists. stat overrides the stat data of a
// binary, and extra adds files with the banners they print if run.
func solarisSideBySideRuntime(t *testing.T, ps string, stat map[string]mock.FileInfo, extra map[string]string) *plugin.Runtime {
	t.Helper()
	banners := map[string]string{
		"/usr/mysql/8.0/bin/mysqld": "/usr/mysql/8.0/bin/mysqld  Ver 8.0.43 for solaris11 on i386 (MySQL Community Server (GPL))",
		"/usr/mysql/8.4/bin/mysqld": "/usr/mysql/8.4/bin/mysqld  Ver 8.4.6 for solaris11 on i386 (MySQL Community Server (GPL))",
	}
	for bin, banner := range extra {
		banners[bin] = banner
	}
	files := map[string]*mock.MockFileData{}
	commands := map[string]*mock.Command{
		"id -u":                {Command: "id -u", Stdout: "0\n"},
		serverlaunch.PsCommand: {Command: serverlaunch.PsCommand, Stdout: ps},
	}
	for bin, banner := range banners {
		files[bin] = &mock.MockFileData{Path: bin, Content: binaryStrings(banner), StatData: stat[bin]}
		cmd := bin + " --version"
		commands[cmd] = &mock.Command{Command: cmd, Stdout: banner + "\n"}
		ls, lsOut := rootOwnedLs(bin)
		commands[ls] = &mock.Command{Command: ls, Stdout: lsOut}
	}
	asset := &inventory.Asset{
		Platform: &inventory.Platform{Name: "solaris", Family: []string{"solaris", "unix"}},
	}
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{Files: files, Commands: commands}))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// With MySQL 8.0 and 8.4 installed side by side, the version is the running
// server's, and a process only picks among the known, runnable server
// binaries: the path a process names is never run itself.
func TestMysql_VersionPrefersRunningServer(t *testing.T) {
	// Measured: Solaris 11.4.86, database/mysql-80 8.0.43 and
	// database/mysql-84 8.4.6 both installed, mysql:version_80 online,
	// 2026-12-05. Fails without runningServerBinaries: 8.4.6 is reported.
	running80 := "    1     0 /sbin/init\n12928     1 /usr/mysql/8.0/bin/mysqld --defaults-file=/etc/mysql/8.0/my.cnf --basedir=/usr/mysql/8.0\n"
	// Synthetic: a decoy reports 6.6.6 if the scan runs it; no target
	// showed this.
	const decoy = "mysqld  Ver 6.6.6 for solaris11 on i386 (MySQL Community Server (GPL))"

	for _, tc := range []struct {
		name  string
		ps    string
		stat  map[string]mock.FileInfo
		extra map[string]string
		want  string
	}{
		{name: "running 8.0", ps: running80, want: "8.0.43"},
		{name: "nothing running takes the first installed", ps: "    1     0 /sbin/init\n", want: "8.4.6"},
		{
			name:  "argv[0] in /tmp owned by another user is never run",
			ps:    "  666     1 /tmp/x/mysqld\n",
			stat:  map[string]mock.FileInfo{"/tmp/x/mysqld": {Mode: 0o755, Uid: 1001}},
			extra: map[string]string{"/tmp/x/mysqld": decoy},
			want:  "8.4.6",
		},
		{
			name:  "argv[0] naming a root-owned binary off the known server paths is never run",
			ps:    "  666     1 /usr/local/bin/mysqld\n",
			extra: map[string]string{"/usr/local/bin/mysqld": decoy},
			want:  "8.4.6",
		},
		{
			name:  "argv[0] naming a binary that is not a server is never run",
			ps:    "  666     1 /usr/bin/python3 /usr/mysql/8.0/bin/mysqld\n",
			extra: map[string]string{"/usr/bin/python3": decoy},
			want:  "8.4.6",
		},
		{
			name: "a group-writable server binary is never run",
			ps:   running80,
			stat: map[string]mock.FileInfo{"/usr/mysql/8.0/bin/mysqld": {Mode: 0o775}},
			want: "8.4.6",
		},
		{
			name: "a server binary owned by another user is never run",
			ps:   running80,
			stat: map[string]mock.FileInfo{"/usr/mysql/8.0/bin/mysqld": {Mode: 0o755, Uid: 1001}},
			want: "8.4.6",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := solarisSideBySideRuntime(t, tc.ps, tc.stat, tc.extra)
			version := mysqlResource(t, runtime).GetVersion()
			require.NoError(t, version.Error)
			assert.Equal(t, tc.want, version.Data)
		})
	}
}

func TestMariadb_Version(t *testing.T) {
	runtime := versionRuntime(t, "/usr/sbin/mariadbd", "mariadbd --version",
		"mariadbd  Ver 11.8.8-MariaDB-ubu2404 for debian-linux-gnu on aarch64 (mariadb.org binary distribution)")

	version := mariadbResource(t, runtime).GetVersion()
	require.NoError(t, version.Error)
	assert.Equal(t, "11.8.8", version.Data)
}

// The version accessors are the one place the two resources can bleed into each
// other, because MariaDB installs a binary named mysqld and both products print
// the same banner shape. Each resource must report only its own product.
func TestMysqlVersion_IsNullOnMariadbHosts(t *testing.T) {
	runtime := versionRuntime(t, "/usr/sbin/mysqld", "mysqld --version",
		"mysqld  Ver 10.11.18-MariaDB-ubu2204 for debian-linux-gnu on aarch64 (mariadb.org binary distribution)")

	m := mysqlResource(t, runtime)

	version := m.GetVersion()
	require.NoError(t, version.Error)
	assert.Empty(t, version.Data, "a MariaDB banner must not be reported as a MySQL version")

	flavor := m.GetFlavor()
	require.NoError(t, flavor.Error)
	assert.Empty(t, flavor.Data)
}

func TestMariadbVersion_IsNullOnMysqlHosts(t *testing.T) {
	runtime := versionRuntime(t, "/usr/sbin/mysqld", "mysqld --version",
		"/usr/sbin/mysqld  Ver 8.0.46 for Linux on aarch64 (MySQL Community Server - GPL)")

	version := mariadbResource(t, runtime).GetVersion()
	require.NoError(t, version.Error)
	assert.Empty(t, version.Data)
}

// Version detection needs command execution. A transport that cannot run
// commands has to report nothing rather than a version guessed from the file.
func TestVersion_IsNullWithoutCommandExecution(t *testing.T) {
	asset := &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}},
	}
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mariadbd": {
				Path:    "/usr/sbin/mariadbd",
				Content: "  Ver %s for %s on %s (%s)\n11.8.8-MariaDB-ubu2404\n",
			},
		},
	}))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	mariadbVersion := mariadbResource(t, runtime).GetVersion()
	require.NoError(t, mariadbVersion.Error)
	assert.Empty(t, mariadbVersion.Data)

	mysqlVersion := mysqlResource(t, runtime).GetVersion()
	require.NoError(t, mysqlVersion.Error)
	assert.Empty(t, mysqlVersion.Data)
}

// MariaDB accepts two names for the slow query log path and treats them as one
// setting. log_slow_query_file is what its Debian and Ubuntu packages write
// into 50-server.cnf, so a reader that knows only the MySQL-compatible
// slow_query_log_file reports nothing on a packaged server whose administrator
// enabled the line the package shipped — and an operator cannot then check the
// mode of a file that holds full statement text.
func TestMariadbConf_SlowQueryLogFileReadsBothSpellings(t *testing.T) {
	for _, tc := range []struct {
		fixture  string
		expected string
		why      string
	}{
		{
			"mysql_debian13_mariadb.toml",
			"/var/log/mysql/mariadb-slow.log",
			"log_slow_query_file is the spelling the Debian package ships",
		},
		{
			"mysql_mariadb114.toml",
			"/var/log/mysql/compat-name-slow.log",
			"slow_query_log_file is the MySQL-compatible synonym",
		},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			conf := mariadbConf(t, tc.fixture)

			enabled := conf.GetSlowQueryLog()
			require.NoError(t, enabled.Error)
			assert.True(t, enabled.Data, "the fixture enables slow query logging")

			path := conf.GetSlowQueryLogFile()
			require.NoError(t, path.Error)
			assert.Equal(t, tc.expected, path.Data, tc.why)
		})
	}
}

// A server that sets neither name reports an empty path rather than a guess.
// MariaDB derives the file from the host name under datadir in that case, which
// is not something the option file says.
func TestMariadbConf_SlowQueryLogFileIsEmptyWhenUnset(t *testing.T) {
	conf := mariadbConf(t, "mysql_almalinux9_mariadb.toml")

	path := conf.GetSlowQueryLogFile()
	require.NoError(t, path.Error)
	assert.Empty(t, path.Data)
}

// An option no file sets reads null, not zero. max_connections=0 is not a
// configuration a server can run with, so reporting it lets a bounds check pass
// on a server whose real limit is higher — the direction that matters. port is
// the exception: 3306 is what the server uses when no file names one.
func TestMariadbConf_AbsentCountsAreNullNotZero(t *testing.T) {
	conf := mariadbConf(t, "mysql_almalinux9_mariadb.toml")

	for _, tc := range []struct {
		name string
		get  func() *plugin.TValue[int64]
	}{
		{"maxConnections", conf.GetMaxConnections},
		{"serverId", conf.GetServerId},
		{"logWarnings", conf.GetLogWarnings},
		{"expireLogsDays", conf.GetExpireLogsDays},
		{"simplePasswordCheckMinimalLength", conf.GetSimplePasswordCheckMinimalLength},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.get()
			require.NoError(t, v.Error)
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, v.State,
				"an option the files do not set has to read null")
		})
	}

	port := conf.GetPort()
	require.NoError(t, port.Error)
	assert.Equal(t, int64(3306), port.Data, "port keeps the default the server would use")
}

// A count the files do set still reads as a number.
func TestMariadbConf_PresentCountsStillRead(t *testing.T) {
	conf := mariadbConf(t, "mysql_debian13_mariadb.toml")

	// the fixture sets expire_logs_days and leaves max_connections commented
	set := conf.GetExpireLogsDays()
	require.NoError(t, set.Error)
	assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, set.State)
	assert.Equal(t, int64(10), set.Data)

	unset := conf.GetMaxConnections()
	require.NoError(t, unset.Error)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, unset.State,
		"the same fixture leaves max_connections unset, and that has to stay null")
}

// local_infile, symbolic_links and automatic_sp_privileges default to on in
// MariaDB (and the first two in MySQL 5.7), so an unset option reads null:
// false would report LOAD DATA LOCAL disabled on a server that allows it.
// `mysqld --no-defaults --verbose --help` reports all three TRUE on MariaDB
// 10.0 through 11.8.
func TestMariadbConf_DefaultOnBooleansAreNullWhenUnset(t *testing.T) {
	conf := mariadbConf(t, "mysql_almalinux9_mariadb.toml")

	for _, tc := range []struct {
		name string
		get  func() *plugin.TValue[bool]
	}{
		{"localInfile", conf.GetLocalInfile},
		{"symbolicLinks", conf.GetSymbolicLinks},
		{"automaticSpPrivileges", conf.GetAutomaticSpPrivileges},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.get()
			require.NoError(t, v.Error)
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, v.State)
		})
	}

	// A default-off option still reads false.
	skip := conf.GetSkipGrantTables()
	require.NoError(t, skip.Error)
	assert.Equal(t, plugin.StateIsSet, skip.State)
	assert.False(t, skip.Data)
}

// mariadbSweepRuntime builds a MariaDB host from the option files the Ubuntu
// sweep laid down, with the server binary answering --version with banner.
func mariadbSweepRuntime(t *testing.T, banner string, sweepCnf string) *plugin.Runtime {
	t.Helper()
	dir := func(path string) *mock.MockFileData {
		return &mock.MockFileData{Path: path, StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}}
	}
	asset := &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix"}},
	}
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/etc":                      dir("/etc"),
			"/etc/mysql":                dir("/etc/mysql"),
			"/etc/mysql/mariadb.conf.d": dir("/etc/mysql/mariadb.conf.d"),
			"/etc/mysql/my.cnf": {
				Path:    "/etc/mysql/my.cnf",
				Content: "[client-server]\n!includedir /etc/mysql/mariadb.conf.d/\n",
			},
			"/etc/mysql/mariadb.conf.d/99-sweep.cnf": {
				Path:    "/etc/mysql/mariadb.conf.d/99-sweep.cnf",
				Content: sweepCnf,
			},
			"/usr/sbin/mysqld": {Path: "/usr/sbin/mysqld", Content: binaryStrings(banner)},
		},
		Commands: map[string]*mock.Command{
			"mysqld --version": {Command: "mysqld --version", Stdout: banner + "\n"},
		},
	}))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// The server reads the version-suffixed groups for its own version only, and
// [mariadbd] only from 10.4 on. The banner and the expected values are from
// the Ubuntu 20.04 host (MariaDB 10.3.39), where `mysqld --verbose --help`
// reports port 3308 and max_connections 333 with this file in place.
func TestMariadbConf_ServerOptionsFollowTheRunningVersion(t *testing.T) {
	runtime := mariadbSweepRuntime(t,
		"mysqld  Ver 10.3.39-MariaDB-0ubuntu0.20.04.2-log for debian-linux-gnu on x86_64 (Ubuntu 20.04)",
		"[mysqld]\nlocal_infile = 0\n[mariadb]\nport = 3308\n[mariadb-10.3]\nmax_connections = 333\n[mariadb-9.9]\nport = 9998\n[mariadbd]\nskip-name-resolve\n")
	raw, err := CreateResource(runtime, "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)

	port := conf.GetPort()
	require.NoError(t, port.Error)
	assert.Equal(t, int64(3308), port.Data, "[mariadb-9.9] is not read by 10.3")

	maxConn := conf.GetMaxConnections()
	require.NoError(t, maxConn.Error)
	assert.Equal(t, int64(333), maxConn.Data, "[mariadb-10.3] is read by 10.3")

	skip := conf.GetSkipNameResolve()
	require.NoError(t, skip.Error)
	assert.False(t, skip.Data, "10.3 does not read [mariadbd]")

	local := conf.GetLocalInfile()
	require.NoError(t, local.Error)
	assert.Equal(t, plugin.StateIsSet, local.State)
	assert.False(t, local.Data)
}

// A RHEL 7 host with Oracle MySQL 8.0.46, as `mysqld --verbose --help`
// describes it: four default option files and [mysql_cluster]. The server
// merges every file in that order, then its persisted options. Before, only
// /etc/my.cnf was read and [mysql_cluster] was not server scope.
func TestMysqlConf_ReadsWhatTheServerBinaryLists(t *testing.T) {
	file := func(p, content string) *mock.MockFileData {
		return &mock.MockFileData{Path: p, Content: content, StatData: mock.FileInfo{Mode: 0o644}}
	}
	data := &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mysqld":  file("/usr/sbin/mysqld", "ELF"),
			"/etc/my.cnf":       file("/etc/my.cnf", "[mysqld]\ndatadir=/var/lib/mysql\nmax_connections=120\n"),
			"/etc/mysql/my.cnf": file("/etc/mysql/my.cnf", "[mysqld]\nlocal_infile=1\nmax_connections=444\n"),
			"/usr/etc/my.cnf":   file("/usr/etc/my.cnf", "[mysql_cluster]\nskip-show-database\n"),
			"/usr/lib/systemd/system/mysqld.service": file("/usr/lib/systemd/system/mysqld.service",
				"[Service]\nUser=mysql\nExecStart=/usr/sbin/mysqld $MYSQLD_OPTS\n"),
			"/etc/passwd":                    file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nmysql:x:27:27:MySQL Server:/var/lib/mysql:/bin/false\n"),
			"/var/lib/mysql/.my.cnf":         file("/var/lib/mysql/.my.cnf", "[mysqld]\nmax_connections=199\nrequire_secure_transport=OFF\n"),
			"/var/lib/mysql/mysqld-auto.cnf": file("/var/lib/mysql/mysqld-auto.cnf", `{"Version": 2, "mysql_dynamic_variables": {"require_secure_transport": {"Value": "ON"}}}`),
		},
		Commands: map[string]*mock.Command{
			"mysqld --version": {Stdout: "/usr/sbin/mysqld  Ver 8.0.46 for Linux on x86_64 (MySQL Community Server - GPL)\n"},
			"mysqld --verbose --help": {Stdout: "/usr/sbin/mysqld  Ver 8.0.46 for Linux on x86_64 (MySQL Community Server - GPL)\n" +
				"Default options are read from the following files in the given order:\n" +
				"/etc/my.cnf /etc/mysql/my.cnf /usr/etc/my.cnf ~/.my.cnf \n" +
				"The following groups are read: mysql_cluster mysqld server mysqld-8.0\n"},
		},
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "redhat", Family: []string{"redhat", "linux", "unix"}}}, mock.WithData(data))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	raw, err := CreateResource(runtime, "mysql.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMysqlConf)
	f := conf.GetFile()
	require.NoError(t, f.Error)
	assert.Equal(t, "/etc/my.cnf", f.Data.Path.Data)

	opts := serverOptions(t, conf)
	assert.Equal(t, "199", opts["max_connections"], "~/.my.cnf of the server account is read last")
	assert.Equal(t, "1", opts["local_infile"], "/etc/mysql/my.cnf is read after /etc/my.cnf")
	assert.Equal(t, "ON", opts["skip_show_database"], "[mysql_cluster] is server scope when the binary lists it")
	assert.Equal(t, "ON", opts["require_secure_transport"], "persisted options win over every option file")

	files := conf.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, x := range files.Data {
		paths = append(paths, x.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/usr/etc/my.cnf", "/var/lib/mysql/.my.cnf", "/var/lib/mysql/mysqld-auto.cnf"}, paths)
}

// Fedora 44, MariaDB 11.8.8: the binary also reads [mariadb-11] and
// [mariadbd-11], which the version-exact static group list (#11405) left out,
// and [galera], which it read with wsrep off.
func TestMariadbConf_ReadsTheGroupsTheServerBinaryLists(t *testing.T) {
	file := func(p, content string) *mock.MockFileData {
		return &mock.MockFileData{Path: p, Content: content, StatData: mock.FileInfo{Mode: 0o644}}
	}
	data := &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mariadbd":    file("/usr/sbin/mariadbd", "ELF"),
			"/etc/my.cnf":           file("/etc/my.cnf", "[client-server]\n!includedir /etc/my.cnf.d\n"),
			"/etc/my.cnf.d":         {Path: "/etc/my.cnf.d", StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}},
			"/etc/my.cnf.d/zz.cnf":  file("/etc/my.cnf.d/zz.cnf", "[mariadb-11]\nlocal_infile=1\n[mariadbd-11]\nmax_connections=332\n[galera]\nskip-grant-tables\n"),
			"/etc/my.cnf.d/old.cnf": file("/etc/my.cnf.d/old.cnf", "[mariadb-10]\nport=4444\n"),
		},
		Commands: map[string]*mock.Command{
			"mariadbd --version": {Stdout: "/usr/sbin/mariadbd  Ver 11.8.8-MariaDB-log for Linux on x86_64 (MariaDB Server)\n"},
			"mariadbd --verbose --help": {Stdout: "Default options are read from the following files in the given order:\n" +
				"/etc/my.cnf ~/.my.cnf \n" +
				"The following groups are read: mysqld server mysqld-11.8 mariadb mariadb-11.8 mariadb-11 mariadbd mariadbd-11.8 mariadbd-11 client-server galera\n"},
		},
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "fedora", Family: []string{"redhat", "linux", "unix"}}}, mock.WithData(data))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	raw, err := CreateResource(runtime, "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)
	opts := conf.GetServerOptions()
	require.NoError(t, opts.Error)
	assert.Equal(t, "1", opts.Data["local_infile"])
	assert.Equal(t, "332", opts.Data["max_connections"])
	assert.Equal(t, "ON", opts.Data["skip_grant_tables"], "[galera] is read with wsrep off")
	assert.NotContains(t, opts.Data, "port", "[mariadb-10] is another major")
	skip := conf.GetSkipGrantTables()
	require.NoError(t, skip.Error)
	assert.True(t, skip.Data)
}

// openSUSE Leap 16 and SLES 16, MariaDB 11.8.8 with the server stopped. The
// unit starts mysql-systemd-helper, which execs the server with
// --defaults-file=/etc/my.cnf, so the server never reads the mysql account's
// ~/.my.cnf even though `mariadbd --verbose --help` lists it: live,
// max_connections is 120 where --print-defaults reports 199.
func TestMariadbConf_SuseHelperReadsOnlyEtcMyCnf(t *testing.T) {
	file := func(p, content string) *mock.MockFileData {
		return &mock.MockFileData{Path: p, Content: content, StatData: mock.FileInfo{Mode: 0o644}}
	}
	data := &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mariadbd": file("/usr/sbin/mariadbd", "ELF"),
			"/etc/my.cnf":        file("/etc/my.cnf", "[mysqld]\nbind-address = 127.0.0.1\nmax_connections=120\n"),
			"/usr/lib/systemd/system/mariadb.service": file("/usr/lib/systemd/system/mariadb.service",
				"[Service]\nExecStartPre=/usr/libexec/mysql/mysql-systemd-helper  install\n"+
					"ExecStartPre=/usr/libexec/mysql/mysql-systemd-helper  upgrade\n"+
					"ExecStart=/usr/libexec/mysql/mysql-systemd-helper     start\n"+
					"Type=notify\nUser=mysql\nGroup=mysql\n"),
			"/etc/passwd":            file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nmysql:x:60:60:MySQL database admin:/var/lib/mysql:/usr/sbin/nologin\n"),
			"/var/lib/mysql/.my.cnf": file("/var/lib/mysql/.my.cnf", "[mysqld]\nmax_connections=199\nlocal-infile=1\n"),
		},
		Commands: map[string]*mock.Command{
			"mariadbd --version": {Stdout: "/usr/sbin/mariadbd  Ver 11.8.8-MariaDB for Linux on x86_64 (MariaDB package)\n"},
			"mariadbd --verbose --help": {Stdout: "Default options are read from the following files in the given order:\n" +
				"/etc/my.cnf ~/.my.cnf \n" +
				"The following groups are read: mysqld server mysqld-11.8 mariadb mariadb-11.8 mariadb-11 mariadbd mariadbd-11.8 mariadbd-11 client-server galera\n"},
		},
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "opensuse-leap", Family: []string{"suse", "linux", "unix"}}}, mock.WithData(data))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	raw, err := CreateResource(runtime, "mariadb.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMariadbConf)
	opts := conf.GetServerOptions()
	require.NoError(t, opts.Error)
	assert.Equal(t, "120", opts.Data["max_connections"])
	assert.NotContains(t, opts.Data, "local_infile")
	assert.Equal(t, "mysql", opts.Data["user"], "the helper passes --user=mysql")

	files := conf.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, x := range files.Data {
		paths = append(paths, x.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{"/etc/my.cnf"}, paths)
}

// SLES 16 after the mariadb package was removed and Oracle MySQL 8.4.11
// installed: /etc/systemd/system/mysql.service is still an alias to the
// mariadb.service that went with the package, and systemd refuses to load
// mysql.service. The local and sudo filesystems report the dangling link as
// absent and fall through to Oracle's unit in /usr/lib. A filesystem that
// reports it as present cannot read it, and the unit then resolves with no
// User= at all, which must not make root's home the server account's.
func TestServerHome_SkipsDanglingUnitAlias(t *testing.T) {
	mem := afero.NewMemMapFs()
	write := func(p, content string) {
		require.NoError(t, afero.WriteFile(mem, p, []byte(content), 0o644))
	}
	write("/usr/lib/systemd/system/mysql.service", "[Service]\nUser=mysql\nExecStart=/usr/sbin/mysqld $MYSQLD_OPTS\n")
	write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nmysql:x:60:60:MySQL database admin:/var/lib/mysql:/usr/sbin/nologin\n")
	afs := &afero.Afero{Fs: danglingLinkFs{Fs: mem, link: "/etc/systemd/system/mysql.service"}}

	assert.Equal(t, "", serverHome(afs))

	// Without the alias the unit's own account counts.
	assert.Equal(t, "/var/lib/mysql", serverHome(&afero.Afero{Fs: mem}))
}

// danglingLinkFs reports link as present, the way `stat` falls back to the
// link itself, and fails to open it, the way reading through it does.
type danglingLinkFs struct {
	afero.Fs
	link string
}

func (d danglingLinkFs) Stat(name string) (os.FileInfo, error) {
	if name == d.link {
		return &shared.FileInfo{FName: path.Base(name), FMode: os.ModeSymlink | 0o777}, nil
	}
	return d.Fs.Stat(name)
}

func (d danglingLinkFs) Open(name string) (afero.File, error) {
	if name == d.link {
		return nil, os.ErrNotExist
	}
	return d.Fs.Open(name)
}

// Debian 12 with Oracle MySQL 8.4 and /etc/mysql at 0750 root:mysql. As
// non-root, v13 reported no option file and then bindAddress ["*"], port
// 3306 and skipNameResolve false, while mysql.version was set.
func mysqlDeniedRuntime(t *testing.T) *plugin.Runtime {
	return newDeniedDirRuntime(t, &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mysqld":  fileEntry("/usr/sbin/mysqld", "ELF"),
			"/etc/mysql":        dirEntry("/etc/mysql"),
			"/etc/mysql/my.cnf": fileEntry("/etc/mysql/my.cnf", "[mysqld]\nbind-address = 127.0.0.1\nskip-name-resolve\n"),
		},
		Commands: map[string]*mock.Command{
			"mysqld --version": {Command: "mysqld --version", Stdout: "/usr/sbin/mysqld  Ver 8.4.11 for Linux on x86_64 (MySQL Community Server - GPL)\n"},
		},
	}, "/etc/mysql")
}

func TestMysqlRefusedDirReportsNullWithoutStructuredErrors(t *testing.T) {
	withStructuredErrors(t, false)
	raw, err := CreateResource(mysqlDeniedRuntime(t), "mysql.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMysqlConf)
	file := conf.GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data)
	require.NoError(t, conf.GetBindAddress().Error)
	assert.True(t, conf.GetBindAddress().IsNull(), "bindAddress must be null, not [*]: %v", conf.GetBindAddress().Data)
	assert.True(t, conf.GetPort().IsNull(), "port must be null, not 3306")
	assert.True(t, conf.GetSkipNameResolve().IsNull(), "skipNameResolve must be null, not false")
}

func TestMysqlRefusedDirIsForbiddenWithStructuredErrors(t *testing.T) {
	withStructuredErrors(t, true)
	raw, err := CreateResource(mysqlDeniedRuntime(t), "mysql.conf", nil)
	require.NoError(t, err, "id() must not fail the resource")
	conf := raw.(*mqlMysqlConf)
	assert.True(t, errors.Is(conf.GetFile().Error, llx.ErrForbidden), "file: %v", conf.GetFile().Error)
	assert.True(t, errors.Is(conf.GetBindAddress().Error, llx.ErrForbidden))
}

// The refused /etc/mysql belongs to MySQL here, so mariadb.conf, whose
// server is not installed, still reads as absent.
func TestMysqlRefusalDoesNotSpillIntoMariadb(t *testing.T) {
	withStructuredErrors(t, true)
	raw, err := CreateResource(mysqlDeniedRuntime(t), "mariadb.conf", nil)
	require.NoError(t, err)
	file := raw.(*mqlMariadbConf).GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data)
}

// ---------------------------------------------------------------------------
// MySQL not on the target
// ---------------------------------------------------------------------------

// Synthetic: a host with MariaDB and per-user option files, as SLES ships it.
// mysql.conf must not report MySQL's defaults, nor the per-user files MariaDB
// reads.
func TestMysqlConf_IsNullWhenMysqlIsAbsent(t *testing.T) {
	for _, tc := range []struct{ name, serverBin string }{
		{"mariadb host", "/usr/sbin/mariadbd"},
		{"no server", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := CreateResource(userOptionFilesRuntime(t, tc.serverBin), "mysql.conf", nil)
			require.NoError(t, err)
			conf := raw.(*mqlMysqlConf)

			require.NoError(t, conf.GetFile().Error)
			assert.Nil(t, conf.GetFile().Data)
			for name, v := range map[string]interface{ IsNull() bool }{
				"port":            conf.GetPort(),
				"skipNetworking":  conf.GetSkipNetworking(),
				"skipNameResolve": conf.GetSkipNameResolve(),
				"bindAddress":     conf.GetBindAddress(),
				"serverOptions":   conf.GetServerOptions(),
				"userFiles":       conf.GetUserFiles(),
			} {
				assert.True(t, v.IsNull(), "%s must be null", name)
			}
		})
	}
}

// Synthetic: userFiles alone, before any other field resolved the option
// files, is null as well.
func TestMysqlConf_UserFilesAloneIsNullWhenMysqlIsAbsent(t *testing.T) {
	raw, err := CreateResource(userOptionFilesRuntime(t, "/usr/sbin/mariadbd"), "mysql.conf", nil)
	require.NoError(t, err)
	userFiles := raw.(*mqlMysqlConf).GetUserFiles()
	require.NoError(t, userFiles.Error)
	assert.True(t, userFiles.IsNull())
}

// Synthetic: a MySQL server binary without any option file runs on its
// built-in defaults, which are what the fields report.
func TestMysqlConf_ServerWithoutOptionFileReportsDefaults(t *testing.T) {
	runtime := newDeniedDirRuntime(t, &mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/usr/sbin/mysqld": fileEntry("/usr/sbin/mysqld", "ELF"),
		},
		Commands: map[string]*mock.Command{
			"mysqld --version": {Command: "mysqld --version", Stdout: "/usr/sbin/mysqld  Ver 8.4.11 for Linux on x86_64 (MySQL Community Server - GPL)\n"},
		},
	})
	raw, err := CreateResource(runtime, "mysql.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlMysqlConf)
	assert.Nil(t, conf.GetFile().Data)
	assert.Equal(t, int64(3306), conf.GetPort().Data)
	assert.False(t, conf.GetPort().IsNull())
}

func mysqlConfAtPath(t *testing.T, runtime *plugin.Runtime, p string) *mqlMysqlConf {
	t.Helper()
	raw, err := NewResource(runtime, "mysql.conf", map[string]*llx.RawData{"path": llx.StringData(p)})
	require.NoError(t, err)
	return raw.(*mqlMysqlConf)
}

// Synthetic: an explicit path that does not exist is a not-found error with
// structured errors on, not an empty file running on defaults.
func TestMysqlConf_MissingExplicitPathIsNotFound(t *testing.T) {
	withStructuredErrors(t, true)
	conf := mysqlConfAtPath(t, mycnfRuntime(t, "mysql_oracle80.toml"), "/etc/does-not-exist.cnf")

	port := conf.GetPort()
	assert.True(t, errors.Is(port.Error, llx.ErrNotFound), "port: %v (%v)", port.Error, port.Data)
	assert.True(t, errors.Is(conf.GetSkipNetworking().Error, llx.ErrNotFound))
}

// Synthetic: without structured errors the missing path reports its fields
// null. userFiles does not come from that file and is still listed.
func TestMysqlConf_MissingExplicitPathIsNullWithoutStructuredErrors(t *testing.T) {
	withStructuredErrors(t, false)
	conf := mysqlConfAtPath(t, userOptionFilesRuntime(t, "/usr/sbin/mysqld"), "/etc/does-not-exist.cnf")

	port := conf.GetPort()
	require.NoError(t, port.Error)
	assert.True(t, port.IsNull(), "port must be null, not %d", port.Data)
	assert.True(t, conf.GetSkipNetworking().IsNull())
	userFiles := conf.GetUserFiles()
	require.NoError(t, userFiles.Error)
	assert.Len(t, userFiles.Data, 2)
}
