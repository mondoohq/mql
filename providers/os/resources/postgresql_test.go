// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/postgresql"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
	"go.mondoo.com/mql/utils/syncx"
)

// confNotFound builds the state file() leaves behind when no postgresql.conf
// exists anywhere on the host: File marked set+null.
func confNotFound() *mqlPostgresqlConf {
	s := &mqlPostgresqlConf{}
	s.File = plugin.TValue[*mqlFile]{State: plugin.StateIsSet | plugin.StateIsNull}
	return s
}

// confPresent builds the state for a config file that exists but omits every
// directive. PostgreSQL's documented defaults DO apply here, so the accessors
// must keep returning them.
func confPresent() *mqlPostgresqlConf {
	s := &mqlPostgresqlConf{}
	s.File = plugin.TValue[*mqlFile]{Data: &mqlFile{}, State: plugin.StateIsSet}
	return s
}

// With no config file at all there is nothing to default from. Reporting
// port 5432 / listenAddresses ["localhost"] / sslEnabled false describes a
// posture nobody configured, and lets a "does not listen on *" assertion pass
// against a host where PostgreSQL was never set up.
func TestPostgresqlConfNoFileReturnsNull(t *testing.T) {
	empty := map[string]any{}

	t.Run("port", func(t *testing.T) {
		s := confNotFound()
		v, err := s.port(empty)
		assert.NoError(t, err)
		assert.Equal(t, int64(0), v)
		assert.True(t, s.Port.State&plugin.StateIsNull != 0, "port must be null, not 5432")
	})

	t.Run("listenAddresses", func(t *testing.T) {
		s := confNotFound()
		v, err := s.listenAddresses(empty)
		assert.NoError(t, err)
		assert.Nil(t, v)
		assert.True(t, s.ListenAddresses.State&plugin.StateIsNull != 0,
			"listenAddresses must be null, not [localhost]")
	})

	t.Run("sslEnabled", func(t *testing.T) {
		s := confNotFound()
		v, err := s.sslEnabled(empty)
		assert.NoError(t, err)
		assert.False(t, v)
		assert.True(t, s.SslEnabled.State&plugin.StateIsNull != 0,
			"sslEnabled must be null; false reads as a real finding")
	})

	t.Run("loggingCollector", func(t *testing.T) {
		s := confNotFound()
		_, err := s.loggingCollector(empty)
		assert.NoError(t, err)
		assert.True(t, s.LoggingCollector.State&plugin.StateIsNull != 0)
	})

	t.Run("logConnections", func(t *testing.T) {
		s := confNotFound()
		_, err := s.logConnections(empty)
		assert.NoError(t, err)
		assert.True(t, s.LogConnections.State&plugin.StateIsNull != 0)
	})

	t.Run("dataDirectory", func(t *testing.T) {
		s := confNotFound()
		v, err := s.dataDirectory(empty)
		assert.NoError(t, err)
		assert.Equal(t, "", v)
		assert.True(t, s.DataDirectory.State&plugin.StateIsNull != 0)
	})

	t.Run("sharedPreloadLibraries", func(t *testing.T) {
		s := confNotFound()
		v, err := s.sharedPreloadLibraries(empty)
		assert.NoError(t, err)
		assert.Nil(t, v)
		assert.True(t, s.SharedPreloadLibraries.State&plugin.StateIsNull != 0)
	})
}

// The documented defaults are still correct when the file exists and simply
// does not mention the directive. This is the behaviour the guard must not
// break.
func TestPostgresqlConfPresentButEmptyKeepsDefaults(t *testing.T) {
	empty := map[string]any{}

	s := confPresent()
	port, err := s.port(empty)
	assert.NoError(t, err)
	assert.Equal(t, int64(5432), port, "a present file with no port directive still defaults")
	assert.True(t, s.Port.State&plugin.StateIsNull == 0, "and is not null")

	s = confPresent()
	addrs, err := s.listenAddresses(empty)
	assert.NoError(t, err)
	assert.Equal(t, []any{"localhost"}, addrs)

	s = confPresent()
	ssl, err := s.sslEnabled(empty)
	assert.NoError(t, err)
	assert.False(t, ssl, "ssl is genuinely off when the file omits it")
	assert.True(t, s.SslEnabled.State&plugin.StateIsNull == 0)
}

// A directive that IS present must win regardless.
func TestPostgresqlConfPresentWithValues(t *testing.T) {
	s := confPresent()
	port, err := s.port(map[string]any{"port": "6543"})
	assert.NoError(t, err)
	assert.Equal(t, int64(6543), port)

	s = confPresent()
	ssl, err := s.sslEnabled(map[string]any{"ssl": "on"})
	assert.NoError(t, err)
	assert.True(t, ssl)
}

func TestPostgresqlConfSslGroups(t *testing.T) {
	// Synthetic: no postgresql.conf; no target showed this.
	s := confNotFound()
	groups, err := s.sslGroups(map[string]any{})
	assert.NoError(t, err)
	assert.Nil(t, groups)
	assert.True(t, s.SslGroups.State&plugin.StateIsNull != 0)

	// Measured: postgres:17 (17.12) with ssl_ecdh_curve = 'secp384r1', where
	// SHOW ssl_ecdh_curve answered secp384r1, 2026-12-03.
	s = confPresent()
	groups, err = s.sslGroups(map[string]any{"ssl_ecdh_curve": "secp384r1"})
	assert.NoError(t, err)
	assert.Equal(t, []any{"secp384r1"}, groups)

	// Measured: postgres:18 (18.7) with ssl_groups =
	// 'X25519MLKEM768:X25519:prime256v1', where SHOW ssl_groups answered the
	// same, 2026-12-03.
	s = confPresent()
	groups, err = s.sslGroups(map[string]any{"ssl_groups": "X25519MLKEM768:X25519:prime256v1"})
	assert.NoError(t, err)
	assert.Equal(t, []any{"X25519MLKEM768", "X25519", "prime256v1"}, groups)

	// Measured: postgres:18 and postgres:17 with neither set, 2026-12-03.
	s = confPresent()
	groups, err = s.sslGroups(map[string]any{})
	assert.NoError(t, err)
	assert.Empty(t, groups)
	assert.True(t, s.SslGroups.State&plugin.StateIsNull == 0)
}

func TestPostgresqlConfSslMaxProtocolVersion(t *testing.T) {
	// Synthetic: no postgresql.conf; no target showed this.
	s := confNotFound()
	_, err := s.sslMaxProtocolVersion(map[string]any{})
	assert.NoError(t, err)
	assert.True(t, s.SslMaxProtocolVersion.State&plugin.StateIsNull != 0)

	// Measured: postgres:17 with ssl_max_protocol_version = 'TLSv1.2', 2026-12-03.
	s = confPresent()
	v, err := s.sslMaxProtocolVersion(map[string]any{"ssl_max_protocol_version": "TLSv1.2", "ssl_min_protocol_version": "TLSv1"})
	assert.NoError(t, err)
	assert.Equal(t, "TLSv1.2", v)
}

// findPg runs findPostgresqlConfigFile on a filesystem that cannot refuse.
func findPg(t *testing.T, fs afero.Fs, name string) string {
	t.Helper()
	p, err := findPostgresqlConfigFile(fs, name)
	require.NoError(t, err)
	return p
}

// pgFs builds an in-memory filesystem holding exactly the given config files.
func pgFs(t *testing.T, paths ...string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	for _, p := range paths {
		require.NoError(t, afero.WriteFile(fs, p, []byte("# test\n"), 0o644))
	}
	return fs
}

// The search path used to enumerate majors by hand and stopped at 17, so a
// PostgreSQL 18 host resolved no config at all and every directive read as
// unset — with no error to say why. 19 lands around Sept 2026 and would have
// broken it again, which is why the version-stamped groups are globbed.
func TestPostgresqlFindsCurrentMajor(t *testing.T) {
	t.Run("debian layout", func(t *testing.T) {
		fs := pgFs(t, "/etc/postgresql/18/main/postgresql.conf")
		assert.Equal(t, "/etc/postgresql/18/main/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))
	})

	t.Run("rhel layout", func(t *testing.T) {
		fs := pgFs(t, "/var/lib/pgsql/18/data/postgresql.conf")
		assert.Equal(t, "/var/lib/pgsql/18/data/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))
	})

	t.Run("hba and ident use the same search", func(t *testing.T) {
		fs := pgFs(t,
			"/etc/postgresql/18/main/pg_hba.conf",
			"/etc/postgresql/18/main/pg_ident.conf",
		)
		assert.Equal(t, "/etc/postgresql/18/main/pg_hba.conf",
			findPg(t, fs, "pg_hba.conf"))
		assert.Equal(t, "/etc/postgresql/18/main/pg_ident.conf",
			findPg(t, fs, "pg_ident.conf"))
	})
}

// postgresql17-server on FreeBSD 14.5: `service postgresql initdb` creates
// /var/db/postgres/data17 and keeps all three config files in it.
func TestPostgresqlFreeBSDLayout(t *testing.T) {
	fs := pgFs(t,
		"/var/db/postgres/data17/postgresql.conf",
		"/var/db/postgres/data17/pg_hba.conf",
		"/var/db/postgres/data17/pg_ident.conf",
	)
	for _, name := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf"} {
		assert.Equal(t, "/var/db/postgres/data17/"+name, findPg(t, fs, name))
	}

	t.Run("the newest cluster wins, 9.x suffixes rank as major 9", func(t *testing.T) {
		fs := pgFs(t,
			"/var/db/postgres/data96/postgresql.conf",
			"/var/db/postgres/data16/postgresql.conf",
			"/var/db/postgres/data18/postgresql.conf",
		)
		assert.Equal(t, "/var/db/postgres/data18/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))

		fs = pgFs(t,
			"/var/db/postgres/data96/postgresql.conf",
			"/var/db/postgres/data10/postgresql.conf",
		)
		assert.Equal(t, "/var/db/postgres/data10/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))
	})

	t.Run("a directory without a version is not a candidate", func(t *testing.T) {
		fs := pgFs(t, "/var/db/postgres/data_old/postgresql.conf")
		assert.Equal(t, "", findPg(t, fs, "postgresql.conf"))
	})
}

// A host carrying several clusters resolves to the newest, the way the old
// descending enumeration did.
func TestPostgresqlPrefersHighestMajor(t *testing.T) {
	fs := pgFs(t,
		"/etc/postgresql/17/main/postgresql.conf",
		"/etc/postgresql/18/main/postgresql.conf",
	)
	assert.Equal(t, "/etc/postgresql/18/main/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))
}

// Glob results arrive in lexicographic order, where "9" sorts above "17".
// /etc/postgresql/9/main still exists on long-lived hosts, so the ordering
// must compare majors as integers. This test fails if anyone sorts strings.
func TestPostgresqlMajorSortIsNumericNotLexical(t *testing.T) {
	fs := pgFs(t,
		"/etc/postgresql/9/main/postgresql.conf",
		"/etc/postgresql/17/main/postgresql.conf",
	)
	assert.Equal(t, "/etc/postgresql/17/main/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))

	fs = pgFs(t,
		"/var/lib/pgsql/9/data/postgresql.conf",
		"/var/lib/pgsql/13/data/postgresql.conf",
	)
	assert.Equal(t, "/var/lib/pgsql/13/data/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))
}

// An operator's backup copy under /etc/postgresql has no integer major.
// It must be skipped, not parsed as major 0 and not blow up the search.
func TestPostgresqlNonNumericDirectoryIsSkipped(t *testing.T) {
	t.Run("skipped in favour of a real cluster", func(t *testing.T) {
		fs := pgFs(t,
			"/etc/postgresql/backup/main/postgresql.conf",
			"/etc/postgresql/16/main/postgresql.conf",
		)
		assert.Equal(t, "/etc/postgresql/16/main/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))
	})

	t.Run("never offered as a candidate", func(t *testing.T) {
		fs := pgFs(t, "/etc/postgresql/backup/main/postgresql.conf")
		assert.Equal(t, "", findPg(t, fs, "postgresql.conf"))
		assert.NotContains(t, postgresqlConfigSearchPaths(fs, "postgresql.conf"),
			"/etc/postgresql/backup/main/postgresql.conf")
	})
}

// Debian names a cluster at creation (pg_createcluster 15 prod) or later
// (pg_renamecluster 15 main prod, Debian 12 with PostgreSQL 15), and its
// config then lives in /etc/postgresql/15/prod. Looking only for "main" found
// nothing, so every postgresql.* field was null and hba rules were empty:
// rules.none(authMethod == "trust") passed. Fails if the search only globs
// the "main" cluster.
func TestPostgresqlFindsDebianClusterNotNamedMain(t *testing.T) {
	t.Run("a renamed cluster is found", func(t *testing.T) {
		fs := pgFs(t,
			"/etc/postgresql/15/prod/postgresql.conf",
			"/etc/postgresql/15/prod/pg_hba.conf",
			"/etc/postgresql/15/prod/pg_ident.conf",
		)
		for _, name := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf"} {
			assert.Equal(t, "/etc/postgresql/15/prod/"+name, findPg(t, fs, name))
		}
	})

	// A "main" cluster keeps winning over other clusters, of any version, so
	// a host that resolved to 15/main before still does. Fails if the other
	// clusters are merged into the main group's version ranking.
	t.Run("main still wins", func(t *testing.T) {
		fs := pgFs(t,
			"/etc/postgresql/15/main/postgresql.conf",
			"/etc/postgresql/15/second/postgresql.conf",
			"/etc/postgresql/18/second/postgresql.conf",
		)
		assert.Equal(t, "/etc/postgresql/15/main/postgresql.conf",
			findPg(t, fs, "postgresql.conf"))
	})

	// Without a main cluster: highest version first, then cluster name.
	// Fails if the other clusters are not ranked by version, or if a
	// directory that is not a version is offered.
	t.Run("other clusters by version then name", func(t *testing.T) {
		fs := pgFs(t,
			"/etc/postgresql/15/zeta/postgresql.conf",
			"/etc/postgresql/15/alpha/postgresql.conf",
			"/etc/postgresql/16/prod/postgresql.conf",
			"/etc/postgresql/16/beta/postgresql.conf",
			"/etc/postgresql/backup/prod/postgresql.conf",
		)
		paths := postgresqlConfigSearchPaths(fs, "postgresql.conf")
		assert.Equal(t, []string{
			"/etc/postgresql/16/beta/postgresql.conf",
			"/etc/postgresql/16/prod/postgresql.conf",
			"/etc/postgresql/15/alpha/postgresql.conf",
			"/etc/postgresql/15/zeta/postgresql.conf",
		}, paths[:4])
		assert.NotContains(t, paths, "/etc/postgresql/backup/prod/postgresql.conf")
	})
}

// The version-less layouts — container images, an initdb default, homebrew —
// are what the glob does NOT cover, and they still have to resolve.
func TestPostgresqlVersionlessPathsStillResolve(t *testing.T) {
	for _, p := range []string{
		"/var/lib/postgresql/data/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.conf",
		"/usr/local/var/postgres/postgresql.conf",
		"/usr/local/pgsql/data/postgresql.conf",
	} {
		t.Run(p, func(t *testing.T) {
			assert.Equal(t, p, findPg(t, pgFs(t, p), "postgresql.conf"))
		})
	}
}

// The official image moved PGDATA to /var/lib/postgresql/<MAJOR>/docker in
// PostgreSQL 18, and every config file lives in the data directory.
func TestPostgresqlOfficialImageVersionedDataDirectory(t *testing.T) {
	for _, name := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf"} {
		t.Run(name, func(t *testing.T) {
			p := "/var/lib/postgresql/18/docker/" + name
			assert.Equal(t, p, findPg(t, pgFs(t, p), name))
		})
	}
}

// The version-stamped groups keep the precedence the flat list gave them:
// /etc/postgresql beats the version-less paths, which beat /var/lib/pgsql/<N>.
func TestPostgresqlSearchOrderIsPreserved(t *testing.T) {
	fs := pgFs(t,
		"/etc/postgresql/16/main/postgresql.conf",
		"/var/lib/postgresql/data/postgresql.conf",
		"/var/lib/postgresql/18/docker/postgresql.conf",
		"/var/lib/pgsql/18/data/postgresql.conf",
		"/usr/local/pgsql/data/postgresql.conf",
	)
	assert.Equal(t, []string{
		"/etc/postgresql/16/main/postgresql.conf",
		"/var/lib/postgresql/data/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.conf",
		"/opt/freeware/var/lib/pgsql/data/postgresql.conf",
		"/var/lib/postgresql/18/docker/postgresql.conf",
		"/var/lib/pgsql/18/data/postgresql.conf",
		"/opt/homebrew/var/postgres/postgresql.conf",
		"/usr/local/var/postgres/postgresql.conf",
		"/usr/local/pgsql/data/postgresql.conf",
	}, postgresqlConfigSearchPaths(fs, "postgresql.conf"))
}

// A filesystem that cannot be globbed must degrade to the version-less paths
// rather than panicking, matching what the hardcoded list did.
func TestPostgresqlNilFilesystemDoesNotPanic(t *testing.T) {
	assert.Equal(t, []string{
		"/var/lib/postgresql/data/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.conf",
		"/opt/freeware/var/lib/pgsql/data/postgresql.conf",
		"/opt/homebrew/var/postgres/postgresql.conf",
		"/usr/local/var/postgres/postgresql.conf",
		"/usr/local/pgsql/data/postgresql.conf",
	}, postgresqlConfigSearchPaths(nil, "postgresql.conf"))
}

// Homebrew's versioned formulae initialize <prefix>/var/postgresql@<N>.
// Measured: postgresql@17 on macOS 26.6.2 and 27.2 VMs, 2026-12-05.
// Synthetic: a second major and the Intel prefix, ranked highest first per
// prefix, and a directory whose suffix is not a version. Fails if
// homebrewPostgresqlPaths is not consulted.
func TestPostgresqlHomebrewSearchPaths(t *testing.T) {
	fs := pgFs(t,
		"/opt/homebrew/var/postgresql@17/pg_hba.conf",
		"/opt/homebrew/var/postgresql@18/pg_hba.conf",
		"/opt/homebrew/var/postgresql@backup/pg_hba.conf",
		"/usr/local/var/postgresql@16/pg_hba.conf",
	)
	assert.Equal(t, []string{
		"/opt/homebrew/var/postgresql@18/pg_hba.conf",
		"/opt/homebrew/var/postgresql@17/pg_hba.conf",
		"/usr/local/var/postgresql@16/pg_hba.conf",
	}, homebrewPostgresqlPaths(fs, "pg_hba.conf"))

	path, err := findPostgresqlConfigFile(pgFs(t, "/opt/homebrew/var/postgresql@17/pg_hba.conf"), "pg_hba.conf")
	require.NoError(t, err)
	assert.Equal(t, "/opt/homebrew/var/postgresql@17/pg_hba.conf", path)
}

// Ubuntu 16.04 ships PostgreSQL 9.5 in /etc/postgresql/9.5/main. Before
// PostgreSQL 10 the major version had two parts, and an integer-only parse
// of the directory name skipped it, so every postgresql resource read empty
// on that host. Fails if postgresqlVersionRank rejects dotted versions.
func TestPostgresqlFindsPre10Layout(t *testing.T) {
	for _, name := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf"} {
		fs := pgFs(t, "/etc/postgresql/9.5/main/"+name)
		assert.Equal(t, "/etc/postgresql/9.5/main/"+name, findPg(t, fs, name))
	}

	fs := pgFs(t, "/var/lib/pgsql/9.6/data/postgresql.conf")
	assert.Equal(t, "/var/lib/pgsql/9.6/data/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))
}

// Side-by-side clusters across the 9.x/10 boundary: 9.6 is newer than 9.5,
// and 10 is newer than both.
func TestPostgresqlPre10VersionOrdering(t *testing.T) {
	fs := pgFs(t,
		"/etc/postgresql/9.5/main/postgresql.conf",
		"/etc/postgresql/9.6/main/postgresql.conf",
	)
	assert.Equal(t, "/etc/postgresql/9.6/main/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))

	fs = pgFs(t,
		"/etc/postgresql/9.6/main/postgresql.conf",
		"/etc/postgresql/10/main/postgresql.conf",
	)
	assert.Equal(t, "/etc/postgresql/10/main/postgresql.conf",
		findPg(t, fs, "postgresql.conf"))
}

func TestPostgresqlVersionRank(t *testing.T) {
	for _, tc := range []struct {
		in   string
		rank int
		ok   bool
	}{
		{"18", 1800, true},
		{"9.5", 905, true},
		{"9.6", 906, true},
		{"backup", 0, false},
		{"9.", 0, false},
		{".5", 0, false},
		{"9.5.1", 0, false},
		{"0", 0, false},
	} {
		rank, ok := postgresqlVersionRank(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.rank, rank, tc.in)
	}
}

// With no pg_hba.conf or pg_ident.conf found, rules and mappings are null.
// An empty list made `postgresql.hba.rules.none(authMethod == "trust")`
// pass on a host nothing was read from. Fails if rules()/mappings() go back
// to returning an empty list for a nil file.
func TestPostgresqlHbaIdentNoFileIsNull(t *testing.T) {
	hba := &mqlPostgresqlHba{}
	rules, err := hba.rules(nil)
	require.NoError(t, err)
	assert.Nil(t, rules)
	assert.True(t, hba.Rules.State&plugin.StateIsNull != 0, "rules must be null, not []")

	ident := &mqlPostgresqlIdent{}
	mappings, err := ident.mappings(nil)
	require.NoError(t, err)
	assert.Nil(t, mappings)
	assert.True(t, ident.Mappings.State&plugin.StateIsNull != 0, "mappings must be null, not []")
}

// An explicit path that points nowhere is the same absence as no file found:
// null, not an error and not an empty list.
func TestPostgresqlHbaIdentMissingExplicitPathIsNull(t *testing.T) {
	missing := func() *mqlFile {
		f := &mqlFile{}
		f.Path = plugin.TValue[string]{Data: "/etc/postgresql/nope/pg_hba.conf", State: plugin.StateIsSet}
		f.Exists = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
		return f
	}

	hba := &mqlPostgresqlHba{}
	rules, err := hba.rules(missing())
	require.NoError(t, err)
	assert.Nil(t, rules)
	assert.True(t, hba.Rules.State&plugin.StateIsNull != 0, "rules must be null")

	ident := &mqlPostgresqlIdent{}
	mappings, err := ident.mappings(missing())
	require.NoError(t, err)
	assert.Nil(t, mappings)
	assert.True(t, ident.Mappings.State&plugin.StateIsNull != 0, "mappings must be null")
}

// refusingFs answers EACCES for every path under denied, the way stat does
// for the scanning user when a parent directory is 0700 postgres (RHEL's
// /var/lib/pgsql).
type refusingFs struct {
	afero.Fs
	denied string
}

func (r refusingFs) Stat(name string) (os.FileInfo, error) {
	if strings.HasPrefix(name, r.denied+"/") {
		return nil, &os.PathError{Op: "stat", Path: name, Err: syscall.EACCES}
	}
	return r.Fs.Stat(name)
}

func pgStructuredErrors(t *testing.T) {
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

// A non-root scan of a RHEL host cannot stat anything under /var/lib/pgsql.
// That is a refusal, not a host without PostgreSQL: reading it as absent made
// every postgresql.* field null and pg_hba rules empty. Fails if the walk
// skips a refused candidate under structured errors.
func TestPostgresqlRefusedCandidateIsAnError(t *testing.T) {
	fs := refusingFs{Fs: pgFs(t, "/var/lib/pgsql/data/postgresql.conf"), denied: "/var/lib/pgsql"}

	p, err := findPostgresqlConfigFile(fs, "postgresql.conf")
	require.NoError(t, err, "v13 skips a refused candidate")
	assert.Equal(t, "", p)

	pgStructuredErrors(t)
	_, err = findPostgresqlConfigFile(fs, "postgresql.conf")
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.ErrorIs(t, err, os.ErrPermission)
}

// A file found before the refused candidate still wins, so a Debian host
// whose config is world-readable under /etc never hits the refusal.
func TestPostgresqlRefusalOnlyWhenReached(t *testing.T) {
	pgStructuredErrors(t)
	fs := refusingFs{Fs: pgFs(t, "/etc/postgresql/16/main/postgresql.conf"), denied: "/var/lib/postgresql"}
	p, err := findPostgresqlConfigFile(fs, "postgresql.conf", "/var/lib/postgresql/16/main/postgresql.conf")
	require.Error(t, err, "a preferred candidate is probed first")
	assert.Equal(t, "", p)

	p, err = findPostgresqlConfigFile(fs, "postgresql.conf")
	require.NoError(t, err)
	assert.Equal(t, "/etc/postgresql/16/main/postgresql.conf", p)
}

// A data directory relocated with a systemd drop-in (Environment=PGDATA=...)
// is probed before the well-known paths, so a stale default cluster does not
// win. Fails if preferred candidates are appended instead of prepended.
func TestPostgresqlPreferredCandidateWins(t *testing.T) {
	fs := pgFs(t, "/var/lib/pgsql/data/postgresql.conf", "/srv/pgdata/postgresql.conf")
	p, err := findPostgresqlConfigFile(fs, "postgresql.conf", "/srv/pgdata/postgresql.conf")
	require.NoError(t, err)
	assert.Equal(t, "/srv/pgdata/postgresql.conf", p)

	// A preferred candidate that is not there falls through.
	p, err = findPostgresqlConfigFile(fs, "postgresql.conf", "/srv/gone/postgresql.conf")
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/pgsql/data/postgresql.conf", p)
}

// Running postmasters come first, then systemd units, each in the order the
// well-known search paths give them. Fails if the ranking is dropped (the
// PGDG unit would then win over the distro default on a host with both).
func TestPostgresqlPreferredConfigsOrder(t *testing.T) {
	fs := pgFs(t,
		"/etc/postgresql/14/main/postgresql.conf",
		"/etc/postgresql/16/main/postgresql.conf",
		"/var/lib/pgsql/17/data/postgresql.conf",
	)
	running := []postgresql.Instance{
		{DataDir: "/srv/other"},
		{DataDir: "/var/lib/postgresql/14/main", Settings: map[string]string{"config_file": "/etc/postgresql/14/main/postgresql.conf"}},
		{DataDir: "/var/lib/postgresql/16/main", Settings: map[string]string{"config_file": "/etc/postgresql/16/main/postgresql.conf"}},
	}
	// systemctl lists unit files by name, so PGDG's postgresql-17.service
	// comes before the distro's postgresql.service.
	units := []postgresql.Instance{
		{DataDir: "/srv/pgdata"},
		{DataDir: "/var/lib/pgsql/17/data"},
		{DataDir: "/var/lib/pgsql/data"},
	}
	assert.Equal(t, []string{
		"/etc/postgresql/16/main/postgresql.conf",
		"/etc/postgresql/14/main/postgresql.conf",
		"/srv/other/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.conf",
		"/var/lib/pgsql/17/data/postgresql.conf",
		"/srv/pgdata/postgresql.conf",
	}, postgresqlPreferredConfigs(fs, running, units))
}

func TestPostgresqlHomes(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	assert.Nil(t, postgresqlHomes(afs), "no /etc/passwd")

	// SLES 15 SP7
	require.NoError(t, afs.WriteFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"+
		"postgresql:x:473:473:not the server account:/srv/other:/bin/false\n"+
		"postgres:x:472:472:PostgreSQL Server:/var/lib/pgsql:/bin/bash\n"), 0o644))
	assert.Equal(t, map[string]string{"postgres": "/var/lib/pgsql"}, postgresqlHomes(afs))
}

func pgAutoConfRuntime(t *testing.T, files map[string]string) *plugin.Runtime {
	t.Helper()
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}}
	for p, c := range files {
		data.Files[p] = &mock.MockFileData{Path: p, Content: c, StatData: mock.FileInfo{Mode: 0o644}}
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux"}}}, mock.WithData(data))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// Ubuntu 24.04, PostgreSQL 18: ALTER SYSTEM SET ssl = off and
// password_encryption = md5, then pg_reload_conf(). The server runs with ssl
// off and md5 (pg_settings source "configuration file",
// sourcefile postgresql.auto.conf), while postgresql.conf still says ssl = on.
func TestPostgresqlConfAppliesAutoConf(t *testing.T) {
	runtime := pgAutoConfRuntime(t, map[string]string{
		"/etc/postgresql/18/main/postgresql.conf":          "data_directory = '/var/lib/postgresql/18/main'\nssl = on\npassword_encryption = scram-sha-256\nport = 5443\n",
		"/var/lib/postgresql/18/main/postgresql.auto.conf": "# Do not edit this file manually!\n# It will be overwritten by the ALTER SYSTEM command.\nssl = 'off'\npassword_encryption = 'md5'\n",
	})
	raw, err := NewResource(runtime, "postgresql.conf", map[string]*llx.RawData{"path": llx.StringData("/etc/postgresql/18/main/postgresql.conf")})
	require.NoError(t, err)
	conf := raw.(*mqlPostgresqlConf)

	ssl := conf.GetSslEnabled()
	require.NoError(t, ssl.Error)
	assert.False(t, ssl.Data, "ALTER SYSTEM SET ssl = off wins over postgresql.conf")
	assert.Equal(t, "md5", conf.GetPasswordEncryption().Data)
	assert.Equal(t, int64(5443), conf.GetPort().Data, "settings auto.conf does not set stay")

	files := conf.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{"/etc/postgresql/18/main/postgresql.conf", "/var/lib/postgresql/18/main/postgresql.auto.conf"}, paths)
}

// RHEL keeps postgresql.conf in the data directory and sets no
// data_directory, so postgresql.auto.conf sits next to it.
func TestPostgresqlConfAutoConfNextToConfWithoutDataDirectory(t *testing.T) {
	runtime := pgAutoConfRuntime(t, map[string]string{
		"/var/lib/pgsql/data/postgresql.conf":      "ssl = on\n",
		"/var/lib/pgsql/data/postgresql.auto.conf": "ssl = 'off'\n",
	})
	raw, err := NewResource(runtime, "postgresql.conf", map[string]*llx.RawData{"path": llx.StringData("/var/lib/pgsql/data/postgresql.conf")})
	require.NoError(t, err)
	assert.False(t, raw.(*mqlPostgresqlConf).GetSslEnabled().Data)
}

// No ALTER SYSTEM ever ran: there is no postgresql.auto.conf, and nothing
// changes.
func TestPostgresqlConfWithoutAutoConf(t *testing.T) {
	runtime := pgAutoConfRuntime(t, map[string]string{
		"/var/lib/pgsql/data/postgresql.conf": "ssl = on\n",
	})
	raw, err := NewResource(runtime, "postgresql.conf", map[string]*llx.RawData{"path": llx.StringData("/var/lib/pgsql/data/postgresql.conf")})
	require.NoError(t, err)
	conf := raw.(*mqlPostgresqlConf)
	ssl := conf.GetSslEnabled()
	require.NoError(t, ssl.Error)
	assert.True(t, ssl.Data)
	assert.Len(t, conf.GetFiles().Data, 1)
}

// Debian 12, PostgreSQL 15, /etc/postgresql/15/main at 0750 postgres. The
// refusal was already a Forbidden error under structured errors, but it was
// raised while the resource was created, and an error there reaches the
// caller as "rpc error: code = Unknown", without its kind.
func TestPostgresqlRefusalSurvivesResourceCreation(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
		"/etc/postgresql":                         dirEntry("/etc/postgresql"),
		"/etc/postgresql/15":                      dirEntry("/etc/postgresql/15"),
		"/etc/postgresql/15/main":                 dirEntry("/etc/postgresql/15/main"),
		"/etc/postgresql/15/main/postgresql.conf": fileEntry("/etc/postgresql/15/main/postgresql.conf", "port = 5432\n"),
	}}, "/etc/postgresql/15/main")

	raw, err := CreateResource(runtime, "postgresql.conf", nil)
	require.NoError(t, err)
	file := raw.(*mqlPostgresqlConf).GetFile()
	assert.True(t, errors.Is(file.Error, llx.ErrForbidden), "file: %v", file.Error)
}

func pgHbaPath(t *testing.T, rt *plugin.Runtime) string {
	t.Helper()
	raw, err := CreateResource(rt, "postgresql.hba", nil)
	require.NoError(t, err)
	file := raw.(*mqlPostgresqlHba).GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	return file.Data.Path.Data
}

// A server started with -c config_file outside its data directory reads
// pg_hba.conf from -D, not from beside config_file.
// Measured: postgres:16 (16.16) started as `postgres -D
// /var/lib/postgresql/data -c config_file=/etc/pgext/postgresql.conf` with a
// trust rule in /etc/pgext/pg_hba.conf, 2026-12-04. `show hba_file` answered
// /var/lib/postgresql/data/pg_hba.conf.
func TestPostgresqlHbaExternalConfigFileUsesDataDirectory(t *testing.T) {
	files := map[string]string{
		"/proc/1/cmdline":                          "postgres\x00-D\x00/var/lib/postgresql/data\x00-c\x00config_file=/etc/pgext/postgresql.conf\x00",
		"/etc/pgext/postgresql.conf":               "#hba_file = 'ConfigDir/pg_hba.conf'\n",
		"/etc/pgext/pg_hba.conf":                   "host all all 0.0.0.0/0 trust\n",
		"/var/lib/postgresql/data/PG_VERSION":      "16\n",
		"/var/lib/postgresql/data/pg_hba.conf":     "local all all trust\nhost all all all scram-sha-256\n",
		"/var/lib/postgresql/data/pg_ident.conf":   "",
		"/var/lib/postgresql/data/postgresql.conf": "",
	}
	rt := newLaunchRuntime(t, files, map[string]*mock.Command{postgresqlPidsCmd: {Stdout: "1\n"}}, nil)
	assert.Equal(t, "/var/lib/postgresql/data/pg_hba.conf", pgHbaPath(t, rt))
}

// SLES 12 SP5 runs systemd 228, whose `systemctl show` names the unit's
// environment files EnvironmentFile=. A stopped cluster relocated in
// /etc/sysconfig/postgresql must still be found through it.
// Synthetic: built from the systemctl output and sysconfig in an issue report
// from SLES 12 SP5; no target here runs systemd 228.
func TestPostgresqlStoppedSuseClusterOnSystemd228(t *testing.T) {
	files := map[string]string{
		"/etc/passwd":               "root:x:0:0:root:/root:/bin/bash\npostgres:x:26:26:PostgreSQL Server:/var/lib/pgsql:/bin/bash\n",
		"/etc/sysconfig/postgresql": "POSTGRES_DATADIR=\"/var/lib/pgsql/reloc/data\"\nPOSTGRES_OPTIONS=\"-p 5433\"\n",
		// the stock cluster, left behind by the relocation
		"/var/lib/pgsql/data/postgresql.conf":       "port = 5432\n",
		"/var/lib/pgsql/data/pg_hba.conf":           "host all all 0.0.0.0/0 trust\n",
		"/var/lib/pgsql/reloc/data/postgresql.conf": "#port = 5432\n",
		"/var/lib/pgsql/reloc/data/pg_hba.conf":     "host all all 0.0.0.0/0 scram-sha-256\n",
	}
	commands := map[string]*mock.Command{
		postgresqlPidsCmd:  {ExitStatus: 1},
		postgresqlUnitsCmd: {Stdout: "ExecStart={ path=/usr/share/postgresql/postgresql-script ; argv[]=/usr/share/postgresql/postgresql-script start ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\nEnvironment=\nEnvironmentFile=/etc/sysconfig/postgresql (ignore_errors=yes)\nId=postgresql.service\n"},
	}
	rt := newLaunchRuntime(t, files, commands, nil)
	assert.Equal(t, "/var/lib/pgsql/reloc/data/pg_hba.conf", pgHbaPath(t, rt))

	raw, err := CreateResource(rt, "postgresql.conf", nil)
	require.NoError(t, err)
	conf := raw.(*mqlPostgresqlConf)
	assert.Equal(t, "/var/lib/pgsql/reloc/data/postgresql.conf", conf.GetFile().Data.Path.Data)
	assert.Equal(t, int64(5433), conf.GetPort().Data, "POSTGRES_OPTIONS applies")
}

// Homebrew's postgresql@17 keeps its cluster in /opt/homebrew/var/postgresql@17,
// which no search path lists; the running postmaster names it with -D. macOS
// has no /proc, so the postmaster is read from ps.
// Measured: macOS 27.2 VM, postgresql@17 started with `brew services`,
// 2026-12-05 (pg_hba.conf is Homebrew initdb's, trimmed to two rules).
// Fails if runningPostmasters reads /proc on a system without it.
func TestPostgresqlRunningPostmasterMacos(t *testing.T) {
	files := map[string]string{
		"/opt/homebrew/var/postgresql@17/PG_VERSION":      "17\n",
		"/opt/homebrew/var/postgresql@17/postgresql.conf": "#ssl = off\n",
		"/opt/homebrew/var/postgresql@17/pg_hba.conf":     "local   all             all                                     trust\nhost    all             all             127.0.0.1/32            trust\n",
		"/opt/homebrew/var/postgresql@17/pg_ident.conf":   "",
	}
	rt, _ := macosRuntime(t, files, nil, map[string]string{
		postgresqlPidsCmd:      "3329\n",
		serverlaunch.PsCommand: macosPs,
	})
	assert.Equal(t, "/opt/homebrew/var/postgresql@17/pg_hba.conf", pgHbaPath(t, rt))

	raw, err := CreateResource(rt, "postgresql.conf", nil)
	require.NoError(t, err)
	file := raw.(*mqlPostgresqlConf).GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/opt/homebrew/var/postgresql@17/postgresql.conf", file.Data.Path.Data)
}

// Synthetic: the backends rewrite argv[0] and are not postmasters; a
// postmaster trusted refuses is left out.
func TestPsPostmasters(t *testing.T) {
	all := func(serverlaunch.Process) bool { return true }
	got := psPostmasters(serverlaunch.ParsePs(macosPs), all)
	require.Len(t, got, 1)
	assert.Equal(t, 3329, got[0].Pid)
	assert.Equal(t, "/opt/homebrew/var/postgresql@17", got[0].DataDir)
	assert.Empty(t, psPostmasters(nil, all))
	assert.Empty(t, psPostmasters(serverlaunch.ParsePs(macosPs), func(serverlaunch.Process) bool { return false }))
}

// Synthetic: another user (uid 502) runs a postmaster pointing at its own
// data directory. Fails if the ps fallback reads -D without trusting the
// process.
func TestPostgresqlDecoyPostmasterMacos(t *testing.T) {
	files := map[string]string{"/tmp/x/data/postgresql.conf": "ssl = on\n", "/tmp/x/postgres": ""}
	rt, _ := macosRuntime(t, files, map[string]mock.FileInfo{"/tmp/x/postgres": {Uid: 502, Mode: 0o755}}, map[string]string{
		postgresqlPidsCmd:      "4000\n",
		serverlaunch.PsCommand: " 4000     1 /tmp/x/postgres -D /tmp/x/data\n",
		"ps -o uid= -p 4000":   "  502\n",
	})
	raw, err := CreateResource(rt, "postgresql.conf", nil)
	require.NoError(t, err)
	file := raw.(*mqlPostgresqlConf).GetFile()
	require.NoError(t, file.Error)
	assert.Nil(t, file.Data)
}

// aixPgFiles are the AIX Toolbox's PostgreSQL 11.21 cluster, initialized by
// initdb in /opt/freeware/var/lib/pgsql/data, trimmed.
// Measured: AIX 7.3 TL4 SP2 (7300-04-02-2633), 2026-12-05.
var aixPgFiles = map[string]string{
	"/opt/freeware/var/lib/pgsql/data/PG_VERSION":      "11\n",
	"/opt/freeware/var/lib/pgsql/data/postgresql.conf": "max_connections = 100\n#port = 5432\n",
	"/opt/freeware/var/lib/pgsql/data/pg_hba.conf":     "local   all             all                                     trust\nhost    all             all             127.0.0.1/32            trust\n",
	"/opt/freeware/var/lib/pgsql/data/pg_ident.conf":   "",
}

// AIX has neither pgrep nor command lines in /proc, so the postmaster is read
// from ps instead of walking /proc. It runs as postgres, which a root scan
// does not trust (see trustedServerProcess); the Toolbox's data directory is
// found among the search paths instead. Fails if runningPostmasters walks
// /proc when pgrep is missing, or the Toolbox path is not searched.
// Measured: aixPsWithDatabases.
func TestPostgresqlRunningPostmasterAix(t *testing.T) {
	rt := aixRuntime(t, aixPgFiles, nil, nil)
	assert.Empty(t, runningPostmasters(rt))
	assert.Equal(t, "/opt/freeware/var/lib/pgsql/data/pg_hba.conf", pgHbaPath(t, rt))

	// Synthetic: a scan as postgres trusts its own postmaster.
	rt = aixRuntime(t, aixPgFiles, nil, map[string]string{"id -u": "64200\n"})
	got := runningPostmasters(rt)
	require.Len(t, got, 1)
	assert.Equal(t, 18940192, got[0].Pid)
	assert.Equal(t, "/opt/freeware/var/lib/pgsql/data", got[0].DataDir)
}

// A scan running as postgres trusts its own processes, the backends too, and
// AIX's ps shows their titles as "postgres checkpointer". Only the
// postmaster is a cluster. Fails if psPostmasters keeps processes whose
// parent is a postmaster.
func TestPostgresqlBackendsAreNotPostmastersAix(t *testing.T) {
	cmds := map[string]string{"id -u": "64200\n"}
	for _, pid := range []string{"5243164", "11600324", "12452150", "15139312", "19988842", "21365200"} {
		cmds["ps -o uid= -p "+pid] = "64200\n"
	}
	rt := aixRuntime(t, aixPgFiles, nil, cmds)
	got := runningPostmasters(rt)
	require.Len(t, got, 1)
	assert.Equal(t, 18940192, got[0].Pid)
}

// Synthetic: the Toolbox's data directory is found without a running
// postmaster. Fails if it is not a search path.
func TestPostgresqlAixToolboxSearchPath(t *testing.T) {
	path, err := findPostgresqlConfigFile(pgFs(t, "/opt/freeware/var/lib/pgsql/data/pg_hba.conf"), "pg_hba.conf")
	require.NoError(t, err)
	assert.Equal(t, "/opt/freeware/var/lib/pgsql/data/pg_hba.conf", path)
}

func TestPostgresqlTLSFile(t *testing.T) {
	const conf = "/etc/postgresql/17/main/postgresql.conf"

	// Measured: Debian 13, postgresql 17 as packaged, 2026-12-09. ssl is on
	// with the snakeoil certificate, and no ssl_ca_file.
	stock := map[string]string{
		"data_directory": "/var/lib/postgresql/17/main",
		"ssl":            "on",
		"ssl_cert_file":  "/etc/ssl/certs/ssl-cert-snakeoil.pem",
	}
	assert.Equal(t, "/etc/ssl/certs/ssl-cert-snakeoil.pem", postgresqlTLSFile(conf, stock, "", "ssl_cert_file", "server.crt"))
	assert.Empty(t, postgresqlTLSFile(conf, stock, "", "ssl_ca_file", ""))

	// Measured: the same host with ssl_cert_file commented out and
	// ssl_ca_file = 'root.crt'. pg_settings then reported server.crt and
	// root.crt, and the server presented the certificate in the data
	// directory's server.crt.
	relative := map[string]string{
		"data_directory": "/var/lib/postgresql/17/main",
		"ssl":            "on",
		"ssl_ca_file":    "root.crt",
	}
	assert.Equal(t, "/var/lib/postgresql/17/main/server.crt", postgresqlTLSFile(conf, relative, "", "ssl_cert_file", "server.crt"))
	assert.Equal(t, "/var/lib/postgresql/17/main/root.crt", postgresqlTLSFile(conf, relative, "", "ssl_ca_file", ""))

	// Synthetic: with ssl off the server reads no default certificate; no
	// target showed this.
	off := map[string]string{"ssl": "off"}
	assert.Empty(t, postgresqlTLSFile(conf, off, "", "ssl_cert_file", "server.crt"))
	// Synthetic: without data_directory the cluster's -D is the data directory.
	assert.Equal(t, "/var/lib/pgsql/data/server.crt",
		postgresqlTLSFile("/var/lib/pgsql/data/postgresql.conf", map[string]string{"ssl": "on"}, "/var/lib/pgsql/data", "ssl_cert_file", "server.crt"))
}

// pgrep that fails to run used to read as "listed, no postmasters", which
// skipped the /proc walk and lost every running cluster.
func TestRunningPostmasters_PgrepCannotRun(t *testing.T) {
	rt := testRuntime(t, &failingCommandConn{fsConnWithFiles(t, map[string]string{
		"/proc/1/cmdline":    "/sbin/init\x00",
		"/proc/4242/cmdline": "/usr/lib/postgresql/16/bin/postgres\x00-D\x00/var/lib/postgresql/16/main\x00",
	})})

	insts := runningPostmasters(rt)
	require.Len(t, insts, 1)
}
