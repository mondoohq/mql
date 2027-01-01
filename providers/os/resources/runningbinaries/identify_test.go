// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func memFS(t *testing.T, files map[string]string) afero.Fs {
	fs := afero.NewMemMapFs()
	for name, content := range files {
		require.NoError(t, afero.WriteFile(fs, name, []byte(content), 0o755))
	}
	return fs
}

func TestIdentifyGoBinary(t *testing.T) {
	// the test binary is itself a Go binary built from this module
	exe, err := os.Executable()
	require.NoError(t, err)

	id := Identify(afero.NewOsFs(), Binary{Path: exe})
	assert.Equal(t, "go.mondoo.com/mql", id.Name)
}

func TestIdentifyGoBinaryThroughContentPath(t *testing.T) {
	// the file at the path was replaced; the running one is still readable
	exe, err := os.Executable()
	require.NoError(t, err)

	id := Identify(afero.NewOsFs(), Binary{Path: "/nonexistent/app", ContentPath: exe})
	assert.Equal(t, "go.mondoo.com/mql", id.Name)
}

func TestIdentifyGoBinaryWithVersionResource(t *testing.T) {
	// a Go binary without a tagged module version, as cnspec's release
	// builds are on Windows, takes the version its version resource names
	exe, err := os.Executable()
	require.NoError(t, err)

	id := Identify(afero.NewOsFs(), Binary{Path: exe, VersionInfo: &PEVersionInfo{
		ProductName:    "cnspec",
		ProductVersion: "14.4.0",
		CompanyName:    "Mondoo, Inc.",
	}})
	assert.Equal(t, Identity{Name: "cnspec", Version: "14.4.0", VersionSource: SourcePEVersionInfo, Vendor: "Mondoo, Inc."}, id)
}

func TestGoReleaseVersion(t *testing.T) {
	assert.True(t, goReleaseVersion("v0.21.1"))
	assert.True(t, goReleaseVersion("v2.3.0+incompatible"))
	assert.False(t, goReleaseVersion(""))
	assert.False(t, goReleaseVersion("v0.0.0-20261008172703-eab0c2d0a9e9"))
	assert.False(t, goReleaseVersion("v0.0.1-0.20260925143234-619ab1b35122+dirty"))
}

func TestIdentifyPhpVersionString(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/usr/local/sbin/php-fpm8.3": "\x7fELF\x00\x00PHP/%s\x00X-Powered-By: PHP/8.3.6\x00\x00",
	})
	id := Identify(fs, Binary{Path: "/usr/local/sbin/php-fpm8.3"})
	assert.Equal(t, Identity{
		Name:          "php",
		Version:       "8.3.6",
		VersionSource: SourceVersionString,
	}, id)
}

func TestIdentifyPythonVersionAnchoredOnFileName(t *testing.T) {
	fs := memFS(t, map[string]string{
		// other dotted triples come first: only the one matching the file
		// name's major and minor version is the interpreter's
		"/opt/python/bin/python3.12": "\x001.2.13\x00\x003.11.9\x00LC_ALL\x003.12.4\x00strict\x00",
	})
	id := Identify(fs, Binary{Path: "/opt/python/bin/python3.12"})
	assert.Equal(t, "python", id.Name)
	assert.Equal(t, "3.12.4", id.Version)
	assert.Equal(t, SourceVersionString, id.VersionSource)
}

func TestIdentifyNodeFromVersionHeader(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/opt/node22/bin/node": "\x7fELF",
		"/opt/node22/include/node/node_version.h": `#ifndef SRC_NODE_VERSION_H_
#define NODE_MAJOR_VERSION 22
#define NODE_MINOR_VERSION 22
#define NODE_PATCH_VERSION 0
#define NODE_VERSION_IS_RELEASE 1
`,
	})
	id := Identify(fs, Binary{Path: "/opt/node22/bin/node"})
	assert.Equal(t, Identity{
		Name:          "node",
		Version:       "22.22.0",
		VersionSource: SourceInstallMetadata,
	}, id)
}

func TestIdentifyNodeFromVersionString(t *testing.T) {
	// no header installed beside the binary
	fs := memFS(t, map[string]string{
		"/usr/local/bin/node": "\x00node.js/v20.11.1\x00",
	})
	id := Identify(fs, Binary{Path: "/usr/local/bin/node"})
	assert.Equal(t, "20.11.1", id.Version)
	assert.Equal(t, SourceVersionString, id.VersionSource)
}

func TestIdentifyJavaRelease(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/opt/jdk-17/bin/java": "\x7fELF",
		"/opt/jdk-17/release":  "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_RUNTIME_VERSION=\"17.0.10+7\"\nJAVA_VERSION=\"17.0.10\"\n",
		// Java 8: the JDK runs its JRE's binary, the release file is a level up
		"/opt/jdk8/jre/bin/java": "\x7fELF",
		"/opt/jdk8/release":      "JAVA_VERSION=\"1.8.0_402\"\n",
	})

	id := Identify(fs, Binary{Path: "/opt/jdk-17/bin/java"})
	assert.Equal(t, "openjdk", id.Name)
	assert.Equal(t, "17.0.10", id.Version)
	assert.Equal(t, SourceInstallMetadata, id.VersionSource)
	assert.Equal(t, "Eclipse Adoptium", id.Vendor)

	id = Identify(fs, Binary{Path: "/opt/jdk8/jre/bin/java"})
	assert.Equal(t, "1.8.0_402", id.Version)
}

func TestIdentifyServerVersionStrings(t *testing.T) {
	// the strings around each version as the released binaries store them,
	// each after a decoy a looser pattern would take: a library version, or
	// the same software's version in a different string
	for _, tc := range []struct {
		path    string
		content string
		name    string
		version string
	}{{
		path:    "/usr/sbin/nginx",
		content: "\x00OpenSSL 3.5.4 30 Sep 2025\x00nginx/%s\x00nginx version: nginx/1.31.8\n\x00Usage: nginx",
		name:    "nginx",
		version: "1.31.8",
	}, {
		path:    "/usr/local/apache2/bin/httpd",
		content: "\x00Apache/2.4\x00\x00Apache/2\x00 Server at \x00Apache/2.4.69 (Unix)\x00\x00Apache/2.4.69\x00mailto:",
		name:    "httpd",
		version: "2.4.69",
	}, {
		path:    "/usr/sbin/apache2",
		content: "\x00Apache/2.4.58\x00Apache/2.4.58 (Ubuntu)\x00",
		name:    "httpd",
		version: "2.4.58",
	}, {
		path:    "/usr/lib/postgresql/18/bin/postgres",
		content: "\x00PostgreSQL 9.1.\x00-V\x00postgres (PostgreSQL) 18.6 (Debian 18.6-1.pgdg13+2)\n\x00--describe",
		name:    "postgresql",
		version: "18.6",
	}, {
		path:    "/usr/local/pgsql/bin/postgres",
		content: "\x00postgres (PostgreSQL) 19beta1\n\x00",
		name:    "postgresql",
		version: "19beta1",
	}, {
		path:    "/usr/sbin/mysqld",
		content: "/BUILD/mysql-8.4.13/mysys/my_file.cc\x00\x008.4.13\x00\x00MySQL Community Server - GPL\x00\x00aarch64\x00Linux\x00%s  Ver %s for %s on %s (%s)\n",
		name:    "mysql",
		version: "8.4.13",
	}, {
		// MySQL 8.0 from the source file path of an el9 package build
		path:    "/usr/sbin/mysqld",
		content: "/pb2/sb_1-22460560-1775596909.507627/rpm/BUILD/mysql-8.0.46/mysql-8.0.46/sql/mysqld.cc\x00\x00tcp\x00\x00\x00\x00\x00mysql\x00\x00\x00MYSQL_TCP_PORT\x00\x00/var/li",
		name:    "mysql",
		version: "8.0.46",
	}, {
		path:    "/usr/sbin/mysqld",
		content: "/lib/pb2/sb_1-12949965-1697025798.44/rpm/BUILD/mysql-5.7.44/mysql-5.7.44/sql/mysqld.cc\x00\x00\x00\x00\x00\x00/var/lib/pb2/sb_1-12949965-16970257",
		name:    "mysql",
		version: "5.7.44",
	}, {
		// a tarball build, whose path is relative
		path:    "/opt/mysql/bin/mysqld",
		content: "p/mysql.sock\x00MYSQL_UNIX_PORT\x00\x00\x00\x00\x00\x00../../mysql-8.0.36/sql/mysqld.cc\x00/usr/local/mysql\x00__n",
		name:    "mysql",
		version: "8.0.36",
	}, {
		// Percona Server 8.0.36-28 tarball
		path:    "/opt/percona/bin/mysqld",
		content: "/workspace/ps8.0-autobuild-RELEASE/test/percona-server-8.0.36-28/sql/mysqld.cc\x00\x00\x00\x00\x00\x00/",
		name:    "percona-server",
		version: "8.0.36-28",
	}, {
		// Percona Server 5.7.44-48 image
		path:    "/usr/sbin/mysqld",
		content: "rpmbuild/BUILD/percona-server-5.7.44-48/percona-server-5.7.44-48/sql/mysqld.cc\x00Unable",
		name:    "percona-server",
		version: "5.7.44-48",
	}, {
		// Percona Server 8.0.46-37 image
		path:    "/usr/sbin/mysqld",
		content: "1::basic_string<char> >&]\x00.ini\x00\x00\x00\x00../../percona-server-8.0.46-37/sql/mysqld.cc\x00\x00\x00\x00../",
		name:    "percona-server",
		version: "8.0.46-37",
	}, {
		// MariaDB 10.4.34 image, which still runs as mysqld
		path:    "/usr/sbin/mysqld",
		content: "TO_CLEAR\x00NO_INTERNAL_LOOKUP\x00Unknown\x00-log\x0010.4.34-MariaDB\x00x86_64",
		name:    "mariadb",
		version: "10.4.34",
	}, {
		path:    "/usr/bin/mongod",
		content: "tConfig\x00outputConfig\x006.0.19\x00tcmalloc\x00mozjs\x00EnableVersionInfo\x00distmod\x00ubuntu2",
		name:    "mongodb",
		version: "6.0.19",
	}, {
		path:    "/opt/mongodb/bin/mongod",
		content: "\x00!schedulers.empty()\x004.2.25\x00tcmalloc\x00mozjs\x00ubuntu1804\x00distmod\x00x86_64\x00distarc",
		name:    "mongodb",
		version: "4.2.25",
	}, {
		// the container images put the git hash between the version and tcmalloc
		path:    "/usr/bin/mongod",
		content: "rser/options_parser_init.cpp\x00\x00\x006.0.28\x00\x00ef888a6df901622004aeb4b7362e007b8c4299da\x00\x00\x00\x00\x00\x00\x00\x00tcmalloc\x00\x00\x00\x00\x00\x00\x00\x00mozjs\x00\x00\x00VersionInfoInt",
		name:    "mongodb",
		version: "6.0.28",
	}, {
		path:    "/usr/bin/mongod",
		content: "rser/options_parser_init.cpp\x00\x00\x005.0.33\x00\x0020315d70b93ab896168da81e4ed502d859ad0511\x00\x00\x00\x00\x00\x00\x00\x00tcmalloc\x00\x00\x00\x00\x00\x00\x00\x00mozjs\x00\x00\x00VersionInfoInt",
		name:    "mongodb",
		version: "5.0.33",
	}, {
		path:    "/usr/sbin/mariadbd",
		content: "\x00for example 10.1.1-MariaDB-mariadb1precise-log\x00-log\x00-ubu2604\x00\x0013.0.2-MariaDB\x00\x00mariadb.org binary distribution\x00",
		name:    "mariadb",
		version: "13.0.2",
	}, {
		path:    "/usr/local/bin/redis-server",
		content: "\x00cjson\x00_NAME\x00\x002.1.0\x00\x00NORMAL\x00\x003.2.0\x00\x0000000000\x00\x008.10.2\x00\x00                _._                \n",
		name:    "redis",
		version: "8.10.2",
	}, {
		// built from source with gcc 14 on x86_64: the version sits between
		// the git sha1 and the bits of the logo's log line, bytes of the
		// real redis-server
		path:    "/usr/local/bin/redis-server",
		content: "\x00standalone\x00Running mode=%s, port=%d.\x0000000000\x008.10.5\x0064\x00You insist... exiting now.\x00aof\n",
		name:    "redis",
		version: "8.10.5",
	}, {
		// Debian's reproducible build, which records no build host
		path:    "/usr/bin/redis-check-rdb",
		content: "\x00NORMAL\x00\x003.2.0\x00\x00server\x00\x008.0.2\x00\x00\x00# Server\r\nredis_version:%s\r\nredis_git_sha1",
		name:    "redis",
		version: "8.0.2",
	}, {
		path:    "/usr/local/sbin/haproxy",
		content: "text/plain; version=0.0.4\x00\x00 version 3.4.7-8872a26, released 2026/10/14\x00\x002026/10/14\x00",
		name:    "haproxy",
		version: "3.4.7",
	}, {
		path:    "/usr/sbin/haproxy",
		content: "\x00 version 2.8.30-0ubuntu0.24.04.1, released 2026/10/06\x00",
		name:    "haproxy",
		version: "2.8.30",
	}, {
		path:    "/usr/local/bin/memcached",
		content: "\x00libevent 2.1.12-stable\x00must be greater than 0\n\x00\x00memcached 1.6.45\x00\x00-p, --port=<num>",
		name:    "memcached",
		version: "1.6.45",
	}, {
		// built without a shared libruby
		path:    "/opt/rubies/2.7.8/bin/ruby",
		content: "\x00Copyright (C) 1993-2023 Yukihiro Matsumoto\x00ruby 2.7.8p225 (2023-03-30 revision 1f4d455848) [x86_64-linux]\x00",
		name:    "ruby",
		version: "2.7.8",
	}, {
		// linked to a shared libperl, found through its run path
		path:    "/usr/local/bin/perl",
		content: "GLIBC_2.17\x00/usr/local/lib/perl5/5.44.0/aarch64-linux-gnu/CORE\x00\x00",
		name:    "perl",
		version: "5.44.0",
	}, {
		// a static perl
		path:    "/opt/perl/bin/perl5.40.1",
		content: "PERL_INTERNAL_RAND_SEED\x00v5.40.1\x00panic: sysconf: %s\x00",
		name:    "perl",
		version: "5.40.1",
	}, {
		// Debian build; the real strings
		path:    "/usr/bin/valkey-check-rdb",
		content: "\x00\x00ga\x00\x00\x008.1.1\x00\x00\x007.2.4\x00\x00\x00# Server\r\nredis_version:%s\r\nserver_name:%s\r\nvalkey_version:%s\r\nvalkey_release_stage:%s\r\n",
		name:    "valkey",
		version: "8.1.1",
	}, {
		path:    "/opt/pdns/sbin/pdns_server",
		content: "according to the terms of the GPL version 2.\x00\x00 4.9.20\x00Features: \x00\x00\x00libcrypto-ecdsa ",
		name:    "powerdns-authoritative",
		version: "4.9.20",
	}, {
		// vendor build, which names its build time
		path:    "/opt/pdns/sbin/pdns_server",
		content: "according to the terms of the GPL version 2.\x00\x00 5.0.11\x00 (built Dec 14 2026 09:52:37 by root@localhost)\x00Features:\x00",
		name:    "powerdns-authoritative",
		version: "5.0.11",
	}, {
		path:    "/opt/pdns/sbin/pdns_recursor",
		content: "\x00\x00\x00\x00\x00 5.4.9\x00\x00 (C) PowerDNS.COM BV\x00\x00\x00\x00Using \x00\x00-bits mode.",
		name:    "powerdns-recursor",
		version: "5.4.9",
	}, {
		// vendor build
		path:    "/opt/pdns/sbin/pdns_recursor",
		content: "\x00 1.0.2\x00Unable to parse DNSKEY record '\x005.3.15\x00Features:\x00Number of invalid proxy\x00\x00 5.3.15\x00Number of packetcache misses\x00",
		name:    "powerdns-recursor",
		version: "5.3.15",
	}, {
		path:    "/usr/bin/dnsdist",
		content: "\x00\x00\x00\x00\x00dnsdist 2.1.4\x00\x00\x00void protozero::basic_pbf_writer",
		name:    "dnsdist",
		version: "2.1.4",
	}, {
		path:    "/usr/lib/x86_64-linux-gnu/icinga2/sbin/icinga2",
		content: "NULL != tv\x00\x00\x00\x00\x00\x00r2.14.6-1\x00\x00\x00\x00\x00\x00\x002.14.6\x00\x00boost::bad_get",
		name:    "icinga2",
		version: "2.14.6",
	}, {
		path:    "/usr/lib/x86_64-linux-gnu/icinga2/sbin/icinga2",
		content: "daemon (version: \x00\x00\x00\x00\x00r2.16.7-1\x00\x00\x00\x00\x00\x00\x00Usage:\x00\x00  ",
		name:    "icinga2",
		version: "2.16.7",
	}, {
		path:    "/usr/bin/rspamd",
		content: "\x00\x00rspamd 3.12.1 is requested to reload configuration\x00\x00./src/rspamd.c:324\x00\x00rspamd 3.12.1 is loading configuration, build id: release\x00",
		name:    "rspamd",
		version: "3.12.1",
	}, {
		// vendor build, whose daemon banner names a development version
		path:    "/usr/bin/rspamd",
		content: "\x00rspamd 3.0.0 is requested to reload configuration\x00Rspamd daemon version 4.3.4-dev\n\n\x00\x00 exists (%s), aborting\x00\x00\x00rspamd 4.3.4 is loading configuration, build id: release\x00",
		name:    "rspamd",
		version: "4.3.4",
	}, {
		// Dovecot 2.4 from Debian
		path:    "/usr/sbin/dovecot",
		content: "main.c:961\x00\x00\x00Dovecot v2.4.1-4 (7d8c0e5759) starting up\x00\x00\x00 without any protocols",
		name:    "dovecot",
		version: "2.4.1-4",
	}, {
		// vendor build with the packager's suffix
		path:    "/usr/sbin/dovecot",
		content: "Dovecot v2.4.5-2+debian13 (0cbb641e3e) starting up\x00\x00\x00READY=1",
		name:    "dovecot",
		version: "2.4.5-2",
	}, {
		// Dovecot 2.3, a version of four numbers
		path:    "/usr/sbin/dovecot",
		content: "Dovecot v2.3.21.1 (d492236fa0) starting up\x00\x00READY=1",
		name:    "dovecot",
		version: "2.3.21.1",
	}, {
		path:    "/usr/bin/clickhouse",
		content: "discovery service.\x00v26.12.3.7-stable\x00SYSTEM\x00requests.\x0026.12.3.7\x00\xc0\x02[]\x00overy service.\x00ClickHouse 26.12.3.7\x00USE_LIBSTEMMER",
		name:    "clickhouse",
		version: "26.12.3.7",
	}, {
		path:    "/usr/bin/clickhouse-server",
		content: "Cannot read DateTime: month is duplicated\x00ClickHouse 24.8.14.39\x00Listen [{}]:{} failed: {}",
		name:    "clickhouse",
		version: "24.8.14.39",
	}, {
		// Debian build
		path:    "/usr/sbin/slapd",
		content: "\x00\x00@(#) $OpenLDAP: slapd 2.6.10+dfsg-1 (May 29 2025 23:41:48) $\n\tDebian OpenLDAP Maintainers <pkg-openldap-devel@lists.alioth.debian.org>",
		name:    "openldap",
		version: "2.6.10",
	}, {
		path:    "/usr/sbin/slapd",
		content: "@(#) $OpenLDAP: slapd 2.4.57+dfsg-3+deb11u1 (May 14 2022 18:32:57) $",
		name:    "openldap",
		version: "2.4.57",
	}} {
		fs := memFS(t, map[string]string{tc.path: tc.content})
		id := Identify(fs, Binary{Path: tc.path})
		assert.Equal(t, Identity{Name: tc.name, Version: tc.version, VersionSource: SourceVersionString}, id, tc.path)
	}
}

func TestIdentifyServerWithoutVersionString(t *testing.T) {
	// MySQL 8.0 keeps its version apart from any string to anchor on, and
	// redis's build id runs the version into the build host's name: neither
	// is taken for a version, which could be wrong
	for path, content := range map[string]string{
		"/usr/sbin/mysqld": "\x00admin-tls-ciphersuites\x00\x008.0.46\x00\x00'CHANGE REPLICATION SOURCE TO\x00",
		// MongoDB 7.0 and 8.0: the version has no stable neighbour, and the
		// binary holds the versions of its libraries, such as curl's
		"/usr/bin/mongod":             "\x00unique\x00\x00language_override\x00\x00\x00\x00\x00\x00\x00_shared\x007.81.0\x00\x00Curl\x00\x00\x00\x00Drop abandoned idents and get b",
		"/opt/mongodb/bin/mongod":     "quest.has_value()\x00\x00\x00\x00ClusterServerParameterRefresher\x00address\x008.0.40\x00\x00NDEBUG ABSL_ALLOCATOR_NOTHROW _FORTIFY_SOURCE=2 BOOST_ENABL",
		"/usr/local/bin/redis-server": "\x00\x007.2.43f2a9c1e-1792543350000000000\x00",
	} {
		fs := memFS(t, map[string]string{path: content})
		id := Identify(fs, Binary{Path: path})
		assert.Equal(t, "", id.Version, path)
	}
}

func TestIdentifyMongodWithoutVersionKeepsName(t *testing.T) {
	// MongoDB 7.0.50: the version is found by no pattern, the name stays
	fs := memFS(t, map[string]string{
		"/usr/bin/mongod": "\x00 by \x00\x00\x00\x007.0.50\x00\x00-Wl,--fatal-warnings -B/opt/mongodbtoolchain/v4/bin -gdwarf",
	})
	assert.Equal(t, Identity{Name: "mongodb"}, Identify(fs, Binary{Path: "/usr/bin/mongod"}))
}

func TestIdentifyMysqlFromVersionHeader(t *testing.T) {
	// the lines of include/mysql_version.h of the 8.0.36 tarball
	header := `#define PROTOCOL_VERSION            10
#define MYSQL_SERVER_VERSION       "8.0.36"
#define MYSQL_BASE_VERSION         "mysqld-8.0"
#define MYSQL_SERVER_SUFFIX_DEF    ""
#define MYSQL_VERSION_ID            80036
#define MYSQL_COMPILATION_COMMENT  "MySQL Community - GPL"
#define MYSQL_COMPILATION_COMMENT_SERVER  "MySQL Community Server - GPL"
`
	fs := memFS(t, map[string]string{
		"/opt/mysql/bin/mysqld":              "\x7fELF",
		"/opt/mysql/include/mysql_version.h": header,
	})
	assert.Equal(t, Identity{Name: "mysql", Version: "8.0.36", VersionSource: SourceInstallMetadata},
		Identify(fs, Binary{Path: "/opt/mysql/bin/mysqld"}))

	// Synthetic, in the form of MariaDB's and Percona's headers: a value
	// with a suffix is not taken. The binary's own strings are asked next,
	// and here none is a version.
	for _, v := range []string{"10.6.18-MariaDB", "8.0.36-28"} {
		fs := memFS(t, map[string]string{
			"/opt/mysql/bin/mysqld":              "\x7fELF",
			"/opt/mysql/include/mysql_version.h": "#define MYSQL_SERVER_VERSION       \"" + v + "\"\n",
		})
		assert.Equal(t, Identity{Name: "mysql"}, Identify(fs, Binary{Path: "/opt/mysql/bin/mysqld"}), v)
	}
}

func TestIdentifyPerconaFromVersionHeader(t *testing.T) {
	// the lines of include/mysql_version.h of the Percona Server 8.0.36-28 tarball
	header := `#define MYSQL_SERVER_VERSION       "8.0.36-28"
#define MYSQL_COMPILATION_COMMENT  "Percona Server (GPL), Release 28, Revision 47601f19"
#define MYSQL_COMPILATION_COMMENT_SERVER  "Percona Server (GPL), Release 28, Revision 47601f19"
`
	fs := memFS(t, map[string]string{
		"/opt/percona/bin/mysqld":              "\x7fELF",
		"/opt/percona/include/mysql_version.h": header,
	})
	assert.Equal(t, Identity{Name: "percona-server", Version: "8.0.36-28", VersionSource: SourceInstallMetadata},
		Identify(fs, Binary{Path: "/opt/percona/bin/mysqld"}))

	// the same header of a binary replaced while it runs is not asked.
	// Synthetic layout; the source path is from the 8.0.40-31 tarball's mysqld.
	fs = memFS(t, map[string]string{
		"/opt/percona/bin/mysqld":              "\x7fELF",
		"/opt/percona/include/mysql_version.h": header,
		"/proc/4711/exe":                       "/workspace/ps8.0-autobuild-RELEASE/test/percona-server-8.0.40-31/sql/mysqld.cc\x00",
	})
	assert.Equal(t, Identity{Name: "percona-server", Version: "8.0.40-31", VersionSource: SourceVersionString},
		Identify(fs, Binary{Path: "/opt/percona/bin/mysqld", ContentPath: "/proc/4711/exe"}))

	// Synthetic: Percona's version without the Percona comment line is not
	// taken, nor is Oracle's header taken for Percona.
	fs = memFS(t, map[string]string{
		"/opt/percona/bin/mysqld":              "\x7fELF",
		"/opt/percona/include/mysql_version.h": "#define MYSQL_SERVER_VERSION       \"8.0.36-28\"\n#define MYSQL_COMPILATION_COMMENT  \"MySQL Community - GPL\"\n",
	})
	assert.Equal(t, Identity{Name: "mysql"}, Identify(fs, Binary{Path: "/opt/percona/bin/mysqld"}))
	fs = memFS(t, map[string]string{
		"/opt/mysql/bin/mysqld":              "\x7fELF",
		"/opt/mysql/include/mysql_version.h": "#define MYSQL_SERVER_VERSION       \"8.0.36\"\n#define MYSQL_COMPILATION_COMMENT  \"Percona Server (GPL), Release 28, Revision 47601f19\"\n",
	})
	assert.Equal(t, Identity{Name: "mysql", Version: "8.0.36", VersionSource: SourceInstallMetadata},
		Identify(fs, Binary{Path: "/opt/mysql/bin/mysqld"}))
}

func TestIdentifyRubyFromPkgConfig(t *testing.T) {
	// the official image's ruby, linked to a shared libruby
	fs := memFS(t, map[string]string{
		"/usr/local/bin/ruby": "\x7fELF\x00libruby.so.4.0\x00",
		"/usr/local/lib/pkgconfig/ruby-4.0.pc": `MAJOR=4
MINOR=0
TEENY=8
ruby_version=4.0.0
RUBY_PROGRAM_VERSION=${MAJOR}.${MINOR}.${TEENY}
RUBY_BASE_NAME=ruby
RUBY_INSTALL_NAME=${RUBY_BASE_NAME}
`,
		// a second ruby installed into the same prefix under another name
		"/usr/local/bin/ruby33":                "\x7fELF",
		"/usr/local/lib/pkgconfig/ruby-3.3.pc": "MAJOR=3\nMINOR=3\nTEENY=12\nRUBY_INSTALL_NAME=ruby33\n",
	})
	assert.Equal(t, Identity{Name: "ruby", Version: "4.0.8", VersionSource: SourceInstallMetadata}, Identify(fs, Binary{Path: "/usr/local/bin/ruby"}))

	// without a pkg-config file of its own name, and no version inside it
	fs = memFS(t, map[string]string{
		"/usr/local/bin/ruby":                  "\x7fELF",
		"/usr/local/lib/pkgconfig/ruby-3.3.pc": "MAJOR=3\nMINOR=3\nTEENY=12\nRUBY_INSTALL_NAME=ruby33\n",
	})
	assert.Equal(t, Identity{Name: "ruby"}, Identify(fs, Binary{Path: "/usr/local/bin/ruby"}))
}

func TestIdentifySapHana(t *testing.T) {
	// Measured: the revision directories of HANA installations, x86_64 and
	// ppc64le; the SID is a placeholder. The path alone carries the version.
	fs := memFS(t, nil)
	for _, tc := range []struct{ path, version string }{
		{"/hana/shared/HDB/exe/linuxx86_64/HDB_2.00.089.01.1769502981_c23594145992515cbaee3da1ba71c6e9d94e2329/hdbindexserver", "2.00.089.01"},
		{"/hana/shared/HDB/exe/linuxppc64le/HDB_2.00.089.06.1792503220_519c5cd3a928db12467cf43b9d9d6d1a23fcb327/hdbnameserver", "2.00.089.06"},
		{"/hana/shared/HDB/exe/linuxx86_64/HDB_2.00.079.00.1720729199_b43d1002e62c736ec90479ea77fe952f0c9ec003/hdbdaemon", "2.00.079.00"},
		{"/hana/shared/HDB/exe/linuxx86_64/HDB_2.00.083.00.1740646891_cb354e5c10ab5b780c40441638dc36604b7e9205/hdbnameserver", "2.00.083.00"},
	} {
		assert.Equal(t, Identity{Name: "sap-hana", Version: tc.version, VersionSource: SourceInstallMetadata},
			Identify(fs, Binary{Path: tc.path}), tc.path)
	}

	// Synthetic: only the directory the binary is in counts
	for _, path := range []string{
		"/usr/sap/HDB/HDB00/exe/hdbindexserver",
		"/hana/shared/HDB/exe/linuxx86_64/HDB_2.00.089.01.1769502981_c23594145992515cbaee3da1ba71c6e9d94e2329/sub/hdbindexserver",
	} {
		assert.Equal(t, Identity{Name: "sap-hana"}, Identify(fs, Binary{Path: path}), path)
	}

	// Synthetic: a client that also exists without a database
	assert.Equal(t, Identity{Name: "hdbsql"}, Identify(fs, Binary{
		Path: "/hana/shared/HDB/exe/linuxx86_64/HDB_2.00.089.01.1769502981_c23594145992515cbaee3da1ba71c6e9d94e2329/hdbsql",
	}))
}

func TestIdentifySapKernelFromManifest(t *testing.T) {
	const dir = "/usr/sap/ABC/SYS/exe/run/"
	identify := func(name, manifest string) Identity {
		fs := memFS(t, map[string]string{
			dir + name:             "\x7fELF",
			dir + "sapmanifest.mf": manifest,
		})
		return Identify(fs, Binary{Path: dir + name})
	}
	found := func(version string) Identity {
		return Identity{Name: "sap-kernel", Version: version, VersionSource: SourceInstallMetadata}
	}

	// Synthetic, all of them: no manifest of an installed kernel was at
	// hand. Only the key names of the second case are measured, from the
	// manifest of an installer archive (SAP KBA 2615828).
	for manifest, version := range map[string]string{
		"kernel release: 753\nkernel patch number: 1200\n":                                                                "753.1200",
		"keyname: SAP_KERNEL\nkeyvendor: sap.com\nkernel_release: 749\nkernel_patch_number: 300\nmake_variant: 749_REL\n": "749.300",
		"Kernel Release=753\nKernel Patch Number = 1200":                                                                  "753.1200",
		"kernel release: 753\r\nkernel patch number: 1200\r\n":                                                            "753.1200",
	} {
		assert.Equal(t, found(version), identify("disp+work", manifest), "%q", manifest)
	}

	// Synthetic: what must give no version
	for _, manifest := range []string{
		"",
		"kernel release: 7.53\nkernel patch number: 1200\n",
		"kernel release: 753\n",
		"kernel patch number: 1200\n",
		"kernel release: 753\nkernel patch number: 12a\n",
		"kernel release: 753\nkernel patch number: 1200\nkernel patch number: 1300\n",
		// too large to be read whole
		"kernel release: 753\nkernel patch number: 1200\n" + strings.Repeat("x", maxSapManifest),
	} {
		assert.Equal(t, Identity{Name: "sap-kernel"}, identify("disp+work", manifest), "%.60q", manifest)
	}

	const manifest = "kernel release: 753\nkernel patch number: 1200\n"
	for _, name := range []string{"jstart", "msg_server", "enq_server", "enserver", "gwrd", "icman", "sapwebdisp"} {
		assert.Equal(t, found("753.1200"), identify(name, manifest), name)
	}
	assert.Equal(t, Identity{Name: "sapstartsrv"}, identify("sapstartsrv", manifest))

	fs := memFS(t, map[string]string{dir + "disp+work": "\x7fELF"})
	assert.Equal(t, Identity{Name: "sap-kernel"}, Identify(fs, Binary{Path: dir + "disp+work"}))
}

func TestIdentifyUnknownBinary(t *testing.T) {
	fs := memFS(t, map[string]string{"/opt/tool/bin/thing": "\x7fELF\x001.2.3\x00"})
	id := Identify(fs, Binary{Path: "/opt/tool/bin/thing"})
	assert.Equal(t, Identity{Name: "thing"}, id)
}

func TestIdentifyWindowsVersionResource(t *testing.T) {
	id := Identify(nil, Binary{
		Path: `C:\Program Files\Contoso\Agent\agent.exe`,
		VersionInfo: &PEVersionInfo{
			ProductName:    "Contoso Agent",
			ProductVersion: "4, 2, 0, 17",
			CompanyName:    "Contoso",
		},
	})
	assert.Equal(t, Identity{
		Name:          "Contoso Agent",
		Version:       "4.2.0.17",
		VersionSource: SourcePEVersionInfo,
		Vendor:        "Contoso",
	}, id)
}

func TestIdentifyWindowsComponent(t *testing.T) {
	// a component of Windows is named by what the file is, not by the
	// operating system it is part of
	id := Identify(nil, Binary{
		Path: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25090.3009-0\MsMpEng.exe`,
		VersionInfo: &PEVersionInfo{
			ProductName:     "Microsoft® Windows® Operating System",
			ProductVersion:  "4.18.25090.3009",
			CompanyName:     "Microsoft Corporation",
			FileDescription: "Antimalware Service Executable",
		},
	})
	assert.Equal(t, Identity{
		Name:          "Antimalware Service Executable",
		Version:       "4.18.25090.3009",
		VersionSource: SourcePEVersionInfo,
		Vendor:        "Microsoft Corporation",
	}, id)
}

func TestPEName(t *testing.T) {
	assert.Equal(t, "", peName(nil))
	assert.Equal(t, "Contoso Agent", peName(&PEVersionInfo{ProductName: "Contoso Agent", FileDescription: "Contoso Agent Service"}))
	for _, product := range []string{
		"Microsoft® Windows® Operating System",
		"Microsoft (R) Windows (R) Operating System",
		"Microsoft(R) Windows(R) Operating System",
		"Microsoft Windows Operating System",
	} {
		assert.Equal(t, "Windows Terminal Host", peName(&PEVersionInfo{ProductName: product, FileDescription: "Windows Terminal Host"}), product)
	}
	// without a description, the file's own name is left to describe it
	assert.Equal(t, "", peName(&PEVersionInfo{ProductName: "Microsoft® Windows® Operating System"}))
	id := Identify(nil, Binary{
		Path:        `C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_526.21100.40.0_arm64__cw5n1h2txyewy\WidgetBoard.exe`,
		VersionInfo: &PEVersionInfo{ProductName: "Microsoft® Windows® Operating System", ProductVersion: "526.21100.10.0", CompanyName: "Microsoft Corporation"},
	})
	assert.Equal(t, "widgetboard", id.Name)
	assert.Equal(t, "526.21100.10.0", id.Version)
}

func TestIdentifyWindowsKnownRuntime(t *testing.T) {
	// a recognized runtime keeps its own name and NVD identifiers
	id := Identify(nil, Binary{
		Path: `C:\Program Files\nodejs\node.exe`,
		VersionInfo: &PEVersionInfo{
			ProductName:    "Node.js",
			ProductVersion: "22.11.0",
			CompanyName:    "Node.js",
		},
	})
	assert.Equal(t, "node", id.Name)
	assert.Equal(t, "22.11.0", id.Version)
	assert.Equal(t, SourcePEVersionInfo, id.VersionSource)
}

func TestPEVersion(t *testing.T) {
	assert.Equal(t, "10.0.20348.1", peVersion(&PEVersionInfo{FileVersion: "10.0.20348.1 (WinBuild.160101.0800)"}))
	assert.Equal(t, "1.0.0.1", peVersion(&PEVersionInfo{ProductVersion: "1, 0, 0, 1"}))
	assert.Equal(t, "8.3.6", peVersion(&PEVersionInfo{ProductVersion: " 8.3.6 ", FileVersion: "8.3.6.0"}))
	assert.Equal(t, "", peVersion(&PEVersionInfo{ProductName: "x"}))
}

func TestFindInReaderAcrossChunks(t *testing.T) {
	re := regexp.MustCompile(`node\.js/v(\d+\.\d+\.\d+)`)
	marker := "node.js/v22.22.0"

	// the marker straddles the first chunk boundary
	data := bytes.Repeat([]byte{0}, scanChunk-5)
	data = append(data, marker...)
	data = append(data, bytes.Repeat([]byte{0}, 100)...)
	v, err := findInReader(bytes.NewReader(data), re, int64(len(data)))
	require.NoError(t, err)
	assert.Equal(t, "22.22.0", v)

	// past the limit it is not read
	data = append(bytes.Repeat([]byte{0}, 2*scanChunk), marker...)
	v, err = findInReader(bytes.NewReader(data), re, scanChunk)
	require.NoError(t, err)
	assert.Equal(t, "", v)
}

func TestParseNodeVersionHeaderIncomplete(t *testing.T) {
	_, ok := parseNodeVersionHeader(strings.NewReader("#define NODE_MAJOR_VERSION 22\n"))
	assert.False(t, ok)
}

func TestSHA256(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/opt/app/server": "running build",
		"/proc/42/exe":    "running build",
	})

	// printf 'running build' | sha256sum
	const want = "2c571a925326f79d66147ad5768fbaadc9a580fda6de38003fa916bb568c954d"
	got, err := SHA256(fs, Binary{Path: "/opt/app/server"})
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// the running file is hashed, not whatever an upgrade left at the path
	require.NoError(t, afero.WriteFile(fs, "/opt/app/server", []byte("upgraded build"), 0o755))
	running, err := SHA256(fs, Binary{Path: "/opt/app/server", ContentPath: "/proc/42/exe"})
	require.NoError(t, err)
	assert.Equal(t, want, running)
	onDisk, err := SHA256(fs, Binary{Path: "/opt/app/server"})
	require.NoError(t, err)
	assert.NotEqual(t, want, onDisk)

	_, err = SHA256(fs, Binary{Path: "/opt/missing"})
	assert.Error(t, err)
}

const slackInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>Slack</string>
	<key>CFBundleName</key>
	<string>Slack</string>
	<key>CFBundleShortVersionString</key>
	<string>4.41.105</string>
	<key>CFBundleVersion</key>
	<string>441105</string>
</dict>
</plist>`

func TestIdentifyMacOSBundle(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/Applications/Slack.app/Contents/MacOS/Slack": "not a go binary",
		"/Applications/Slack.app/Contents/Info.plist":  slackInfoPlist,
	})
	id := Identify(fs, Binary{Path: "/Applications/Slack.app/Contents/MacOS/Slack"})
	assert.Equal(t, Identity{Name: "Slack", Version: "4.41.105", VersionSource: SourceBundleInfo}, id)
}

func TestIdentifyMacOSBundleWithoutVersion(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/Applications/Tool.app/Contents/MacOS/Tool": "not a go binary",
		"/Applications/Tool.app/Contents/Info.plist": `<plist version="1.0"><dict><key>CFBundleName</key><string>Tool</string></dict></plist>`,
		// a file below MacOS is not the bundle's executable
		"/Applications/Other.app/Contents/MacOS/lib/helper": "not a go binary",
		"/Applications/Other.app/Contents/Info.plist":       slackInfoPlist,
	})
	assert.Equal(t, Identity{Name: "tool"}, Identify(fs, Binary{Path: "/Applications/Tool.app/Contents/MacOS/Tool"}))
	assert.Equal(t, Identity{Name: "helper"}, Identify(fs, Binary{Path: "/Applications/Other.app/Contents/MacOS/lib/helper"}))
}

func TestIdentifyNodeInBundleIsNode(t *testing.T) {
	// a runtime shipped inside an application is identified as the runtime
	fs := memFS(t, map[string]string{
		"/Applications/App.app/Contents/MacOS/node": "node.js/v22.11.0",
		"/Applications/App.app/Contents/Info.plist": slackInfoPlist,
	})
	id := Identify(fs, Binary{Path: "/Applications/App.app/Contents/MacOS/node"})
	assert.Equal(t, "node", id.Name)
	assert.Equal(t, "22.11.0", id.Version)
}

func TestIdentifyMysqldMariaDB(t *testing.T) {
	// Measured: Azure Windows Server 2022, XAMPP 7.3.2, 2026-10-26. The
	// resource of C:\xampp\mysql\bin\mysqld.exe has no product or company name
	// and the version 10.1.38.0, which is MariaDB 10.1.38.
	id := Identify(nil, Binary{
		Path:        `C:\xampp\mysql\bin\mysqld.exe`,
		VersionInfo: &PEVersionInfo{FileVersion: "10.1.38.0", ProductVersion: "10.1.38.0"},
	})
	assert.Equal(t, Identity{Name: "mariadb", Version: "10.1.38.0", VersionSource: SourcePEVersionInfo}, id)

	// Synthetic: MySQL versions below 10 stay mysql; no host showed these.
	for _, v := range []string{"5.7.44.0", "8.4.13.0", "9.1.0.0"} {
		id := Identify(nil, Binary{Path: `C:\mysql\bin\mysqld.exe`, VersionInfo: &PEVersionInfo{ProductVersion: v}})
		assert.Equal(t, "mysql", id.Name, v)
	}
	// Synthetic: the product name decides before the version does, as it does
	// in the Windows package scan.
	id = Identify(nil, Binary{Path: `C:\mysql\bin\mysqld.exe`, VersionInfo: &PEVersionInfo{ProductName: "MySQL Server", ProductVersion: "10.1.38.0"}})
	assert.Equal(t, "mysql", id.Name)
	id = Identify(nil, Binary{Path: `C:\maria\bin\mysqld.exe`, VersionInfo: &PEVersionInfo{ProductName: "MariaDB Server", ProductVersion: "5.5.68"}})
	assert.Equal(t, "mariadb", id.Name)
	// Synthetic: 5.5 with no name is ambiguous, so it stays mysql.
	id = Identify(nil, Binary{Path: `C:\mysql\bin\mysqld.exe`, VersionInfo: &PEVersionInfo{ProductVersion: "5.5.62.0"}})
	assert.Equal(t, "mysql", id.Name)
	// Synthetic: no version found, so no evidence for either.
	assert.Equal(t, "mysql", Identify(nil, Binary{Path: "/usr/sbin/mysqld"}).Name)
}

func TestIdentifyMysqlIgnoresHeaderOfReplacedBinary(t *testing.T) {
	// Synthetic layout: an 8.0.40 tarball unpacked over a running 8.0.36,
	// whose bytes are read from /proc. The header is the new install's; the
	// source path is from the 8.0.36 tarball's mysqld.
	fs := memFS(t, map[string]string{
		"/opt/mysql/bin/mysqld":              "\x7fELF",
		"/opt/mysql/include/mysql_version.h": "#define MYSQL_SERVER_VERSION       \"8.0.40\"\n",
		"/proc/4711/exe":                     "p/mysql.sock\x00MYSQL_UNIX_PORT\x00\x00\x00\x00\x00\x00../../mysql-8.0.36/sql/mysqld.cc\x00/usr/local/mysql\x00__n",
	})
	assert.Equal(t, Identity{Name: "mysql", Version: "8.0.36", VersionSource: SourceVersionString},
		Identify(fs, Binary{Path: "/opt/mysql/bin/mysqld", ContentPath: "/proc/4711/exe"}))
}

func TestIdentifyMysqlOnWindowsKeepsVersionResource(t *testing.T) {
	// Synthetic: a header beside mysqld.exe does not replace the version resource
	fs := memFS(t, map[string]string{
		`C:\mysql\bin\mysqld.exe`:          "MZ",
		`C:\mysql\include\mysql_version.h`: "#define MYSQL_SERVER_VERSION       \"8.0.36\"\n",
	})
	id := Identify(fs, Binary{Path: `C:\mysql\bin\mysqld.exe`, VersionInfo: &PEVersionInfo{ProductVersion: "8.0.36.0"}})
	assert.Equal(t, SourcePEVersionInfo, id.VersionSource)
	assert.Equal(t, "8.0.36.0", id.Version)
}

func TestIdentifyMysqlWithTwoDigitMajorStaysMysql(t *testing.T) {
	// MySQL 26.10.0 from the official container image: a major version of 10
	// or more does not make a mysqld MariaDB
	fs := memFS(t, map[string]string{
		"/usr/sbin/mysqld": "ude/c++/14/bits/basic_string.h\x00\x00\x00\x00\x00\x0026.10.0\x00MySQL Community Server - GPL",
	})
	assert.Equal(t, Identity{Name: "mysql", Version: "26.10.0", VersionSource: SourceVersionString},
		Identify(fs, Binary{Path: "/usr/sbin/mysqld"}))
}

func TestIdentifyServersWithoutAnchor(t *testing.T) {
	// a name alone gives the software but no version, and a string that
	// only resembles the anchor gives no guess
	for _, tc := range []struct {
		path    string
		content string
		name    string
	}{
		{"/opt/valkey/bin/valkey-server", "\x00valkey9.0\x00jemalloc\x00", "valkey"},
		// the build id of a valkey.io build, with and without a host name
		// that starts with a digit; neither gives a version
		{"/opt/valkey/bin/valkey-server", "\x00valkey9.0.0runnervmrcw8b-176106323705018b12b\x00jemalloc-5.3.0\x00v=%s sha=%s:%d", "valkey"},
		{"/opt/valkey/bin/valkey-server", "\x00valkey8.0.24e5f6a7b8c9d-1792855166000000000\x00", "valkey"},
		{"/opt/valkey/bin/valkey-server", "\x00valkey9.2.210host-1792855166\x00", "valkey"},
		// the compatible Redis version before Valkey's, a foreign triple
		// before the compatible version, and an unstable branch build
		{"/opt/valkey/bin/valkey-server", "\x007.2.4\x00\x00\x008.1.1\x00\x00\x00# Server\r\nredis_version:%s\r\nserver_name:%s", "valkey"},
		{"/opt/valkey/bin/valkey-server", "\x00ga\x00\x005.3.0\x00\x007.2.4\x00\x00# Server\r\nredis_version:%s\r\nserver_name:%s", "valkey"},
		{"/opt/valkey/bin/valkey-server", "\x00255.255.255\x00\x007.2.4\x00\x00# Server\r\nredis_version:%s\r\nserver_name:%s", "valkey"},
		{"/usr/sbin/pdns_server", "\x00\x00 4.9.20\x00Features: \x00", "powerdns-authoritative"},
		// a library's string before a banner, and a version of another series
		{"/usr/sbin/pdns_recursor", "\x00 5.4\x00x\x00 1.0.2\x00y\x00 6.1.0\x00", "powerdns-recursor"},
		{"/usr/bin/dnsdist", "\x00dnsdist 2.1\x00", "dnsdist"},
		{"/usr/sbin/dovecot", "Dovecot v2.4 (7d8c0e5759) starting up", "dovecot"},
		{"/usr/bin/clickhouse", "\x00ClickHouse 26.12\x00", "clickhouse"},
		// the strings around it, which carry the version without the name
		{"/usr/bin/clickhouse", "discovery service.\x00v26.12.3.7-stable\x00SYSTEM\x00requests.\x0026.12.3.7\x00", "clickhouse"},
		{"/usr/lib/x86_64-linux-gnu/icinga2/sbin/icinga2", "\x00\x002.14.6\x00boost::bad_get\x00\x00r2.14.6\x00\x00x2.16.7-1\x00", "icinga2"},
		{"/usr/bin/rspamd", "\x00rspamd 3.12.1 is requested to reload configuration\x00Rspamd daemon version 3.12.1\n\x00rspamd 3.12 is loading configuration, build id: x", "rspamd"},
		{"/usr/sbin/slapd", "$OpenLDAP: slapd 2.6\x00", "openldap"},
		// the version must not run on across a NUL into other text
		{"/usr/sbin/slapd", "$OpenLDAP: slapd 2.6.10\x002.5.1 (", "openldap"},
	} {
		fs := memFS(t, map[string]string{tc.path: tc.content})
		id := Identify(fs, Binary{Path: tc.path})
		assert.Equal(t, Identity{Name: tc.name}, id, tc.path)
	}
}

func TestIdentifyClickHouseScanLimit(t *testing.T) {
	banner := "\x00ClickHouse 26.12.3.7\x00"
	// within the limit of the entry
	near := strings.Repeat("\x00", 8<<20) + banner
	fs := memFS(t, map[string]string{"/opt/ch/bin/clickhouse": near})
	id := Identify(fs, Binary{Path: "/opt/ch/bin/clickhouse"})
	assert.Equal(t, Identity{Name: "clickhouse", Version: "26.12.3.7", VersionSource: SourceVersionString}, id)

	// beyond it, which another program's entry would still reach
	far := strings.Repeat("\x00", 40<<20) + banner
	fs = memFS(t, map[string]string{"/opt/ch/bin/clickhouse": far})
	id = Identify(fs, Binary{Path: "/opt/ch/bin/clickhouse"})
	assert.Equal(t, Identity{Name: "clickhouse"}, id)
}
