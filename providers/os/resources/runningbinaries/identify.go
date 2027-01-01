// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bufio"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/plist"
	"golang.org/x/mod/module"
)

// Version sources, as binary.versionSource reports them.
const (
	SourceGoBuildInfo     = "goBuildInfo"
	SourcePEVersionInfo   = "peVersionInfo"
	SourceVersionString   = "versionString"
	SourceSymbolTable     = "symbolTable"
	SourceInstallMetadata = "installMetadata"
	SourceBundleInfo      = "bundleInfo"
)

// Identity is what a binary identifies as. An empty Version means no
// version was found, and VersionSource is empty with it.
type Identity struct {
	Name          string
	Version       string
	VersionSource string
	Vendor        string
}

// knownRuntime is software recognized by its executable's file name, whose
// version is read from a file shipped beside it or from a string inside it.
type knownRuntime struct {
	// name is the software name reported for it
	name string
	// matches the executable's file name, lower case without .exe
	fileName *regexp.Regexp
	// metadata reads the version from a file installed beside the binary
	metadata func(fs afero.Fs, path string) (version, vendor string, ok bool)
	// symbols reads the version through the ELF symbol table of the binary,
	// before versionString is tried
	symbols func(io.ReaderAt) (version string, ok bool)
	// versionString returns the pattern that finds the version inside the
	// binary, in the first of its groups that matched, nil when there is
	// none for this file name
	versionString func(fileName string) *regexp.Regexp
	// scanLimit bounds the bytes read looking for the version, maxVersionScan
	// when zero
	scanLimit int64
	// products names the software a named group of the versionString
	// pattern stands for, when it is not the runtime's own name
	products map[string]string
}

// The version strings below are checked against the released binaries: node
// 22.22.0 (official tarball), php 8.3.6 (Ubuntu php8.3-cli), python 3.13.16
// (python3.13), MySQL 5.7.44, 8.0.28, 8.0.36, 8.0.40 and 8.4.3 (generic
// tarballs, glibc 2.12 to 2.28, x86_64 and aarch64) and MongoDB 4.2.25,
// 4.4.29, 5.0.30, 6.0.5 and 6.0.19 (tarballs, x86_64), Percona Server
// 5.7.44-48, 8.0.36-28, 8.0.40-31, 8.4.3-3 and 8.4.6-6 (tarballs, x86_64, by
// header and by binary alone) and MariaDB 10.3.39 and 10.4.34 as mysqld
// (tarballs, x86_64), and the binaries of the official container images of
// nginx 1.31.8, httpd 2.4.69, PostgreSQL 18.6, MySQL 5.7.44, 8.0.46, 8.4.13
// and 26.10.0, Percona Server 5.7.44-48 and 8.0.46-37, MariaDB 10.4.34 (as
// mysqld), 10.6.28, 10.11.19 and 13.0.2, MongoDB 5.0.33 and 6.0.28, Redis
// 6.2.24, 7.4.11 and 8.10.2, HAProxy 2.8.31 and 3.4.7, memcached 1.6.45, Ruby
// 3.3.12 and 4.0.8 and Perl 5.44.0, and the packages of Debian 13, Ubuntu
// 24.04 and Alpine 3.22. That the byte pattern finds no version of MongoDB 7.0
// and 8.0 is checked against the tarballs of 7.0.2, 7.0.14, 7.0.21, 8.0.4 and
// 8.0.13 and the images of 7.0.50 and 8.0.40. The symbol table gives the
// version of MongoDB 4.4.29, 5.0.30, 6.0.5, 6.0.19, 7.0.14 (two distro
// builds), 7.0.21, 8.0.4 and 8.0.13 (tarballs, x86_64), 7.0.2 and 8.0.4
// (tarballs, aarch64) and 5.0.33, 6.0.28, 7.0.50 and 8.0.40 (images,
// aarch64), and Percona Server for MongoDB 8.0.40-17 (tarball, x86_64).
// MongoDB 4.2.25 has neither symbol. Redis 8.10.5 built from source with gcc
// 14 (x86_64 and aarch64) is checked as well.
// Valkey 8.1.1 (Debian 13; the valkey.io tarballs 9.0.0 and 9.2.2 have no
// version to read), PowerDNS
// Authoritative Server 4.9.20 (Debian 13), 4.9.21 and 5.0.11, PowerDNS
// Recursor 5.4.9 (Debian 13), 4.9.9, 5.1.10, 5.2.13, 5.3.15 and 5.4.9, dnsdist 2.1.4 (Debian 13),
// 2.0.12 and 2.1.4, Icinga 2 2.14.6 (Debian 13), 2.13.14 and 2.16.7, Rspamd
// 3.12.1 (Debian 13) and 4.3.4, Dovecot 2.4.1-4 (Debian 13), 2.4.5-2 and
// 2.3.21.1 (x86_64), ClickHouse 24.8.14.39 and 26.12.3.7 (tarballs) and
// OpenLDAP 2.4.57, 2.5.13, 2.6.10 and 2.6.16 (Debian packages) are checked
// as well, on aarch64 except Dovecot's vendor builds.
var knownRuntimes = []knownRuntime{
	{
		name:     "node",
		fileName: regexp.MustCompile(`^node$`),
		metadata: nodeVersionHeader,
		versionString: func(string) *regexp.Regexp {
			// part of the default user agent, e.g. "node.js/v22.22.0"
			return regexp.MustCompile(`node\.js/v(\d+\.\d+\.\d+)`)
		},
	},
	{
		name: "php",
		// php, php8.3, php-fpm, php-fpm8.3, php-cgi, php-cgi8.3
		fileName: regexp.MustCompile(`^php(-fpm|-cgi)?\d*(\.\d+)?$`),
		versionString: func(string) *regexp.Regexp {
			// the X-Powered-By header every SAPI sends, e.g. "X-Powered-By: PHP/8.3.6"
			return regexp.MustCompile(`X-Powered-By: PHP/(\d+\.\d+\.\d+(?:(?:alpha|beta|RC)\d+)?)`)
		},
	},
	{
		name:     "python",
		fileName: regexp.MustCompile(`^python\d+\.\d+$`),
		versionString: func(fileName string) *regexp.Regexp {
			// PY_VERSION, a NUL-terminated string such as "3.13.16". The bare
			// pattern matches any dotted triple, so it is anchored on the
			// major and minor version the file name carries.
			minor := strings.TrimPrefix(fileName, "python")
			return regexp.MustCompile(`\x00(` + regexp.QuoteMeta(minor) + `\.\d+(?:(?:a|b|rc)\d+)?\+?)\x00`)
		},
	},
	{
		name:     "openjdk",
		fileName: regexp.MustCompile(`^javaw?$`),
		metadata: javaReleaseFile,
	},
	{
		name:     "nginx",
		fileName: regexp.MustCompile(`^nginx$`),
		versionString: fixedPattern(
			// what nginx -v prints
			`nginx version: nginx/(\d+\.\d+\.\d+)`),
	},
	{
		name:     "httpd",
		fileName: regexp.MustCompile(`^(httpd|apache2)$`),
		versionString: fixedPattern(
			// the server banner without the platform, "Apache/2.4.69"; the
			// banners with fewer parts, "Apache/2.4", are left out by the
			// three-part version
			`\x00Apache/(\d+\.\d+\.\d+)\x00`),
	},
	{
		name:     "postgresql",
		fileName: regexp.MustCompile(`^postgres$`),
		versionString: fixedPattern(
			// what postgres --version prints, "postgres (PostgreSQL) 18.6",
			// a two-part version since PostgreSQL 10
			`postgres \(PostgreSQL\) (\d+(?:\.\d+){0,2}(?:(?:alpha|beta|rc)\d+|devel)?)[ \n]`),
	},
	{
		name:     "mysql",
		fileName: regexp.MustCompile(`^mysqld$`),
		metadata: mysqlVersionHeader,
		products: map[string]string{"percona": "percona-server", "mariadb": "mariadb"},
		versionString: fixedPattern(
			// the server version, stored before the compilation comment
			// ("MySQL Community Server - GPL") since MySQL 8.4, which the
			// 8.0 builds do not have. MySQL 8.0 keeps its version apart from
			// any string to anchor on, so the source file path the compiler
			// embedded is used there, "/mysql-8.0.46/sql/mysqld.cc", as in
			// Oracle's generic tarballs and rpm builds. A build from a
			// directory of another name, "mysql-8.0-8.0.36" in Debian's
			// packages, has no version.
			//
			// Two named groups are other products that run as mysqld.
			// Percona Server's source path carries its full version,
			// "/percona-server-8.0.36-28/sql/mysqld.cc". MariaDB up to 10.4
			// stores its version as "10.4.34-MariaDB", as mariadbd does.
			`\x00(\d+\.\d+\.\d+)\x00+MySQL (?:Community|Enterprise|Cluster) Server|/mysql-(\d+\.\d+\.\d+)/sql/mysqld\.cc\x00` +
				`|/percona-server-(?P<percona>\d+\.\d+\.\d+-\d+)/sql/mysqld\.cc\x00` +
				`|\x00(?P<mariadb>\d+\.\d+\.\d+)-MariaDB\x00`),
	},
	{
		name:     "mongodb",
		fileName: regexp.MustCompile(`^mongod$`),
		symbols:  mongodSymbolVersion,
		versionString: fixedPattern(
			// MongoDB 4.2 to 6.0 store the version, and the git hash in the
			// official images, right before the names of the allocator and
			// the JavaScript engine. MongoDB 7.0 and 8.0 have no neighbour
			// to anchor on, the version sits between strings that differ
			// from build to build, and the binary holds many other dotted
			// triples, such as 7.81.0, 8.5.0 and 1.2.13 of its libraries.
			// Those are read through the symbol table, which comes first;
			// a binary without symbols has no version, rather than a guess.
			`\x00(\d+\.\d+\.\d+)\x00+(?:[0-9a-f]{40}\x00+)?tcmalloc\x00+mozjs\x00`),
	},
	{
		name:     "mariadb",
		fileName: regexp.MustCompile(`^mariadbd$`),
		versionString: fixedPattern(
			// the server version, "13.0.2-MariaDB", before the packager's
			// suffix is appended at run time
			`\x00(\d+\.\d+\.\d+)-MariaDB\x00`),
	},
	{
		name: "redis",
		// Debian installs redis-server as a link to redis-check-rdb, the
		// file the process runs
		fileName: regexp.MustCompile(`^redis-(server|check-rdb)$`),
		versionString: fixedPattern(
			// REDIS_VERSION, stored before the format of the INFO command's
			// server section, or in recent builds before the ASCII art logo
			// redis logs at startup. The raw build id carries the version
			// too, but runs it into the build host's name, which may start
			// with a digit.
			//
			// Built from source with gcc 14 on x86_64, the linker merges the
			// strings and the version is followed by neither. It sits
			// between the git sha1 ("00000000" for a tarball build) and the
			// bits ("64"), the three string arguments of the logo's log line.
			`\x00(\d+\.\d+\.\d+)\x00+(?:# Server\r\nredis_version:| +_\._ )` +
				`|\x00[0-9a-f]{8}\x00(\d+\.\d+\.\d+)\x00(?:64|32)\x00`),
	},
	{
		name:     "haproxy",
		fileName: regexp.MustCompile(`^haproxy$`),
		versionString: fixedPattern(
			// " version 3.4.7-8872a26, released 2026/10/14", from haproxy -vv;
			// the release without the commit or a packager's revision
			`version (\d+\.\d+(?:\.\d+|-dev\d+)?)(?:[-+~][0-9A-Za-z.+~-]*)?, released \d{4}/\d{2}/\d{2}`),
	},
	{
		name:     "memcached",
		fileName: regexp.MustCompile(`^memcached$`),
		versionString: fixedPattern(
			// what memcached -V prints
			`\x00memcached (\d+\.\d+\.\d+)[\n\x00]`),
	},
	{
		name: "ruby",
		// ruby, and ruby3.1 as Debian names it
		fileName: regexp.MustCompile(`^ruby(\d+\.\d+)?$`),
		metadata: rubyPkgConfig,
		versionString: fixedPattern(
			// RUBY_DESCRIPTION, what ruby -v prints, in a ruby built without
			// a shared libruby: "ruby 4.0.8 (2026-10-22 revision 60c3d71bfb)",
			// or "ruby 2.7.8p225 (...)" with a patch level before 3.0
			`ruby (\d+\.\d+\.\d+(?:preview\d+|rc\d+)?)(?:p\d+)? \(\d{4}-\d{2}-\d{2} (?:revision|patchlevel)`),
	},
	{
		name:     "perl",
		fileName: regexp.MustCompile(`^perl(5[\d.]*)?$`),
		versionString: fixedPattern(
			// a perl linked to a shared libperl finds it through its run
			// path, <prefix>/lib/perl5/5.44.0/<arch>/CORE; a static one
			// carries the version as "v5.44.0"
			`/(5\.\d+\.\d+)/[^\x00/]+/CORE\x00|\x00v(5\.\d+\.\d+)\x00`),
	},
	{
		name: "valkey",
		// Debian installs valkey-server as a link to valkey-check-rdb, the
		// file the process runs
		fileName: regexp.MustCompile(`^valkey-(server|check-rdb)$`),
		versionString: fixedPattern(
			// Valkey's version, then the Redis version it stays compatible
			// with, "7.2.4" in every release from 8.0 to 9.x, right before
			// the format of the INFO command's server section, as in Debian's
			// build. The major version is 7 or more, and has at most two
			// digits: a build from the unstable branch is "255.255.255".
			//
			// The release builds of valkey.io merge the strings. The version
			// stands there only inside the build id, which is followed by the
			// build host's name, whose first character may be a digit and
			// then cannot be told from the version, and in strings of other
			// commands ("since 9.0.0") that differ between releases. They are
			// named valkey and have no version rather than a wrong one.
			`\x00((?:[7-9]|[1-9]\d)\.\d+\.\d+)\x00+7\.2\.4\x00+# Server\r\nredis_version:%s`),
	},
	{
		name:     "powerdns-authoritative",
		fileName: regexp.MustCompile(`^pdns_server$`),
		versionString: fixedPattern(
			// the banner of pdns_server --version, "...GPL version 2." and
			// the version with the space that starts it, before the build
			// time or the feature list
			`GPL version 2\.\x00+ (\d+\.\d+\.\d+)\x00`),
	},
	{
		name:     "powerdns-recursor",
		fileName: regexp.MustCompile(`^pdns_recursor$`),
		versionString: fixedPattern(
			// the version as the startup banner prints it, " 5.4.9" with a
			// leading space, which the neighbours change from build to build
			// (the copyright line, the file names of the web server's style
			// sheets, the metric help texts). The libraries compiled in carry
			// strings of that shape too, "\x00 1.0.2\x00", so the major
			// version is limited to the 4 and 5 series the Recursor has
			// shipped. Checked on 4.9.9, 5.1.10, 5.2.13, 5.3.15 and 5.4.9
			// (two builds), where it is the only match.
			`\x00 ([45]\.\d+\.\d+)\x00`),
	},
	{
		name:     "dnsdist",
		fileName: regexp.MustCompile(`^dnsdist$`),
		versionString: fixedPattern(
			// the program name and version the banner prints, before the
			// warranty text
			`\x00dnsdist (\d+\.\d+\.\d+)\x00`),
	},
	{
		name: "icinga2",
		// the daemon, <libdir>/icinga2/sbin/icinga2, which /usr/sbin/icinga2
		// starts
		fileName: regexp.MustCompile(`^icinga2$`),
		versionString: fixedPattern(
			// what icinga2 --version calls the version, "r2.14.6-1": r, the
			// version and the package's release number
			`\x00r(\d+\.\d+\.\d+)-\d+\x00`),
	},
	{
		name:     "rspamd",
		fileName: regexp.MustCompile(`^rspamd$`),
		versionString: fixedPattern(
			// the line the master process logs while it loads its
			// configuration. The version is also stored alone, but between
			// strings that differ from build to build.
			`\x00rspamd (\d+\.\d+\.\d+) is loading configuration, build id: `),
	},
	{
		name: "dovecot",
		// the master process. Its helper processes, anvil, log, config and
		// the login processes, run from the same directory with names of
		// their own and carry no version.
		fileName: regexp.MustCompile(`^dovecot$`),
		versionString: fixedPattern(
			// what the master process logs at startup: "Dovecot v2.3.21.1
			// (d492236fa0) starting up", with a release number in 2.4,
			// "v2.4.1-4", and the packager's suffix in some builds,
			// "v2.4.5-2+debian13", which is left out
			`Dovecot v(\d+\.\d+\.\d+(?:\.\d+|-\d+)?)(?:\+[0-9A-Za-z.~]+)? \([0-9a-f]+\) starting up`),
	},
	{
		name: "clickhouse",
		// one multi-call binary, which a clickhouse-server link starts;
		// /proc names the file the link points to
		fileName: regexp.MustCompile(`^clickhouse(-server)?$`),
		versionString: fixedPattern(
			// VERSION_STRING with its program name. It sits 13 MB into
			// binaries of 480 and 550 MB (2.3 % and 0.3 %); a binary without
			// it is not read further than the limit, which would be most of
			// the file over SSH.
			`\x00ClickHouse (\d+\.\d+\.\d+\.\d+)\x00`),
		scanLimit: 32 << 20,
	},
	{
		name:     "openldap",
		fileName: regexp.MustCompile(`^slapd$`),
		versionString: fixedPattern(
			// the SCCS identification every OpenLDAP build embeds,
			// "@(#) $OpenLDAP: slapd 2.6.10+dfsg-1 (May 29 2025 23:41:48) $";
			// the packager's suffix after the version is left out
			`\$OpenLDAP: slapd (\d+\.\d+\.\d+)[^ \x00]* \(`),
	},
	{
		name: "sap-hana",
		// the server processes of the database. hdbsql, hdbrsutil and
		// sapstartsrv are left out: they also run without a database.
		fileName: regexp.MustCompile(`^hdb(daemon|nameserver|indexserver|compileserver|preprocessor|webdispatcher|xsengine|scriptserver|docstore|diserver|dpserver)$`),
		metadata: hanaRevisionDir,
	},
	{
		name:     "sap-kernel",
		fileName: regexp.MustCompile(`^(disp\+work|jstart|msg_server|enq_server|enserver|gwrd|icman|sapwebdisp)$`),
		metadata: sapKernelManifest,
	},
}

// fixedPattern is a versionString for software whose pattern does not
// depend on the file name.
func fixedPattern(expr string) func(string) *regexp.Regexp {
	re := regexp.MustCompile(expr)
	return func(string) *regexp.Regexp { return re }
}

// Identify reads what the binary is from the file, without running it. fs
// may be nil when the connection cannot read files; then only what the
// process listing carried is used.
func Identify(fs afero.Fs, b Binary) Identity {
	if b.Hosted != nil {
		return *b.Hosted
	}
	fileName := executableName(b.Path)

	if fs != nil {
		// A release build stamps its version with linker flags rather than
		// tagging its module, which leaves the build information with only a
		// pseudo-version, such as v0.0.0-20261008172703-eab0c2d0a9e9 for
		// cnspec 14.4.0. The Windows version resource then knows better.
		if id, ok := goIdentity(fs, b); ok && (goReleaseVersion(id.Version) || peVersion(b.VersionInfo) == "") {
			return id
		}
	}

	var runtime *knownRuntime
	for i := range knownRuntimes {
		if knownRuntimes[i].fileName.MatchString(fileName) {
			runtime = &knownRuntimes[i]
			break
		}
	}

	if runtime == nil && b.VersionInfo == nil && fs != nil {
		if id, ok := bundleIdentity(fs, b.Path); ok {
			return id
		}
	}

	id := Identity{Name: fileName}
	if runtime != nil {
		id.Name = runtime.name
	} else if name := peName(b.VersionInfo); name != "" {
		id.Name = name
	}
	if b.VersionInfo != nil {
		id.Vendor = b.VersionInfo.CompanyName
	}

	switch {
	// A file beside the binary describes the file at its path. A binary
	// replaced while it runs is no longer that file, so only its own
	// contents are asked.
	case runtime != nil && runtime.metadata != nil && fs != nil && b.ContentPath == "" && id.fromMetadata(fs, b.Path, runtime):
	case b.VersionInfo != nil && peVersion(b.VersionInfo) != "":
		id.Version = peVersion(b.VersionInfo)
		id.VersionSource = SourcePEVersionInfo
	case runtime != nil && runtime.symbols != nil && fs != nil && id.fromSymbols(fs, b, runtime):
	case runtime != nil && runtime.versionString != nil && fs != nil:
		if v, group, ok := scanVersionString(fs, b, runtime.versionString(fileName), runtime.scanLimit); ok {
			id.Version = v
			id.VersionSource = SourceVersionString
			if product := runtime.products[group]; product != "" {
				id.Name = product
			}
		}
	}

	// The header gives a version with a release number, "8.0.36-28", only
	// when its compilation comment says Percona Server.
	if runtime != nil && runtime.name == "mysql" && id.VersionSource == SourceInstallMetadata && perconaVersion.MatchString(id.Version) {
		id.Name = "percona-server"
	}

	// Percona Server for MongoDB is mongod with Percona's release number
	// after the version. Upstream MongoDB has no bare -N suffix.
	if runtime != nil && runtime.name == "mongodb" && id.VersionSource == SourceSymbolTable && perconaVersion.MatchString(id.Version) {
		id.Name = "percona-server-mongodb"
	}

	// MariaDB 10.0 and later and XAMPP's MariaDB 10.1 still run as mysqld.
	// A binary with a version resource is decided by the same rules as the
	// Windows package scan: the product name first, then the version (MySQL
	// went from 5.7 to 8.0). A mysqld they can't classify stays mysql. The
	// mariadbd.exe sibling the package scan also uses is not looked at here,
	// since mariadbd is its own known runtime.
	// Without a version resource the binary's own strings have already
	// named MariaDB, and the version is not asked: MySQL 26.10.0 is not
	// MariaDB.
	if runtime != nil && id.Name == "mysql" && b.VersionInfo != nil {
		if mariadb, ok := packages.IsMariaDBServer(b.VersionInfo.ProductName, id.Version); ok && mariadb {
			id.Name = "mariadb"
		}
	}

	return id
}

func (id *Identity) fromMetadata(fs afero.Fs, path string, runtime *knownRuntime) bool {
	version, vendor, ok := runtime.metadata(fs, path)
	if !ok {
		return false
	}
	id.Version = version
	id.VersionSource = SourceInstallMetadata
	if vendor != "" {
		id.Vendor = vendor
	}
	return true
}

// fromSymbols reads the version through the runtime's symbol table reader.
func (id *Identity) fromSymbols(fs afero.Fs, b Binary, runtime *knownRuntime) bool {
	f, err := openContent(fs, b)
	if err != nil {
		return false
	}
	defer f.Close()
	version, ok := runtime.symbols(f)
	if !ok {
		return false
	}
	id.Version = version
	id.VersionSource = SourceSymbolTable
	return true
}

// executableName is the file name of an executable, lower case and without
// a Windows .exe extension.
func executableName(p string) string {
	name := p[strings.LastIndexAny(p, `/\`)+1:]
	name = strings.ToLower(name)
	return strings.TrimSuffix(name, ".exe")
}

// dirOf returns the directory of p, for either path separator, and the
// separator it uses.
func dirOf(p string) (string, string) {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "", "/"
	}
	return p[:i], p[i : i+1]
}

// goIdentity reads the build information the Go toolchain embeds in every
// binary it links. The main module's path names the software. Only the main
// module is reported: the dependency modules compiled into the binary are
// not running software of their own.
func goIdentity(fs afero.Fs, b Binary) (Identity, bool) {
	f, err := openContent(fs, b)
	if err != nil {
		return Identity{}, false
	}
	defer f.Close()

	info, err := buildinfo.Read(f)
	if err != nil {
		return Identity{}, false
	}
	if info.Main.Path == "" {
		return goToolchainIdentity(info)
	}

	id := Identity{Name: info.Main.Path}
	// "(devel)" is what a build from a source checkout records: no version
	if v := info.Main.Version; v != "" && v != "(devel)" {
		id.Version = v
		id.VersionSource = SourceGoBuildInfo
	}
	return id, true
}

// goReleaseVersion reports whether v is a version a module was tagged with,
// not a pseudo-version for an untagged commit.
func goReleaseVersion(v string) bool {
	return v != "" && !module.IsPseudoVersion(v)
}

// goToolchainIdentity identifies a command of the Go distribution, such as
// go or gofmt. It is built from the standard library alone, records no main
// module, and is versioned with the toolchain that built it.
func goToolchainIdentity(info *buildinfo.BuildInfo) (Identity, bool) {
	if !strings.HasPrefix(info.Path, "cmd/") {
		return Identity{}, false
	}
	id := Identity{Name: "go"}
	if v, ok := strings.CutPrefix(info.GoVersion, "go"); ok && v != "" {
		// a toolchain built from source records "devel go1.x-<hash>"
		if !strings.Contains(v, " ") {
			id.Version = v
			id.VersionSource = SourceGoBuildInfo
		}
	}
	return id, true
}

// bundleIdentity reads the Info.plist of the macOS bundle (an application,
// app extension, XPC service or helper app) whose executable p is: the
// bundle's name and the version it shows users. A bundle without a version
// identifies nothing beyond the file name.
func bundleIdentity(fs afero.Fs, p string) (Identity, bool) {
	bundle, executable, ok := strings.CutLast(p, bundleExecutableDir)
	if !ok || bundle == "" || strings.Contains(executable, "/") {
		return Identity{}, false
	}
	f, err := fs.Open(bundle + "/Contents/Info.plist")
	if err != nil {
		return Identity{}, false
	}
	defer f.Close()
	// an Info.plist is a few kilobytes; the limit keeps a damaged one from
	// being read whole
	data, err := io.ReadAll(io.LimitReader(f, maxInfoPlist))
	if err != nil {
		return Identity{}, false
	}
	var info struct {
		Name        string `plist:"CFBundleName"`
		DisplayName string `plist:"CFBundleDisplayName"`
		Version     string `plist:"CFBundleShortVersionString"`
	}
	if _, err := plist.Unmarshal(data, &info); err != nil {
		return Identity{}, false
	}
	version := strings.TrimSpace(info.Version)
	if version == "" {
		return Identity{}, false
	}
	id := Identity{Name: executableName(p), Version: version, VersionSource: SourceBundleInfo}
	for _, name := range []string{info.Name, info.DisplayName} {
		if name = strings.TrimSpace(name); name != "" {
			id.Name = name
			break
		}
	}
	return id, true
}

// bundleExecutableDir is where a macOS bundle keeps its executable.
const bundleExecutableDir = "/Contents/MacOS/"

const maxInfoPlist = 1 << 20

// openContent opens the running file: the content path when there is one,
// which outlives a file replaced at its path, otherwise the path.
func openContent(fs afero.Fs, b Binary) (afero.File, error) {
	if b.ContentPath != "" {
		if f, err := fs.Open(b.ContentPath); err == nil {
			return f, nil
		}
	}
	return fs.Open(b.Path)
}

// SHA256 returns the lower-case hex SHA-256 digest of the running file.
func SHA256(fs afero.Fs, b Binary) (string, error) {
	// the digest of the bytes the entry was proven from; the path is not opened
	if b.Hosted != nil {
		if b.Digest == "" {
			return "", errors.New("the digest of a hosted entry is taken when it is read")
		}
		return b.Digest, nil
	}
	f, err := openContent(fs, b)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// maxVersionScan bounds how much of a binary is read looking for a version
// string. The node binary carries its version 50 MB into 123 MB.
const maxVersionScan = 256 << 20

// scanVersionString returns the version and the name of the group of re it
// was found in, empty for an unnamed one.
func scanVersionString(fs afero.Fs, b Binary, re *regexp.Regexp, limit int64) (version, group string, ok bool) {
	f, err := openContent(fs, b)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	if limit <= 0 {
		limit = maxVersionScan
	}
	version, group, err = findGroupInReader(f, re, limit)
	if err != nil {
		return "", "", false
	}
	return version, group, version != ""
}

const (
	scanChunk = 1 << 20
	// scanOverlap is carried from one chunk into the next so a version
	// string that straddles the chunk boundary is still found whole.
	scanOverlap = 256
)

// findInReader returns the first group that matched in re's first match
// within the first limit bytes of r, or "" when there is none.
func findInReader(r io.Reader, re *regexp.Regexp, limit int64) (string, error) {
	v, _, err := findGroupInReader(r, re, limit)
	return v, err
}

// findGroupInReader is findInReader that also returns the name of the group
// that matched.
func findGroupInReader(r io.Reader, re *regexp.Regexp, limit int64) (string, string, error) {
	names := re.SubexpNames()
	buf := make([]byte, 0, scanChunk+scanOverlap)
	chunk := make([]byte, scanChunk)
	var read int64
	for read < limit {
		n, err := io.ReadFull(r, chunk[:min(int64(scanChunk), limit-read)])
		read += int64(n)
		buf = append(buf, chunk[:n]...)
		if m := re.FindSubmatch(buf); len(m) > 1 {
			for i, group := range m[1:] {
				if len(group) > 0 {
					return string(group), names[i+1], nil
				}
			}
		}
		if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
			return "", "", nil
		}
		if err != nil {
			return "", "", err
		}
		if len(buf) > scanOverlap {
			buf = append(buf[:0], buf[len(buf)-scanOverlap:]...)
		}
	}
	return "", "", nil
}

// peVersion is the version of a Windows version resource: the product
// version, else the file version. Both are free text. A file version often
// carries a build tag after a space, "10.0.17763.1 (WinBuild.160101.0800)",
// and older resources separate the parts with commas, "1, 0, 0, 1".
func peVersion(vi *PEVersionInfo) string {
	if vi == nil {
		return ""
	}
	v := vi.ProductVersion
	if v == "" {
		v = vi.FileVersion
	}
	v = strings.TrimSpace(v)
	if strings.Contains(v, ",") {
		v = strings.ReplaceAll(v, " ", "")
		v = strings.ReplaceAll(v, ",", ".")
		return v
	}
	v, _, _ = strings.Cut(v, " ")
	return v
}

// mysqlVersionHeader reads the version from the mysql_version.h header the
// MySQL tarballs install beside the binary, <prefix>/bin/mysqld and
// <prefix>/include/mysql_version.h. Only a plain version is taken: the
// header of MariaDB carries a suffix, "10.6.18-MariaDB", and has no version
// here rather than one of MySQL's. Percona Server's is "8.0.36-28", taken
// only when its compilation comment names Percona Server. On Windows the
// version resource of mysqld.exe is the source, as before.
func mysqlVersionHeader(fs afero.Fs, path string) (string, string, bool) {
	if strings.HasSuffix(strings.ToLower(path), ".exe") {
		return "", "", false
	}
	bin, sep := dirOf(path)
	prefix, _ := dirOf(bin)
	f, err := fs.Open(prefix + sep + "include" + sep + "mysql_version.h")
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	v, ok := parseMysqlVersionHeader(f)
	return v, "", ok
}

var (
	mysqlServerVersionDefine = regexp.MustCompile(`^#define\s+MYSQL_SERVER_VERSION\s+"(\d+\.\d+\.\d+(?:-\d+)?)"\s*$`)
	perconaCommentDefine     = regexp.MustCompile(`^#define\s+MYSQL_COMPILATION_COMMENT\s+"Percona Server[ ,(]`)
	// perconaVersion is Percona Server's version, MySQL's with its own
	// release number: "8.0.36-28"
	perconaVersion = regexp.MustCompile(`^\d+\.\d+\.\d+-\d+$`)
)

// parseMysqlVersionHeader returns the server version. A version with a
// Percona release number is returned only when the header's compilation
// comment says Percona Server.
func parseMysqlVersionHeader(r io.Reader) (string, bool) {
	var version string
	var percona bool
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if m := mysqlServerVersionDefine.FindStringSubmatch(line); m != nil && version == "" {
			version = m[1]
		} else if perconaCommentDefine.MatchString(line) {
			percona = true
		}
	}
	if version == "" || (perconaVersion.MatchString(version) && !percona) {
		return "", false
	}
	return version, true
}

// nodeVersionHeader reads the version from the node_version.h header the
// node distribution installs beside its binary, <prefix>/bin/node and
// <prefix>/include/node/node_version.h.
func nodeVersionHeader(fs afero.Fs, path string) (string, string, bool) {
	bin, sep := dirOf(path)
	prefix, _ := dirOf(bin)
	f, err := fs.Open(prefix + sep + "include" + sep + "node" + sep + "node_version.h")
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	v, ok := parseNodeVersionHeader(f)
	return v, "", ok
}

var nodeVersionDefine = regexp.MustCompile(`^#define NODE_(MAJOR|MINOR|PATCH)_VERSION (\d+)\s*$`)

func parseNodeVersionHeader(r io.Reader) (string, bool) {
	parts := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if m := nodeVersionDefine.FindStringSubmatch(scanner.Text()); m != nil {
			if _, ok := parts[m[1]]; !ok {
				parts[m[1]] = m[2]
			}
		}
	}
	if parts["MAJOR"] == "" || parts["MINOR"] == "" || parts["PATCH"] == "" {
		return "", false
	}
	return parts["MAJOR"] + "." + parts["MINOR"] + "." + parts["PATCH"], true
}

// javaReleaseFile reads the release file at the root of a Java runtime,
// <home>/bin/java and <home>/release. A Java 8 JDK runs its JRE's binary,
// <home>/jre/bin/java, with the release file one directory further up.
func javaReleaseFile(fs afero.Fs, path string) (string, string, bool) {
	bin, sep := dirOf(path)
	home, _ := dirOf(bin)
	for range 2 {
		if home == "" {
			break
		}
		if f, err := fs.Open(home + sep + "release"); err == nil {
			version, vendor, ok := parseJavaRelease(f)
			f.Close()
			if ok {
				return version, vendor, true
			}
		}
		home, _ = dirOf(home)
	}
	return "", "", false
}

// rubyPkgConfig reads the version from the pkg-config file ruby installs,
// <prefix>/lib/pkgconfig/ruby-4.0.pc, whose MAJOR, MINOR and TEENY are the
// version. A ruby linked to a shared libruby carries no version of its own.
// The file is ruby's when its RUBY_INSTALL_NAME is the binary's name.
func rubyPkgConfig(fs afero.Fs, path string) (string, string, bool) {
	bin, sep := dirOf(path)
	prefix, _ := dirOf(bin)
	if prefix == "" {
		return "", "", false
	}
	dir := prefix + sep + "lib" + sep + "pkgconfig"
	entries, err := afero.ReadDir(fs, dir)
	if err != nil {
		return "", "", false
	}
	name := path[strings.LastIndexAny(path, `/\`)+1:]
	for _, e := range entries {
		if !rubyPkgConfigName.MatchString(e.Name()) {
			continue
		}
		f, err := fs.Open(dir + sep + e.Name())
		if err != nil {
			continue
		}
		version, installName := parseRubyPkgConfig(f)
		f.Close()
		if version != "" && installName == name {
			return version, "", true
		}
	}
	return "", "", false
}

var rubyPkgConfigName = regexp.MustCompile(`^ruby(-\d+\.\d+)?\.pc$`)

// parseRubyPkgConfig reads the version, MAJOR.MINOR.TEENY, and
// RUBY_INSTALL_NAME from ruby's pkg-config file, whose values refer to
// other variables as ${name}.
func parseRubyPkgConfig(r io.Reader) (version, installName string) {
	vars := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if key, value, ok := strings.Cut(scanner.Text(), "="); ok {
			vars[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	expand := func(v string) string {
		// a few rounds resolve the nesting ruby writes, and end a cycle
		for range 4 {
			v = pkgConfigVar.ReplaceAllStringFunc(v, func(ref string) string {
				return vars[ref[2:len(ref)-1]]
			})
		}
		return v
	}
	major, minor, teeny := expand(vars["MAJOR"]), expand(vars["MINOR"]), expand(vars["TEENY"])
	installName = expand(vars["RUBY_INSTALL_NAME"])
	if major == "" || minor == "" || teeny == "" {
		return "", installName
	}
	return major + "." + minor + "." + teeny, installName
}

var pkgConfigVar = regexp.MustCompile(`\$\{[A-Za-z0-9_]+\}`)

// parseJavaRelease reads JAVA_VERSION and IMPLEMENTOR from a Java release
// file, KEY="value" lines.
func parseJavaRelease(r io.Reader) (string, string, bool) {
	var version, vendor string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch strings.TrimSpace(key) {
		case "JAVA_VERSION":
			version = value
		case "IMPLEMENTOR":
			vendor = value
		}
	}
	return version, vendor, version != ""
}

var hanaRevisionDirName = regexp.MustCompile(`^HDB_(\d+\.\d{2}\.\d{3}\.\d{2})\.\d+_[0-9a-f]{40}$`)

// hanaRevisionDir reads the version from the name of the directory the binary
// is in. HANA installs each revision into its own,
// HDB_<version>.<build id>_<git hash>.
func hanaRevisionDir(_ afero.Fs, path string) (string, string, bool) {
	dir, _ := dirOf(path)
	m := hanaRevisionDirName.FindStringSubmatch(dir[strings.LastIndexAny(dir, `/\`)+1:])
	if m == nil {
		return "", "", false
	}
	return m[1], "", true
}

const maxSapManifest = 64 << 10

// sapKernelManifest reads the version, "<release>.<patch>", from the
// sapmanifest.mf beside an SAP kernel executable.
//
// TODO: the key spelling follows the manifest of SAP's installer archives and
// has to be confirmed against the file of an installed kernel. Until then, a
// file without these keys gives no version rather than a guess.
func sapKernelManifest(fs afero.Fs, path string) (string, string, bool) {
	dir, sep := dirOf(path)
	f, err := fs.Open(dir + sep + "sapmanifest.mf")
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	// a file over the limit is not read in part: a patch number cut short
	// would still look like one
	data, err := io.ReadAll(io.LimitReader(f, maxSapManifest+1))
	if err != nil || len(data) > maxSapManifest {
		return "", "", false
	}
	v, ok := parseSapManifest(string(data))
	return v, "", ok
}

var (
	sapKernelRelease = regexp.MustCompile(`^\d{3}$`)
	sapKernelPatch   = regexp.MustCompile(`^\d{1,5}$`)
)

// parseSapManifest reads the kernel release and patch number from
// "key: value" or "key=value" lines. A key given twice with different values
// gives no version.
func parseSapManifest(manifest string) (string, bool) {
	values := map[string]string{}
	for line := range strings.Lines(manifest) {
		i := strings.IndexAny(line, ":=")
		if i < 0 {
			continue
		}
		key := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(line[:i])), "_", " ")
		if key != "kernel release" && key != "kernel patch number" {
			continue
		}
		value := strings.TrimSpace(line[i+1:])
		if old, ok := values[key]; ok && old != value {
			return "", false
		}
		values[key] = value
	}
	release, patch := values["kernel release"], values["kernel patch number"]
	if !sapKernelRelease.MatchString(release) || !sapKernelPatch.MatchString(patch) {
		return "", false
	}
	return release + "." + patch, true
}

// peName is the name a version resource gives its file: the product's name,
// or the file's description for a component of Windows, whose product name
// is the operating system's. It is empty for a component without a
// description, which the file's own name then describes better.
func peName(vi *PEVersionInfo) string {
	if vi == nil {
		return ""
	}
	if windowsProductName(vi.ProductName) {
		return vi.FileDescription
	}
	return vi.ProductName
}

// windowsProductName reports whether name is the product name the
// components of Windows carry, "Microsoft® Windows® Operating System", in
// any of its spellings.
func windowsProductName(name string) bool {
	name = strings.NewReplacer("®", " ", "(R)", " ", "(r)", " ").Replace(name)
	return strings.EqualFold(strings.Join(strings.Fields(name), " "), "Microsoft Windows Operating System")
}
