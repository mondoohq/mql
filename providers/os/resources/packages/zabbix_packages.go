// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bufio"
	"bytes"
	"io"
	"regexp"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/purl"
)

// Zabbix built from source is in no package database. The official Zabbix
// container images (zabbix/zabbix-server-*, zabbix-proxy-*, zabbix-web-*,
// zabbix-agent, zabbix-agent2, zabbix-web-service) compile Zabbix from the
// source tarball and copy the result into the image, and so does a host where
// Zabbix was installed with `make install`. Without this manager `packages`
// reports no Zabbix at all for them.
//
// Each component found is reported as a generic package:
//
//	pkg:generic/zabbix/server@<V>       zabbix_server
//	pkg:generic/zabbix/proxy@<V>        zabbix_proxy
//	pkg:generic/zabbix/agent@<V>        zabbix_agentd
//	pkg:generic/zabbix/agent2@<V>       zabbix_agent2
//	pkg:generic/zabbix/web-service@<V>  zabbix_web_service
//	pkg:generic/zabbix/frontend@<V>     the PHP frontend
//
// The namespace is the fixed vendor "zabbix", never the platform name
// purl.NewPackageURL would inject, and the package name is the purl name (see
// oracle_packages.go for why the two must be the same).
//
// A component is reported only when no installed package owns its file: a
// Zabbix installed from the distribution's or Zabbix's own repository is
// already in the inventory under its deb, rpm or apk name and must not be
// reported twice. See zabbixOwnership.
//
// The version is read from the files, never by running the binaries:
//
//   - zabbix_server, zabbix_proxy and zabbix_agentd (C) carry the string
//     "Zabbix <V>" (the HTTP user agent) as a NUL-terminated literal.
//   - zabbix_agent2 and zabbix_web_service (Go) build their version from
//     integer constants at run time, so no version literal exists. The binary
//     does carry the source path of the version package in its file table,
//     ".../zabbix-<V>/src/go/pkg/version/version.go": the directory the
//     source tarball unpacks to. A build from a differently named directory or
//     with -trimpath has no version that can be read and is skipped.
//   - the frontend's include/defines.inc.php defines ZABBIX_VERSION.
//
// A version that does not match zabbixVersionPattern is never guessed at: the
// component is logged and skipped.

// ZabbixPkgFormat is the format of the packages reported for Zabbix built
// from source.
const ZabbixPkgFormat = "zabbix"

const (
	zabbixNamespace = "zabbix"
	zabbixVendor    = "Zabbix"

	// zabbixMaxBinarySize bounds the binaries read. zabbix_agent2 is about
	// 18 MB, zabbix_server about 6 MB.
	zabbixMaxBinarySize = 128 << 20
	// zabbixMaxPHPSize bounds defines.inc.php, which is about 90 KB.
	zabbixMaxPHPSize = 4 << 20
	// zabbixScanChunk and zabbixScanOverlap size the streaming search of a
	// binary. The overlap is longer than any marker match, so a match
	// spanning two chunks is still found.
	zabbixScanChunk   = 64 << 10
	zabbixScanOverlap = 256
)

// zabbixSource is where a Zabbix built from source comes from: neither the
// operating system nor a repository.
var zabbixSource = Source{OSProvided: osProvided(false), Channel: ChannelDirect, Name: "source-build"}

// zabbixVersionPattern is a Zabbix release version: major.minor.patch with an
// optional pre-release suffix as Zabbix spells it (7.0.0alpha1, 7.0.0beta2,
// 7.0.0rc1).
const zabbixVersionPattern = `[0-9]+\.[0-9]+\.[0-9]+(?:(?:alpha|beta|rc)[0-9]+)?`

var (
	// zabbixCMarker matches the NUL-terminated "Zabbix <V>" literal of the C
	// daemons.
	zabbixCMarker = regexp.MustCompile(`\x00Zabbix (` + zabbixVersionPattern + `)\x00`)
	// zabbixGoMarker matches the file-table entry of the Go version package.
	zabbixGoMarker = regexp.MustCompile(`/zabbix-(` + zabbixVersionPattern + `)/src/go/pkg/version/version\.go\x00`)
	// zabbixPHPMarker matches the frontend's version constant.
	zabbixPHPMarker = regexp.MustCompile(`(?m)^define\('ZABBIX_VERSION',\s*'(` + zabbixVersionPattern + `)'\);`)
)

// zabbixComponent is one Zabbix program and where it is installed.
type zabbixComponent struct {
	// name is the purl name and the package name.
	name  string
	title string
	// paths are the locations checked: the official images and packages use
	// /usr/sbin, `make install` with the default prefix /usr/local/sbin.
	paths  []string
	marker *regexp.Regexp
	// binary selects the streaming search; otherwise the file is read whole.
	binary bool
	// ownerName reports whether a package name is one of the distribution or
	// Zabbix repository packages that install this component. It is only
	// consulted when the package database cannot say who owns the file.
	ownerName func(string) bool
}

// zabbixPkgName matches the names Zabbix's own repositories and the
// distributions give their packages: zabbix-<x>, and versioned names such as
// zabbix70-<x> or zabbix7.0-<x>.
var zabbixPkgName = regexp.MustCompile(`^zabbix[0-9.]*-(.+)$`)

func zabbixPkgSuffix(name string) (string, bool) {
	m := zabbixPkgName.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

var zabbixComponents = []zabbixComponent{
	{
		name: "server", title: "Zabbix server", binary: true, marker: zabbixCMarker,
		paths: []string{"/usr/sbin/zabbix_server", "/usr/local/sbin/zabbix_server"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			return ok && (s == "server" || strings.HasPrefix(s, "server-"))
		},
	},
	{
		name: "proxy", title: "Zabbix proxy", binary: true, marker: zabbixCMarker,
		paths: []string{"/usr/sbin/zabbix_proxy", "/usr/local/sbin/zabbix_proxy"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			return ok && (s == "proxy" || strings.HasPrefix(s, "proxy-"))
		},
	},
	{
		name: "agent", title: "Zabbix agent", binary: true, marker: zabbixCMarker,
		paths: []string{"/usr/sbin/zabbix_agentd", "/usr/local/sbin/zabbix_agentd"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			return ok && s == "agent"
		},
	},
	{
		name: "agent2", title: "Zabbix agent 2", binary: true, marker: zabbixGoMarker,
		paths: []string{"/usr/sbin/zabbix_agent2", "/usr/local/sbin/zabbix_agent2"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			return ok && s == "agent2"
		},
	},
	{
		name: "web-service", title: "Zabbix web service", binary: true, marker: zabbixGoMarker,
		paths: []string{"/usr/sbin/zabbix_web_service", "/usr/local/sbin/zabbix_web_service"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			return ok && s == "web-service"
		},
	},
	{
		name: "frontend", title: "Zabbix frontend", marker: zabbixPHPMarker,
		// The official web images and the 7.x packages keep the frontend in
		// /usr/share/zabbix; later package layouts move it to its ui directory.
		paths: []string{"/usr/share/zabbix/include/defines.inc.php", "/usr/share/zabbix/ui/include/defines.inc.php"},
		ownerName: func(n string) bool {
			s, ok := zabbixPkgSuffix(n)
			if !ok || s == "web-service" {
				return false
			}
			return s == "frontend-php" || s == "web" || strings.HasPrefix(s, "web-")
		},
	},
}

// zabbixCandidate is a component file that exists on the target.
type zabbixCandidate struct {
	comp *zabbixComponent
	path string
}

// findZabbixCandidates returns the component files that exist. It is a Stat
// per path, the probe that keeps hosts without Zabbix from paying for more.
func findZabbixCandidates(fs afero.Fs) []zabbixCandidate {
	var out []zabbixCandidate
	for i := range zabbixComponents {
		c := &zabbixComponents[i]
		for _, p := range c.paths {
			if st, err := fs.Stat(p); err == nil && !st.IsDir() {
				out = append(out, zabbixCandidate{comp: c, path: p})
			}
		}
	}
	return out
}

// ZabbixPkgManager reports the Zabbix components of a host that no package
// manager installed.
type ZabbixPkgManager struct {
	conn     shared.Connection
	platform *inventory.Platform
	// others are the host's package managers, asked who owns a file.
	others []OperatingSystemPkgManager
}

func (z *ZabbixPkgManager) Name() string   { return "Zabbix Source Build Package Manager" }
func (z *ZabbixPkgManager) Format() string { return ZabbixPkgFormat }

func (z *ZabbixPkgManager) Available() (map[string]PackageUpdate, error) {
	return map[string]PackageUpdate{}, nil
}

// UpdatesUnknown: a source build has no repository the host can ask for a
// newer version.
func (z *ZabbixPkgManager) UpdatesUnknown() bool { return true }

func (z *ZabbixPkgManager) Files(name string, version string, arch string) ([]FileRecord, error) {
	return nil, nil
}

// List never fails: a component that cannot be read is logged and left out,
// so the rest of the inventory is not lost over Zabbix.
func (z *ZabbixPkgManager) List() ([]Package, error) {
	fs := z.conn.FileSystem()
	candidates := findZabbixCandidates(fs)
	if len(candidates) == 0 {
		return nil, nil
	}
	own := newZabbixOwnership(z.conn, z.others, candidates)

	var pkgs []Package
	for _, c := range candidates {
		if owner := own.owner(c); owner != "" {
			log.Debug().Str("path", c.path).Str("package", owner).Msg("mql[packages]> zabbix: file belongs to an installed package, skipping")
			continue
		}
		version, ok := readZabbixVersion(fs, c)
		if !ok {
			continue
		}
		pkgs = append(pkgs, zabbixPackage(c, version, z.platform))
	}
	return pkgs, nil
}

func zabbixPackage(c zabbixCandidate, version string, platform *inventory.Platform) Package {
	arch := ""
	if c.comp.binary && platform != nil {
		arch = platform.Arch
	}
	src := zabbixSource
	return Package{
		Name:        c.comp.name,
		Version:     version,
		Arch:        arch,
		Format:      ZabbixPkgFormat,
		Vendor:      zabbixVendor,
		Description: c.comp.title + " " + c.path,
		// A nil platform on purpose: the namespace is the fixed vendor, and the
		// platform would add a distro qualifier that means nothing here.
		PUrl:           purl.NewPackageURL(nil, purl.TypeGeneric, c.comp.name, version, purl.WithNamespace(zabbixNamespace)).String(),
		Files:          []FileRecord{{Path: c.path}},
		FilesAvailable: PkgFilesIncluded,
		source:         &src,
	}
}

// readZabbixVersion reads the version of a component file, or reports false.
func readZabbixVersion(fs afero.Fs, c zabbixCandidate) (string, bool) {
	st, err := fs.Stat(c.path)
	if err != nil {
		log.Debug().Err(err).Str("path", c.path).Msg("mql[packages]> zabbix: cannot stat file")
		return "", false
	}
	limit := int64(zabbixMaxPHPSize)
	if c.comp.binary {
		limit = zabbixMaxBinarySize
	}
	if st.Size() > limit {
		log.Warn().Str("path", c.path).Int64("size", st.Size()).Msg("mql[packages]> zabbix: file too large, skipping")
		return "", false
	}
	f, err := fs.Open(c.path)
	if err != nil {
		log.Debug().Err(err).Str("path", c.path).Msg("mql[packages]> zabbix: cannot open file")
		return "", false
	}
	defer f.Close()

	var version string
	if c.comp.binary {
		version = scanZabbixMarker(f, c.comp.marker)
	} else {
		data, err := io.ReadAll(io.LimitReader(f, limit))
		if err != nil {
			log.Debug().Err(err).Str("path", c.path).Msg("mql[packages]> zabbix: cannot read file")
			return "", false
		}
		if m := c.comp.marker.FindSubmatch(data); m != nil {
			version = string(m[1])
		}
	}
	if version == "" {
		log.Warn().Str("path", c.path).Msg("mql[packages]> zabbix: no version found, skipping")
		return "", false
	}
	return version, true
}

// scanZabbixMarker streams r in chunks and returns the first submatch of
// marker. Memory stays at one chunk plus the overlap whatever the file size.
func scanZabbixMarker(r io.Reader, marker *regexp.Regexp) string {
	buf := make([]byte, zabbixScanOverlap+zabbixScanChunk)
	carry := 0
	for {
		n, err := io.ReadFull(r, buf[carry:])
		active := buf[:carry+n]
		if m := marker.FindSubmatch(active); m != nil {
			return string(m[1])
		}
		if err != nil {
			// io.EOF or io.ErrUnexpectedEOF: the whole input has been searched.
			return ""
		}
		carry = copy(buf, active[len(active)-zabbixScanOverlap:])
	}
}

// zabbixOwnership answers whether an installed package owns a component file.
//
// It reads the package databases on the file system where that is cheap and
// complete: the dpkg file lists (/var/lib/dpkg/info/*.list) and the apk
// database (F: and R: records). This works the same on a running host and on
// an image or snapshot. Other package managers are asked with their ownership
// command (rpm -qf, pacman -Qo) when the connection runs commands. Without
// commands, for those managers, a component counts as owned when an installed
// package carries one of the names Zabbix's packages use for it (see
// zabbixComponent.ownerName).
type zabbixOwnership struct {
	owners map[string]string // candidate path -> owning package
	conn   shared.Connection
	others []OperatingSystemPkgManager
	// names are the installed package names of the managers that could not be
	// asked by path; read once, on first use.
	names     []string
	namesRead bool
}

func newZabbixOwnership(conn shared.Connection, others []OperatingSystemPkgManager, candidates []zabbixCandidate) *zabbixOwnership {
	o := &zabbixOwnership{owners: map[string]string{}, conn: conn, others: others}
	// A dpkg or apk database lists /usr/sbin/x; on a merged-/usr system an
	// older package may list /sbin/x for the same file, so both spellings
	// are looked up.
	want := map[string]string{}
	for _, c := range candidates {
		want[c.path] = c.path
		if rest, ok := strings.CutPrefix(c.path, "/usr/"); ok {
			want["/"+rest] = c.path
		}
	}
	fs := conn.FileSystem()
	for _, pm := range others {
		switch pm.(type) {
		case *DebPkgManager:
			zabbixDpkgOwners(fs, want, o.owners)
		case *AlpinePkgManager:
			for _, p := range ApkDbPaths {
				if f, err := fs.Open(p); err == nil {
					zabbixApkOwners(f, want, o.owners)
					f.Close()
				}
			}
		}
	}
	return o
}

// owner returns the package that owns the candidate's file, or "".
func (o *zabbixOwnership) owner(c zabbixCandidate) string {
	if name, ok := o.owners[c.path]; ok {
		return name
	}
	runs := o.conn.Capabilities().Has(shared.Capability_RunCommand)
	for _, pm := range o.others {
		switch pm.(type) {
		case *DebPkgManager, *AlpinePkgManager:
			continue // their databases were read above
		}
		if resolver, ok := pm.(PkgFileOwnershipResolver); ok && runs {
			if name, err := resolver.FindFileOwner(c.path); err == nil && name != "" {
				return name
			}
			continue
		}
		if !o.namesRead {
			o.readNames()
		}
		for _, n := range o.names {
			if c.comp.ownerName(n) {
				return n
			}
		}
	}
	return ""
}

func (o *zabbixOwnership) readNames() {
	o.namesRead = true
	runs := o.conn.Capabilities().Has(shared.Capability_RunCommand)
	for _, pm := range o.others {
		switch pm.(type) {
		case *DebPkgManager, *AlpinePkgManager:
			continue
		}
		if _, ok := pm.(PkgFileOwnershipResolver); ok && runs {
			continue
		}
		pkgs, err := pm.List()
		if err != nil {
			log.Debug().Err(err).Str("pkgManager", pm.Name()).Msg("mql[packages]> zabbix: cannot list packages for the ownership check")
			continue
		}
		for _, p := range pkgs {
			o.names = append(o.names, p.Name)
		}
	}
}

// zabbixDpkgOwners records which dpkg package lists a wanted path. want maps
// each spelling of a path to the candidate path it stands for.
func zabbixDpkgOwners(fs afero.Fs, want map[string]string, owners map[string]string) {
	total := len(uniqueValues(want))
	entries, err := afero.ReadDir(fs, dpkgInfoDir)
	if err != nil {
		log.Debug().Err(err).Msg("mql[packages]> zabbix: cannot read the dpkg file lists")
		return
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".list")
		if !ok || e.IsDir() {
			continue
		}
		f, err := fs.Open(dpkgInfoDir + "/" + e.Name())
		if err != nil {
			continue
		}
		pkg, _, _ := strings.Cut(name, ":") // drop the multiarch qualifier
		zabbixMatchLines(f, func(line string) {
			if cand, ok := want[line]; ok {
				owners[cand] = pkg
			}
		})
		f.Close()
		if len(owners) == total {
			return
		}
	}
}

// zabbixApkOwners records which apk package lists a wanted path. The apk
// database names a package with P:, a directory with F: (relative to /) and a
// file in that directory with R:.
func zabbixApkOwners(r io.Reader, want map[string]string, owners map[string]string) {
	var pkg, dir string
	zabbixMatchLines(r, func(line string) {
		switch {
		case line == "":
			pkg, dir = "", ""
		case strings.HasPrefix(line, "P:"):
			pkg = line[2:]
		case strings.HasPrefix(line, "F:"):
			dir = line[2:]
		case strings.HasPrefix(line, "R:"):
			if cand, ok := want["/"+dir+"/"+line[2:]]; ok {
				owners[cand] = pkg
			}
		}
	})
}

func zabbixMatchLines(r io.Reader, visit func(string)) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for s.Scan() {
		visit(string(bytes.TrimRight(s.Bytes(), "\r")))
	}
}

func uniqueValues(m map[string]string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, v := range m {
		out[v] = struct{}{}
	}
	return out
}

// resolveZabbixPkgManager returns the manager for Zabbix built from source
// when the target is Linux and has a Zabbix component file, nil otherwise.
// others are the package managers already resolved for the target.
func resolveZabbixPkgManager(conn shared.Connection, platform *inventory.Platform, others []OperatingSystemPkgManager) OperatingSystemPkgManager {
	if platform == nil || !platform.IsFamily("linux") {
		return nil
	}
	if len(findZabbixCandidates(conn.FileSystem())) == 0 {
		return nil
	}
	return &ZabbixPkgManager{conn: conn, platform: platform, others: others}
}
