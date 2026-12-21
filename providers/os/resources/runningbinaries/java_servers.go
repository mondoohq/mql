// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bufio"
	"bytes"
	"errors"
	"io"
	iofs "io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// A Java application server runs as `java`: the executable of its process is
// the JVM, which says nothing about the server it hosts. The server is
// installed from an archive that no package owns, and its command line names
// it. For every running java process the command line is read, and a known
// server it starts becomes an entry of its own, by the archive of the
// installation that identifies its release (for Tomcat lib/catalina.jar), so
// that its digest can be looked up. A launcher such as jboss-modules.jar is
// shared by several releases and identifies the launcher, not the server.
//
// Only the arguments on the command line are read: --class-path=<path>,
// @argfiles and the options of the JDK_JAVA_OPTIONS environment variable are
// not. The vendors' start scripts do not use them for the properties read
// here.
//
// A user controls the command line, and the scan may run as root. Every path
// taken from it is checked to be a regular file (or a directory, for a
// listing) before it is opened: a FIFO would block the open forever, a device
// can have side effects, and /dev/zero reports size 0 and never ends. The
// check and the open are not atomic, so the file may change in between. That
// is accepted: the size limits below still bound what is read, and a
// replacement can at most make a wrong version appear for a path the user
// already controlled.

// javaProcScriptPrefix and javaProcScriptSuffix surround the pids of the java
// processes in the script that prints their working directory and arguments.
//
// For every pid the script prints a "\001pid <pid>" line, a "\001cwd <dir>"
// line (empty when the scanning user is refused the link, as it is for the
// processes of other users), the arguments one per line each prefixed with
// "+", and "\001end". The arguments come from /proc/<pid>/cmdline, which
// separates them with NUL. Any other byte is possible inside one, so every
// argument line carries the "+" prefix and the framing lines start with a
// control character; a line inside a record that is neither is invalid and
// ends the record. An argument that contains a newline is split into two by
// this encoding and may be mishandled. A process whose command line cannot be
// read prints no arguments and is dropped by the parser.
//
// A non-root user can read another user's cmdline, but not its exe or cwd.
const javaProcScriptPrefix = `for p in `
const javaProcScriptSuffix = `; do
  d=/proc/$p
  c=$(readlink "$d/cwd" 2>/dev/null)
  printf '\001pid %s\n\001cwd %s\n' "$p" "$c"
  { tr '\0' '\n' <"$d/cmdline"; echo; } 2>/dev/null | sed 's/^/+/'
  printf '\001end\n'
done; exit 0`

// Limits for what is read from a server installation.
var (
	// maxJarSize is the largest archive opened.
	maxJarSize int64 = 64 << 20
	// maxJarEntry is the largest entry or plain file read.
	maxJarEntry int64 = 1 << 20
)

const (
	javaFramePid = "\x01pid "
	javaFrameCwd = "\x01cwd "
	javaFrameEnd = "\x01end"
)

// javaProc is a java process: its working directory, empty when it could not
// be read, and its arguments, the first being how java was started.
type javaProc struct {
	Pid  int64
	Cwd  string
	Args []string
}

// javaProcScript builds the script that reads the command lines of pids.
func javaProcScript(pids []int64) string {
	var sb strings.Builder
	sb.WriteString(javaProcScriptPrefix)
	for i, pid := range pids {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(strconv.FormatInt(pid, 10))
	}
	sb.WriteString(javaProcScriptSuffix)
	return sb.String()
}

// parseJavaProcs reads the output of javaProcScript. Only records of the
// requested pids are kept, each pid once. A record is dropped when it has no
// end line or holds a line that is neither framing nor an argument, such as a
// forged frame.
func parseJavaProcs(r io.Reader, pids []int64) []javaProc {
	want := map[int64]bool{}
	for _, pid := range pids {
		want[pid] = true
	}
	var res []javaProc
	var cur *javaProc
	gotCwd := false
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, javaFramePid):
			cur, gotCwd = nil, false
			if pid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFramePid), 10, 64); err == nil && want[pid] {
				delete(want, pid)
				cur = &javaProc{Pid: pid}
			}
		case cur == nil:
		case strings.HasPrefix(line, javaFrameCwd) && !gotCwd && cur.Args == nil:
			gotCwd = true
			cur.Cwd = strings.TrimPrefix(line, javaFrameCwd)
		case line == javaFrameEnd:
			// the arguments end in an empty one of the script's own
			for len(cur.Args) > 0 && cur.Args[len(cur.Args)-1] == "" {
				cur.Args = cur.Args[:len(cur.Args)-1]
			}
			res = append(res, *cur)
			cur = nil
		case strings.HasPrefix(line, "+"):
			cur.Args = append(cur.Args, line[1:])
		default:
			cur = nil
		}
	}
	if scanner.Err() != nil {
		// what was complete before the failure is still true
		return res
	}
	return res
}

// javaServerBinaries returns an entry for every Java application server the
// java processes among bins run. It issues no command when none runs, and a
// command line that cannot be read is no failure: that process yields no
// entry.
func javaServerBinaries(conn shared.Connection, bins []Binary) []Binary {
	var pids []int64
	for _, b := range bins {
		if executableName(b.Path) == "java" {
			pids = append(pids, b.Pids...)
		}
	}
	if len(pids) == 0 {
		return nil
	}
	slices.Sort(pids)
	pids = slices.Compact(pids)

	cmd, err := runCommand(conn, javaProcScript(pids))
	if err != nil || cmd.ExitStatus != 0 {
		return nil
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	fs := conn.FileSystem()
	if fs == nil {
		return nil
	}
	return hostedJavaServers(fs, parseJavaProcs(bytes.NewReader(out), pids))
}

// hostedJavaServers groups the servers the processes run by that archive:
// the JVMs of one installation are one entry.
func hostedJavaServers(afs afero.Fs, procs []javaProc) []Binary {
	// one reader for the scan: 40 JVMs of one Tomcat read its files once
	fs := newJavaFS(afs)
	byEntry := map[string]*Binary{}
	var order []string
	for _, p := range procs {
		entry, id, ok := matchJavaServer(fs, p)
		if !ok {
			continue
		}
		b, ok := byEntry[entry]
		if !ok {
			b = &Binary{Path: entry, Hosted: &id}
			byEntry[entry] = b
			order = append(order, entry)
		}
		if !slices.Contains(b.Pids, p.Pid) {
			b.Pids = append(b.Pids, p.Pid)
		}
	}
	res := make([]Binary, 0, len(order))
	for _, entry := range order {
		b := byEntry[entry]
		slices.Sort(b.Pids)
		res = append(res, *b)
	}
	return res
}

const (
	vendorApache    = "Apache Software Foundation"
	vendorEclipse   = "Eclipse Foundation"
	tomcatMain      = "org.apache.catalina.startup.Bootstrap"
	jbossModules    = "jboss-modules.jar"
	jbossProduct    = "modules/system/layers/base/org/jboss/as/product/main"
	libertyLauncher = "bin/tools/ws-server.jar"
)

// matchJavaServer decides whether the process runs a known Java application
// server. It returns the archive of the installation that identifies its
// release, which the entry is reported at, and what the installation identifies as. Order
// matters: TomEE is a Tomcat with an agent.
func matchJavaServer(fs *javaFS, p javaProc) (entry string, id Identity, ok bool) {
	if len(p.Args) < 2 {
		return "", Identity{}, false
	}
	args := p.Args[1:]
	for _, match := range []func(*javaFS, javaProc, []string) (string, Identity, bool){
		matchTomEE, matchTomcat, matchWildFly, matchJetty, matchGlassFish, matchOpenLiberty,
	} {
		if entry, id, ok := match(fs, p, args); ok {
			// a later sha256 runs on this path: it must be a file to read
			if !fs.regular(entry) {
				return "", Identity{}, false
			}
			return entry, id, true
		}
	}
	return "", Identity{}, false
}

// resolvePath makes p absolute against the working directory. A relative
// path with no working directory is unknown.
func resolvePath(cwd, p string) (string, bool) {
	if p == "" {
		return "", false
	}
	if !path.IsAbs(p) {
		if cwd == "" {
			return "", false
		}
		p = path.Join(cwd, p)
	}
	return path.Clean(p), true
}

// lastProperty returns the value of the last -Dname=value argument.
func lastProperty(args []string, name string) (string, bool) {
	prefix := "-D" + name + "="
	for _, a := range slices.Backward(args) {
		if v, ok := strings.CutPrefix(a, prefix); ok {
			return v, true
		}
	}
	return "", false
}

// optionValue returns the argument that follows the first of the options.
func optionValue(args []string, options ...string) (string, bool) {
	for i, a := range args {
		if slices.Contains(options, a) && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

// tomcatHome is the installation of a Tomcat that Bootstrap starts: the
// catalina.home property, or the directory above bin/bootstrap.jar of the
// class path. Not catalina.base, which holds only the instance's own
// configuration.
func tomcatHome(p javaProc, args []string) (string, bool) {
	if !slices.Contains(args, tomcatMain) {
		return "", false
	}
	if v, ok := lastProperty(args, "catalina.home"); ok && v != "" {
		return resolvePath(p.Cwd, v)
	}
	cp, _ := optionValue(args, "-classpath", "-cp", "--class-path")
	for _, elem := range strings.Split(cp, ":") {
		if !strings.HasSuffix(elem, "bin/bootstrap.jar") {
			continue
		}
		if abs, ok := resolvePath(p.Cwd, elem); ok && path.Base(path.Dir(abs)) == "bin" {
			return path.Dir(path.Dir(abs)), true
		}
	}
	return "", false
}

func matchTomEE(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	home, ok := tomcatHome(p, args)
	if !ok {
		return "", Identity{}, false
	}
	agent := path.Join(home, "lib/openejb-javaagent.jar")
	if !slices.ContainsFunc(args, func(a string) bool {
		v, ok := strings.CutPrefix(a, "-javaagent:")
		if !ok {
			return false
		}
		v, _, _ = strings.Cut(v, "=")
		abs, ok := resolvePath(p.Cwd, v)
		return ok && abs == agent
	}) && !fs.regular(agent) {
		return "", Identity{}, false
	}

	id := Identity{Name: "tomee", Vendor: vendorApache}
	// The version of openejb-core is TomEE's in the releases observed
	// (10.3.0), but very old TomEE 1.x shipped an openejb-core numbered
	// differently. So it only counts when a tomee-catalina jar of the same
	// version sits beside it (tomee-catalina-10.3.0.jar is there in 10.3.0);
	// otherwise the entry is tomee with no version. The entry is that
	// tomee-catalina jar, which identifies the release; without it there is
	// nothing release-specific to report, and the entry falls back to
	// bin/bootstrap.jar so that it still exists.
	lib := path.Join(home, "lib")
	core := ""
	for _, n := range fs.readDir(lib) {
		if strings.HasPrefix(n, "openejb-core") && strings.HasSuffix(n, ".jar") && !strings.Contains(n, "-sources") && !strings.Contains(n, "-tests") {
			core = n
			break
		}
	}
	version := ""
	if v := openejbCoreVersion.FindStringSubmatch(core); v != nil {
		version = v[1]
	} else if core != "" {
		version = fs.jarManifest(path.Join(lib, core))["implementation-version"]
	}
	if version != "" && fs.regular(path.Join(lib, "tomee-catalina-"+version+".jar")) {
		id.setVersion(version)
		return path.Join(lib, "tomee-catalina-"+version+".jar"), id, true
	}
	return path.Join(home, "bin/bootstrap.jar"), id, true
}

var openejbCoreVersion = regexp.MustCompile(`^openejb-core-(\d.*)\.jar$`)

func matchTomcat(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	home, ok := tomcatHome(p, args)
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: "tomcat", Vendor: vendorApache}
	catalina := path.Join(home, "lib/catalina.jar")
	if mf := fs.jarManifest(catalina); mf != nil && mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if b, ok := fs.jarEntry(catalina, "org/apache/catalina/util/ServerInfo.properties"); ok {
		// 9.0.125.0: the fourth component is not part of the release
		parts := strings.Split(parseProperties(b)["server.number"], ".")
		if len(parts) > 3 {
			parts = parts[:3]
		}
		id.setVersion(strings.Join(parts, "."))
	}
	return catalina, id, true
}

func matchWildFly(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	jar, ok := optionValue(args, "-jar")
	if !ok || path.Base(jar) != jbossModules {
		return "", Identity{}, false
	}
	jar, ok = resolvePath(p.Cwd, jar)
	if !ok {
		return "", Identity{}, false
	}
	home := path.Dir(jar)
	if v, ok := lastProperty(args, "jboss.home.dir"); ok && v != "" {
		home, ok = resolvePath(p.Cwd, v)
		if !ok {
			return "", Identity{}, false
		}
	} else if v, ok := optionValue(args, "-jboss-home"); ok {
		if home, ok = resolvePath(p.Cwd, v); !ok {
			return "", Identity{}, false
		}
	}

	id := Identity{Name: "wildfly", Vendor: "Red Hat"}
	// Not the jars under org/jboss/as/version or org/jboss/as/server: they
	// carry the version of WildFly Core, 34.0.1 inside WildFly 42.0.1.
	mf, entry := wildflyProductManifest(fs, path.Join(home, jbossProduct))
	// Without a product module that says WildFly it is a bare WildFly Core or
	// a rebrand, and not named wildfly.
	if name, ok := mf["jboss-product-release-name"]; !ok || !strings.HasPrefix(name, "WildFly") {
		return "", Identity{}, false
	}
	id.setVersion(mf["jboss-product-release-version"])
	return entry, id, true
}

// wildflyProductManifest is the manifest of the product module and the file
// it came from, which is the entry: a plain file in WildFly 26, which has no
// archive of its own for the product version, and the manifest of the single
// jar in the module since 42 (wildfly-feature-pack-product-conf-42.0.1.Final.jar).
func wildflyProductManifest(fs *javaFS, dir string) (map[string]string, string) {
	plain := path.Join(dir, "dir/META-INF/MANIFEST.MF")
	if b, ok := fs.readFile(plain); ok {
		return parseManifest(b), plain
	}
	var jars []string
	for _, n := range fs.readDir(dir) {
		if strings.HasSuffix(n, ".jar") && fs.regular(path.Join(dir, n)) {
			jars = append(jars, n)
		}
	}
	if len(jars) != 1 {
		return nil, ""
	}
	jar := path.Join(dir, jars[0])
	return fs.jarManifest(jar), jar
}

func matchJetty(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	jar, ok := optionValue(args, "-jar")
	if !ok || path.Base(jar) != "start.jar" {
		return "", Identity{}, false
	}
	// Solr starts its own copy of Jetty this way
	if _, solr := lastProperty(args, "solr.install.dir"); solr {
		return "", Identity{}, false
	}
	jar, ok = resolvePath(p.Cwd, jar)
	if !ok {
		return "", Identity{}, false
	}
	home := path.Dir(jar)
	versionTxt, ok := fs.readFile(path.Join(home, "VERSION.txt"))
	if !ok {
		return "", Identity{}, false
	}
	if !slices.ContainsFunc(fs.readDir(path.Join(home, "lib")), func(n string) bool {
		return strings.HasPrefix(n, "jetty-server-") && strings.HasSuffix(n, ".jar")
	}) {
		return "", Identity{}, false
	}

	id := Identity{Name: "jetty", Vendor: vendorEclipse}
	if mf := fs.jarManifest(jar); mf != nil && mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if first, _, _ := strings.Cut(string(versionTxt), "\n"); first != "" {
		// "12.1.16 - 27 November 2026". Older release files start with
		// "jetty-9.4.53.v2023... - date"; that form is not observed on a
		// real installation.
		if f := strings.Fields(first); len(f) > 0 {
			id.setVersion(strings.TrimPrefix(f[0], "jetty-"))
		}
	}
	return jar, id, true
}

func matchGlassFish(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	root, ok := lastProperty(args, "com.sun.aas.installRoot")
	if !ok {
		return "", Identity{}, false
	}
	root, ok = resolvePath(p.Cwd, root)
	if !ok || path.Base(root) != "glassfish" {
		return "", Identity{}, false
	}
	props, ok := fs.readFile(path.Join(root, "config/branding/glassfish-version.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	entry := path.Join(root, "modules/glassfish.jar") // Payara

	switch {
	// Payara: product_name=Payara Server, with the release in three keys
	case strings.HasPrefix(kv["product_name"], "Payara"):
		id := Identity{Name: "payara", Vendor: "Payara Foundation"}
		if mf := fs.jarManifest(entry); mf != nil && mf["bundle-version"] != "" {
			id.setVersion(mf["bundle-version"])
		} else if kv["major_version"] != "" && kv["minor_version"] != "" && kv["update_version"] != "" {
			id.setVersion(kv["major_version"] + "." + kv["minor_version"] + "." + kv["update_version"])
		}
		return entry, id, true
	// Eclipse GlassFish: product.name=Eclipse GlassFish
	case strings.Contains(kv["product.name"], "GlassFish"):
		id := Identity{Name: "glassfish", Vendor: vendorEclipse}
		id.setVersion(kv["product.version"])
		// GlassFish 7.1.1 has no modules/glassfish.jar: the JVM runs from
		// lib/bootstrap (--module-path), which holds glassfish.jar. The
		// modules/ location is the older layout and was not observed.
		if boot := path.Join(root, "lib/bootstrap/glassfish.jar"); fs.regular(boot) {
			return boot, id, true
		}
		return path.Join(root, "modules/glassfish.jar"), id, true
	}
	return "", Identity{}, false
}

func matchOpenLiberty(fs *javaFS, p javaProc, args []string) (string, Identity, bool) {
	jar, ok := optionValue(args, "-jar")
	if !ok {
		return "", Identity{}, false
	}
	jar, ok = resolvePath(p.Cwd, jar)
	if !ok || !strings.HasSuffix(jar, "/"+libertyLauncher) {
		return "", Identity{}, false
	}
	home := path.Dir(path.Dir(path.Dir(jar)))
	props, ok := fs.readFile(path.Join(home, "lib/versions/openliberty.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	if kv["com.ibm.websphere.productId"] != "io.openliberty" {
		return "", Identity{}, false
	}
	// The entry is the launcher: no archive that identifies the release was
	// verified for Open Liberty.
	// WebSphere Liberty, the commercial edition, may carry the same properties
	// file and would then be reported as open-liberty. Not observed.
	id := Identity{Name: "open-liberty", Vendor: "IBM"}
	id.setVersion(kv["com.ibm.websphere.productVersion"])
	return jar, id, true
}

// setVersion records a version read from the installation. An empty one
// leaves the identity without version and source.
func (id *Identity) setVersion(v string) {
	if v = strings.TrimSpace(v); v != "" {
		id.Version = v
		id.VersionSource = SourceInstallMetadata
	}
}

// javaFS reads an installation through the connection's file system for one
// scan. Every answer is kept, so the files of an installation are read once
// however many JVMs run it. Paths come from a command line, so each is
// checked with Stat (following symlinks) to be a regular file or a directory
// before it is opened.
type javaFS struct {
	fs      afero.Fs
	modes   map[string]iofs.FileMode
	sizes   map[string]int64
	files   map[string]fileResult
	entries map[string]fileResult
	dirs    map[string][]string
}

type fileResult struct {
	data []byte
	ok   bool
}

func newJavaFS(fs afero.Fs) *javaFS {
	return &javaFS{
		fs:      fs,
		modes:   map[string]iofs.FileMode{},
		sizes:   map[string]int64{},
		files:   map[string]fileResult{},
		entries: map[string]fileResult{},
		dirs:    map[string][]string{},
	}
}

func (j *javaFS) stat(p string) (iofs.FileMode, int64, bool) {
	if m, ok := j.modes[p]; ok {
		return m, j.sizes[p], m != iofs.ModeIrregular
	}
	st, err := j.fs.Stat(p)
	if err != nil {
		j.modes[p] = iofs.ModeIrregular
		return 0, 0, false
	}
	j.modes[p], j.sizes[p] = st.Mode(), st.Size()
	return st.Mode(), st.Size(), true
}

// regular reports whether p is an existing regular file.
func (j *javaFS) regular(p string) bool {
	m, _, ok := j.stat(p)
	return ok && m.IsRegular()
}

// readDir lists the names in a directory, nothing for anything else.
func (j *javaFS) readDir(dir string) []string {
	if names, ok := j.dirs[dir]; ok {
		return names
	}
	var names []string
	if m, _, ok := j.stat(dir); ok && m.IsDir() {
		if entries, err := afero.ReadDir(j.fs, dir); err == nil {
			for _, e := range entries {
				names = append(names, e.Name())
			}
		}
	}
	j.dirs[dir] = names
	return names
}

// readFile reads a regular file of at most maxJarEntry bytes.
func (j *javaFS) readFile(p string) ([]byte, bool) {
	if r, ok := j.files[p]; ok {
		return r.data, r.ok
	}
	b, ok := j.readFileUncached(p)
	j.files[p] = fileResult{b, ok}
	return b, ok
}

func (j *javaFS) readFileUncached(p string) ([]byte, bool) {
	if _, size, ok := j.stat(p); !ok || !j.regular(p) || size > maxJarEntry {
		return nil, false
	}
	f, err := j.fs.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxJarEntry+1))
	if err != nil || int64(len(b)) > maxJarEntry {
		return nil, false
	}
	return b, true
}

// jarEntry reads one entry of a JAR through the connection's file system,
// never extracting it to disk. An archive over maxJarSize and an entry over
// maxJarEntry are skipped.
func (j *javaFS) jarEntry(jar, name string) ([]byte, bool) {
	key := jar + "\x00" + name
	if r, ok := j.entries[key]; ok {
		return r.data, r.ok
	}
	b, ok := j.jarEntryUncached(jar, name)
	j.entries[key] = fileResult{b, ok}
	return b, ok
}

func (j *javaFS) jarEntryUncached(jar, name string) ([]byte, bool) {
	if _, size, ok := j.stat(jar); !ok || !j.regular(jar) || size > maxJarSize {
		return nil, false
	}
	f, err := j.fs.Open(jar)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	// the size was taken before the open: take it again from the open file
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxJarSize {
		return nil, false
	}
	var zr *zip.Reader
	var ra io.ReaderAt = f
	zr, err = zip.NewReader(ra, st.Size())
	if err != nil && !errors.Is(err, zip.ErrFormat) {
		// A read error, not a bad archive: a file system that cannot read at
		// an offset. Read the archive, which is bounded.
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return nil, false
		}
		all, rerr := io.ReadAll(io.LimitReader(f, maxJarSize+1))
		if rerr != nil || int64(len(all)) > maxJarSize {
			return nil, false
		}
		zr, err = zip.NewReader(bytes.NewReader(all), int64(len(all)))
	}
	if err != nil {
		return nil, false
	}
	for _, e := range zr.File {
		if e.Name != name {
			continue
		}
		if e.UncompressedSize64 > uint64(maxJarEntry) {
			return nil, false
		}
		rc, err := e.Open()
		if err != nil {
			return nil, false
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, maxJarEntry+1))
		if err != nil || int64(len(b)) > maxJarEntry {
			return nil, false
		}
		return b, true
	}
	return nil, false
}

// jarManifest is the main section of a JAR's manifest, nil when it has none.
func (j *javaFS) jarManifest(jar string) map[string]string {
	b, ok := j.jarEntry(jar, "META-INF/MANIFEST.MF")
	if !ok {
		return nil
	}
	return parseManifest(b)
}

// parseManifest reads the main section of a manifest into a map with lower
// case keys, since header names are case insensitive. Lines end in CRLF or
// LF, and a line starting with one space continues the previous one (the
// format wraps at 72 bytes).
func parseManifest(b []byte) map[string]string {
	res := map[string]string{}
	var key string
	for line := range strings.Lines(string(b)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(res) > 0 || key != "" {
				break
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, " "); ok {
			if key != "" {
				res[key] += rest
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			key = ""
			continue
		}
		key = strings.ToLower(strings.TrimSpace(k))
		res[key] = strings.TrimSpace(v)
	}
	// continuation lines were appended unstripped
	for k, v := range res {
		res[k] = strings.TrimSpace(v)
	}
	return res
}

// parseProperties reads key=value lines of a Java properties file, skipping
// comments.
func parseProperties(b []byte) map[string]string {
	res := map[string]string{}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			res[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return res
}
