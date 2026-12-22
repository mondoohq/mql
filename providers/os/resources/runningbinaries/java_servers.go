// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	iofs "io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/ssh/sftp"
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
// A user controls the command line, and the scan may run as root. So nothing
// is reported that was not read from the file the entry names, and no path is
// read that is not what the process runs:
//
//   - A special file is never opened. On the local disk (Linux) a path is first
//     opened with O_PATH, which resolves it without calling the driver's open,
//     and only a regular file is then opened for reading, through the
//     descriptor, and compared by device and inode (see openLocal): opening a
//     watchdog, a tty or a FIFO is an effect of its own that a check of the
//     handle after the open cannot undo. Mode and size then come from fstat of
//     the opened handle, and at most that size and the limits below are read.
//     SFTP offers a stat and an open and no flags: the path is stat'ed right
//     before it is opened and the opened handle is stat'ed again, but a FIFO
//     swapped in between still blocks the server's open (the window is the
//     round trip), and an open over SFTP cannot be cancelled: the deadline
//     below does not interrupt it and the scan waits for it. That is the known
//     residual of SFTP. The sudo (cat) file system reads with "head -c" under
//     a time limit, so it cannot read more than the limit whatever the path is
//     swapped for, and cannot wait for ever. The container API and scp read a
//     path in full, so no path from a command line is read there. (The WinRM
//     file system is a cat file system, but this detector reads command lines
//     from /proc and runs on Linux only.)
//   - /proc is refused: the SFTP file system routes many of its paths to cat,
//     which reads the whole file, so a home of /proc/<pid>/task/<pid>/cwd would
//     defeat what is said above.
//   - The digest of a reported archive is that of the bytes the proof was
//     parsed from, taken from the same open handle (Binary.Digest). The entry is
//     not hashed again by path.
//   - What a scan may do is bounded as a whole: at most maxJavaOps file system
//     operations, maxJavaBytes read, maxHostedInstallations entries and
//     maxJavaTime of wall-clock time. When one is spent the remaining JVMs get
//     no hosted entry, and their java entries stay; one warning says how many
//     were skipped and which limit was hit. The JVMs of root and the system
//     users are examined first, then the others, each group in pid order.
//
// What a process runs can still be replaced between the read and the report,
// which at most makes a wrong release appear for files the user controls.

// javaProcScriptPrefix and javaProcScriptSuffix surround the pids of the java
// processes in the script that prints their working directory and arguments.
//
// For every pid the script prints a "\001pid <pid>" line, a "\001cwd <dir>"
// line (empty when the scanning user is refused the link, as it is for the
// processes of other users), a "\001uid <uid>" line (the real user from
// /proc/<pid>/status, read with the shell's own read: no process is spawned for
// it), the arguments one per line each prefixed with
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
  u=; while read -r k v _; do [ "$k" = Uid: ] && { u=$v; break; }; done 2>/dev/null <"$d/status"
  printf '\001pid %s\n\001cwd %s\n\001uid %s\n' "$p" "$c" "$u"
  { tr '\0' '\n' <"$d/cmdline"; echo; } 2>/dev/null | sed 's/^/+/'
  printf '\001end\n'
done; exit 0`

// Limits for what is read from a server installation.
var (
	// maxJarSize is the largest archive opened. The archives that identify a
	// product are under 2 MB (see ordinaryZip), so 16 MiB leaves eight times
	// that.
	maxJarSize int64 = 16 << 20
	// maxJarEntry is the largest entry read from an archive, in bytes inflated.
	// What is read is a manifest or a properties file: the largest real ones of
	// the products are the manifest of TomEE's openejb-core (27,572 bytes), the
	// manifests of Tomcat's catalina.jar (10.8 KB) and a properties file of
	// 2.3 KB, so 128 KiB leaves more than four times the largest.
	maxJarEntry int64 = 128 << 10
	// maxPlainFile is the largest plain file read. Jetty's VERSION.txt is the
	// largest real one (748,472 bytes: its release notes); only its first line is
	// used.
	maxPlainFile int64 = 1 << 20
	// maxKept is how much of a plain file is kept and handed to the matchers.
	// The properties and manifests are 85 bytes to 2.3 KB; the first line of
	// VERSION.txt is a few dozen. The digest is of the whole file.
	maxKept int64 = 16 << 10
)

// Limits for one scan. A host runs dozens of JVMs of a few installations (a
// Tomcat with 40 JVMs is one installation, and one entry); an installation
// needs 10 to 30 operations and reads under 5 MB.
var (
	// maxHostedInstallations is the most hosted entries of a scan.
	maxHostedInstallations = 32
	// maxJavaOps is the most file system operations (stat, listing, open).
	maxJavaOps = 2048
	// maxJavaBytes is the most bytes read from archives and files, and the most
	// inflated from archive entries. A path is charged once, for what was read
	// of it, which is never more than its size; an entry is charged for what it
	// inflated to, whether it was kept or not.
	maxJavaBytes int64 = 128 << 20
	// maxJavaTime is the wall-clock time of the file system work of the whole
	// detection, counted from its first operation. It is checked
	// before every operation; it cannot interrupt an operation that is already
	// blocked (an SFTP open), which is why the cat file system has a time limit
	// of its own for a read.
	maxJavaTime = 60 * time.Second
)

const (
	javaFramePid = "\x01pid "
	javaFrameCwd = "\x01cwd "
	javaFrameUid = "\x01uid "
	javaFrameEnd = "\x01end"
)

// javaProc is a java process: its working directory, empty when it could not
// be read, and its arguments, the first being how java was started.
type javaProc struct {
	Pid int64
	// Uid is the real user of the process, -1 when it could not be read
	Uid  int64
	Cwd  string
	Args []string
}

// systemUser says whether the process runs as root or a system account, which
// the scan examines first: what a budget leaves out should be the processes of
// ordinary users.
func (p javaProc) systemUser() bool {
	return p.Uid >= 0 && p.Uid < 1000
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
	gotCwd, gotUID := false, false
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, javaFramePid):
			cur, gotCwd, gotUID = nil, false, false
			if pid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFramePid), 10, 64); err == nil && want[pid] {
				delete(want, pid)
				cur = &javaProc{Pid: pid, Uid: -1}
			}
		case cur == nil:
		case strings.HasPrefix(line, javaFrameCwd) && !gotCwd && cur.Args == nil:
			gotCwd = true
			cur.Cwd = strings.TrimPrefix(line, javaFrameCwd)
		case strings.HasPrefix(line, javaFrameUid) && gotCwd && !gotUID && cur.Args == nil:
			// only the order of the examination depends on it
			gotUID = true
			if uid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFrameUid), 10, 64); err == nil && uid >= 0 {
				cur.Uid = uid
			}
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
	// one reader for the scan: 40 JVMs of one Tomcat read its files once
	return hostedJavaServers(newJavaFS(fs), parseJavaProcs(bytes.NewReader(out), pids))
}

// hostedJavaServers groups the servers the processes run by that archive:
// the JVMs of one installation are one entry. An entry without the digest of
// the archive it names is not reported. The processes of root and the system
// users are examined first, then the others, each group in pid order, so that
// when a budget of the scan runs out it leaves out the ordinary users' JVMs.
// What is left out is counted and logged once.
func hostedJavaServers(fs *javaFS, procs []javaProc) []Binary {
	procs = slices.Clone(procs)
	slices.SortStableFunc(procs, func(a, b javaProc) int {
		if a.systemUser() != b.systemUser() {
			if a.systemUser() {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Pid, b.Pid)
	})
	byEntry := map[string]*Binary{}
	var order []string
	skipped := 0
	for i, p := range procs {
		if fs.spent() {
			skipped += len(procs) - i
			break
		}
		entry, id, ok := matchJavaServer(fs, p)
		// What the process read is kept only for an installation that is
		// reported: a JVM that is no server, or past the limit of entries, leaves
		// nothing on the heap. The bytes of the archives are dropped in any case.
		_, known := byEntry[entry]
		fs.release(ok && (known || len(byEntry) < maxHostedInstallations))
		if !ok {
			if fs.spent() {
				// the budget ran out in the middle of this process
				skipped += len(procs) - i
				break
			}
			continue
		}
		b, ok := byEntry[entry]
		if !ok {
			if len(byEntry) >= maxHostedInstallations {
				fs.hit("installations")
				skipped++
				continue
			}
			b = &Binary{Path: entry, Hosted: &id, Digest: fs.digests[entry]}
			byEntry[entry] = b
			order = append(order, entry)
		}
		if !slices.Contains(b.Pids, p.Pid) {
			b.Pids = append(b.Pids, p.Pid)
		}
	}
	if skipped > 0 {
		log.Warn().Int("skipped", skipped).Str("limit", fs.limit).
			Msg("running binaries: Java server detection stopped at a limit of the scan, the remaining JVMs get no hosted entry")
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
// release, which the entry is reported at, and what the installation identifies
// as. Order matters: TomEE is a Tomcat with an agent.
func matchJavaServer(fs *javaFS, p javaProc) (entry string, id Identity, ok bool) {
	if len(p.Args) < 2 {
		return "", Identity{}, false
	}
	l := parseLaunch(p.Args[1:])
	// an @argfile may hold the main class or the archive: not read
	if l.argfile {
		return "", Identity{}, false
	}
	for _, match := range []func(*javaFS, javaProc, launch) (string, Identity, bool){
		matchTomEE, matchTomcat, matchWildFly, matchJetty, matchGlassFish, matchOpenLiberty,
	} {
		if entry, id, ok := match(fs, p, l); ok {
			// The entry is reported with the digest of the archive that proved
			// it, taken when it was read: one that was not read has none.
			if fs.digests[entry] == "" {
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
func tomcatHome(p javaProc, l launch) (string, bool) {
	if l.class != tomcatMain {
		return "", false
	}
	if v, ok := lastProperty(l.opts, "catalina.home"); ok && v != "" {
		return resolvePath(p.Cwd, v)
	}
	cp, _ := optionValue(l.opts, "-classpath", "-cp", "--class-path")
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

func matchTomEE(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	home, ok := tomcatHome(p, l)
	if !ok {
		return "", Identity{}, false
	}
	agent := path.Join(home, "lib/openejb-javaagent.jar")
	if !slices.ContainsFunc(l.opts, func(a string) bool {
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
	// The entry is hashed, so it must have been opened as an archive and be
	// what it is named: tomee-catalina has a TomEE title, and the bootstrap.jar
	// of the fallback starts Tomcat's Bootstrap.
	if version != "" {
		tc := path.Join(lib, "tomee-catalina-"+version+".jar")
		if strings.HasPrefix(fs.jarManifest(tc)["implementation-title"], "TomEE") {
			id.setVersion(version)
			return tc, id, true
		}
	}
	boot := path.Join(home, "bin/bootstrap.jar")
	if fs.jarManifest(boot)["main-class"] != tomcatMain {
		return "", Identity{}, false
	}
	return boot, id, true
}

var openejbCoreVersion = regexp.MustCompile(`^openejb-core-(\d.*)\.jar$`)

func matchTomcat(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	home, ok := tomcatHome(p, l)
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: "tomcat", Vendor: vendorApache}
	catalina := path.Join(home, "lib/catalina.jar")
	const serverInfo = "org/apache/catalina/util/ServerInfo.properties"
	ents := fs.jarEntries(catalina, "META-INF/MANIFEST.MF", serverInfo)
	mf := parseManifest(ents["META-INF/MANIFEST.MF"])
	info, hasInfo := ents[serverInfo]
	// the archive is hashed: it must be Tomcat's catalina.jar
	if mf["implementation-title"] != "Apache Tomcat" && !hasInfo {
		return "", Identity{}, false
	}
	if mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if hasInfo {
		// 9.0.125.0: the fourth component is not part of the release
		parts := strings.Split(parseProperties(info)["server.number"], ".")
		if len(parts) > 3 {
			parts = parts[:3]
		}
		id.setVersion(strings.Join(parts, "."))
	}
	return catalina, id, true
}

func matchWildFly(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar := l.jar
	if jar == "" || path.Base(jar) != jbossModules {
		return "", Identity{}, false
	}
	jar, ok := resolvePath(p.Cwd, jar)
	if !ok {
		return "", Identity{}, false
	}
	home := path.Dir(jar)
	if v, ok := lastProperty(l.opts, "jboss.home.dir"); ok && v != "" {
		home, ok = resolvePath(p.Cwd, v)
		if !ok {
			return "", Identity{}, false
		}
	} else if v, ok := optionValue(l.app, "-jboss-home"); ok {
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
//
// The plain file is read through whatever the last path component is: a symlink
// there is followed. That is accepted: the file must itself be a WildFly
// product manifest with a release line for the entry to exist, and what it
// shows is that line's version and the file's digest, so a link to a root-only
// file that is not one yields nothing, and a link to one that is says what that
// file says. Refusing the link would drop installations whose packagers link
// the module's manifest.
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

func matchJetty(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar := l.jar
	if jar == "" || path.Base(jar) != "start.jar" {
		return "", Identity{}, false
	}
	// Solr starts its own copy of Jetty this way
	if _, solr := lastProperty(l.opts, "solr.install.dir"); solr {
		return "", Identity{}, false
	}
	jar, ok := resolvePath(p.Cwd, jar)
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

	// the launcher is hashed: it must be Jetty's
	mf := fs.jarManifest(jar)
	if mf["main-class"] != "org.eclipse.jetty.start.Main" {
		return "", Identity{}, false
	}
	id := Identity{Name: "jetty", Vendor: vendorEclipse}
	if mf["implementation-version"] != "" {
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

func matchGlassFish(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	root, ok := lastProperty(l.opts, "com.sun.aas.installRoot")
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
		mf := fs.jarManifest(entry)
		if !glassfishBootstrap(mf) {
			return "", Identity{}, false
		}
		id.setVersion(payaraVersion(kv, mf))
		return entry, id, true
	// Eclipse GlassFish 6 and earlier: product_name=Eclipse GlassFish, or
	// "GlassFish Server Open Source Edition" in 5, with the release in three
	// keys as Payara has them
	case strings.Contains(kv["product_name"], "GlassFish"):
		return glassfishEntry(fs, root, Identity{Name: "glassfish", Vendor: vendorEclipse}, brandingVersion(kv))
	// Eclipse GlassFish 7: product.name=Eclipse GlassFish
	case strings.Contains(kv["product.name"], "GlassFish"):
		return glassfishEntry(fs, root, Identity{Name: "glassfish", Vendor: vendorEclipse}, kv["product.version"])
	}
	return "", Identity{}, false
}

// glassfishEntry is the entry of a GlassFish installation: the glassfish.jar
// that starts it, proven by its main class. GlassFish 7.1.1 has no
// modules/glassfish.jar: the JVM runs from lib/bootstrap (--module-path),
// which holds glassfish.jar. The modules/ location is the older layout.
func glassfishEntry(fs *javaFS, root string, id Identity, version string) (string, Identity, bool) {
	boot := path.Join(root, "lib/bootstrap/glassfish.jar")
	if !fs.regular(boot) {
		boot = path.Join(root, "modules/glassfish.jar")
	}
	if !glassfishBootstrap(fs.jarManifest(boot)) {
		return "", Identity{}, false
	}
	id.setVersion(version)
	return boot, id, true
}

// brandingVersion is the release the branding file of GlassFish 5 and 6 and
// of Payara gives in three keys: 5.1.0, 6.2.5, and for Payara the release
// number 6.2024.12.
func brandingVersion(kv map[string]string) string {
	if kv["major_version"] == "" || kv["minor_version"] == "" || kv["update_version"] == "" {
		return ""
	}
	return kv["major_version"] + "." + kv["minor_version"] + "." + kv["update_version"]
}

// osgiRelease is the form of the Bundle-Version of Payara 6's glassfish.jar for
// a release of 2023 and after: 6.10.0 for 6.2023.12, 6.21.0 for 6.2024.11,
// 6.22.0 for 6.2024.12, 6.23.0 for 6.2025.1. It is the number of Payara's
// internal module, not the release, so a vulnerability matched against it
// would be matched against the wrong release.
var osgiRelease = regexp.MustCompile(`^\d+\.\d{1,3}\.0$`)

// payaraVersion is the release of a Payara installation. The branding file
// says it in the form Payara publishes (6.2024.12). The Bundle-Version of the
// jar is the same only for some releases (5.2022.5, 6.2025.11), so it is used
// only when the branding file has no release and it is not of the form of the
// module's own number; otherwise there is no version.
func payaraVersion(kv, mf map[string]string) string {
	if v := brandingVersion(kv); v != "" {
		return v
	}
	if v := mf["bundle-version"]; v != "" && !osgiRelease.MatchString(v) {
		return v
	}
	return ""
}

// glassfishBootstrap says whether a manifest is that of the glassfish.jar that
// starts GlassFish and Payara (com.sun.enterprise.glassfish.bootstrap.ASMain or
// GlassFishMain).
func glassfishBootstrap(mf map[string]string) bool {
	return strings.HasPrefix(mf["main-class"], "com.sun.enterprise.glassfish.bootstrap.")
}

func matchOpenLiberty(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar, ok := resolvePath(p.Cwd, l.jar)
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
	// the launcher is hashed: it must be the kernel boot jar
	if !strings.HasPrefix(fs.jarManifest(jar)["bundle-symbolicname"], "com.ibm.ws.kernel.boot") {
		return "", Identity{}, false
	}
	id := Identity{Name: "open-liberty", Vendor: "IBM"}
	id.setVersion(kv["com.ibm.websphere.productVersion"])
	return jar, id, true
}

// javaValueOptions are the options of the java launcher whose value may be the
// next argument (the launcher's own list of options that accept a space: the
// class path, the module options and --source). Options with a value joined by
// "=" or ":" need no entry.
var javaValueOptions = []string{
	"-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
	"--add-modules", "--limit-modules", "--add-opens", "--add-exports", "--add-reads", "--patch-module",
	"--enable-native-access", "-d", "--describe-module", "--source",
}

// launch is what the arguments of a java command line start: the options of
// the launcher, then one archive (-jar) or one main class, then the arguments
// of the application. Only the options are the JVM's: a -D or -jar after the
// main class belongs to the application.
type launch struct {
	// opts are the arguments before the archive or the main class
	opts []string
	// jar is the archive -jar starts, empty when it starts a class
	jar string
	// class is the main class, or module/class for a module, empty when the
	// archive is started or the target is not known
	class string
	// app are the arguments after the archive or the main class
	app []string
	// argfile is set when an @argfile precedes the target: its content may hold
	// the main class or the archive, and it is not read.
	argfile bool
}

// parseLaunch reads a command line the way the java launcher does. The
// launcher takes the first argument that is not an option (nor the value of
// one that has a separate value) for the main class, or, after -jar, for the
// archive: the packages' start scripts put options after -jar
// (java -jar -Dgraylog2.installation_source=deb graylog.jar server), and
// java com.example.Launcher -jar x.jar starts Launcher.
func parseLaunch(args []string) launch {
	var l launch
	jarMode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-jar":
			jarMode = true
		case a == "-m" || a == "--module":
			if i+1 < len(args) {
				l.class, l.opts, l.app = args[i+1], args[:i], args[i+2:]
			} else {
				l.opts = args
			}
			return l
		case strings.HasPrefix(a, "--module="):
			l.class, l.opts, l.app = strings.TrimPrefix(a, "--module="), args[:i], args[i+1:]
			return l
		case strings.HasPrefix(a, "@"):
			l.argfile, l.opts = true, args[:i]
			return l
		case slices.Contains(javaValueOptions, a):
			i++
		case a == "":
			// not an option: the launcher takes it for the main class, which
			// is no class, so nothing is started that is known
			l.opts, l.app = args[:i], args[i+1:]
			return l
		case strings.HasPrefix(a, "-"):
		default:
			l.opts, l.app = args[:i], args[i+1:]
			if jarMode {
				l.jar = a
			} else {
				l.class = a
			}
			return l
		}
	}
	l.opts = args
	return l
}

// setVersion records a version read from the installation. An empty one
// leaves the identity without version and source.
func (id *Identity) setVersion(v string) {
	if v = strings.TrimSpace(v); v != "" {
		id.Version = v
		id.VersionSource = SourceInstallMetadata
	}
}

// fsKind is how a file system reads a path, which decides whether a path from
// a command line may be read and how.
type fsKind int

const (
	// fsOther reads a path in full with no bound (the container API, scp) or
	// is unknown: a command-line path is not read.
	fsOther fsKind = iota
	// fsLocal is the scanner's own disk
	fsLocal
	// fsSFTP reads at an offset through SFTP
	fsSFTP
	// fsCat reads through a command; a read is bounded by head -c
	fsCat
	// fsMemory is an in-memory file system, which the tests use
	fsMemory
)

func kindOf(fs afero.Fs) fsKind {
	switch fs.(type) {
	case *afero.OsFs:
		return fsLocal
	case *sftp.Fs:
		return fsSFTP
	case *cat.Fs:
		return fsCat
	case *afero.MemMapFs:
		return fsMemory
	}
	return fsOther
}

// limitedOpener is a file system that can open a file for at most a number of
// bytes, whatever the path is swapped for.
type limitedOpener interface {
	OpenLimited(name string, limit int64) (afero.File, error)
}

// javaFS reads an installation through the connection's file system for one
// scan. Every answer is kept, so the files of an installation are read once
// however many JVMs run it. A path comes from a command line: it is checked
// with Stat (following symlinks) to be a regular file or a directory before it
// is opened, and the handle that was opened is checked again (see the comment
// at the top of the file).
type javaFS struct {
	fs       afero.Fs
	kind     fsKind
	modes    map[string]iofs.FileMode
	sizes    map[string]int64
	files    map[string]fileResult
	archives map[string]*javaArchive
	dirs     map[string][]string
	// digests are the sha256 of the files that were read whole, by path, taken
	// from the bytes that were parsed
	digests map[string]string
	// charged are the paths whose bytes were counted against the budget: a
	// path costs at most its size, once
	charged map[string]bool
	ops     int
	left    int64
	// deadline is the end of the scan's time. It is zero until the first file
	// system operation, which starts the clock: the time spent before it (running
	// the process script, parsing its output) is not the file system's.
	deadline time.Time
	// limit is the first limit of the scan that was hit, for the warning
	limit string
	// touchedArchives and touchedFiles are what the process under examination
	// read; release drops it when the process is no server, or runs one that is
	// not reported (a server past the limit of installations)
	touchedArchives []string
	touchedFiles    []string
}

type fileResult struct {
	data []byte
	ok   bool
}

// javaArchive is an archive that was read once. zr is nil when it was not
// readable as one.
type javaArchive struct {
	zr      *zip.Reader
	entries map[string]fileResult
}

func newJavaFS(fs afero.Fs) *javaFS {
	return &javaFS{
		fs:       fs,
		kind:     kindOf(fs),
		modes:    map[string]iofs.FileMode{},
		sizes:    map[string]int64{},
		files:    map[string]fileResult{},
		archives: map[string]*javaArchive{},
		dirs:     map[string][]string{},
		digests:  map[string]string{},
		charged:  map[string]bool{},
		left:     maxJavaBytes,
	}
}

// spent says whether the scan's budget for operations, bytes or time is used
// up, and remembers which was hit first.
func (j *javaFS) spent() bool {
	switch {
	case j.ops >= maxJavaOps:
		j.hit("operations")
	case j.left <= 0:
		j.hit("bytes")
	case !j.deadline.IsZero() && time.Now().After(j.deadline):
		j.hit("time")
	default:
		return false
	}
	return true
}

// hit records the first limit of the scan that was reached.
func (j *javaFS) hit(limit string) {
	if j.limit == "" {
		j.limit = limit
	}
}

// op counts one operation on the file system. It is false when the budget is
// spent, and the operation is not made.
func (j *javaFS) op() bool {
	if j.spent() {
		return false
	}
	j.ops++
	if j.deadline.IsZero() {
		// the first operation starts the clock
		j.deadline = time.Now().Add(maxJavaTime)
	}
	return true
}

// procPath says whether p is /proc or below it. The SFTP file system sends
// many of those to cat, which reads a file whole, and none of them is part of
// an installation.
func procPath(p string) bool {
	c := path.Clean(p)
	return c == "/proc" || strings.HasPrefix(c, "/proc/")
}

// maxJavaPath is the longest path that is looked at. The paths come from the
// command lines of processes (up to 128 KiB an argument), and every one that is
// tried becomes the key of a cache, so that 2048 operations on long paths could
// hold hundreds of MB of keys. Linux's PATH_MAX is 4096.
const maxJavaPath = 4096

func (j *javaFS) stat(p string) (iofs.FileMode, int64, bool) {
	if len(p) > maxJavaPath {
		return 0, 0, false
	}
	if m, ok := j.modes[p]; ok {
		return m, j.sizes[p], m != iofs.ModeIrregular
	}
	if j.kind == fsOther || procPath(p) || !j.op() {
		return 0, 0, false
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
	if len(dir) > maxJavaPath {
		return nil
	}
	if names, ok := j.dirs[dir]; ok {
		return names
	}
	var names []string
	if m, _, ok := j.stat(dir); ok && m.IsDir() && j.op() {
		names = j.listDir(dir)
	}
	j.dirs[dir] = names
	return names
}

func (j *javaFS) listDir(dir string) []string {
	if j.kind == fsLocal {
		return listLocalDir(dir)
	}
	entries, err := afero.ReadDir(j.fs, dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// openFile opens a regular file of at most limit bytes and returns the handle
// and the number of bytes it may be read for. The decision is made on the open
// handle where the file system offers one: on the local disk with O_NONBLOCK,
// so that a FIFO is not waited for, and with the mode and the size of fstat on
// the handle; on SFTP with the stat of the handle after a stat of the path.
// The cat file system reads at most limit+1 bytes by itself.
func (j *javaFS) openFile(p string, limit int64) (afero.File, int64, bool) {
	if len(p) > maxJavaPath || j.kind == fsOther || procPath(p) || !j.op() {
		return nil, 0, false
	}
	var f afero.File
	var err error
	switch j.kind {
	case fsLocal:
		f, err = openLocal(p)
	case fsSFTP, fsMemory:
		// SFTP has a stat and an open and no flags to open with
		if m, _, ok := j.statFresh(p); !ok || !m.IsRegular() {
			return nil, 0, false
		}
		f, err = j.fs.Open(p)
	case fsCat:
		o, ok := j.fs.(limitedOpener)
		if !ok {
			return nil, 0, false
		}
		f, err = o.OpenLimited(p, limit)
	}
	if err != nil || f == nil {
		return nil, 0, false
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		f.Close()
		return nil, 0, false
	}
	if j.kind == fsCat {
		// the size of a stat of the path says nothing about what head reads,
		// which is bounded by the limit
		return f, limit, true
	}
	return f, st.Size(), true
}

// statFresh stats a path again, so that the check is as close to the open as it
// can be.
func (j *javaFS) statFresh(p string) (iofs.FileMode, int64, bool) {
	st, err := j.fs.Stat(p)
	if err != nil {
		return 0, 0, false
	}
	return st.Mode(), st.Size(), true
}

// readOpen reads a regular file of at most limit bytes whole, from one open
// handle, counted against the scan's budget, and records its digest. The bytes
// that are returned are the bytes that are hashed.
func (j *javaFS) readOpen(p string, limit int64) ([]byte, bool) {
	f, size, ok := j.openFile(p, limit)
	if !ok {
		return nil, false
	}
	defer f.Close()
	if size > j.left {
		// what is left of the budget is less than this path may be: the scan
		// ends here, and says so
		j.left = 0
		j.hit("bytes")
		return nil, false
	}
	// never more than the handle reported (the limit for a file that cannot
	// say), and one more byte to tell a file that grew
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(b)) > limit {
		return nil, false
	}
	if j.kind != fsCat && int64(len(b)) != size {
		// it changed while it was read
		return nil, false
	}
	if !j.charged[p] {
		j.charged[p] = true
		j.left -= min(int64(len(b)), size)
	}
	sum := sha256.Sum256(b)
	j.digests[p] = hex.EncodeToString(sum[:])
	return b, true
}

// readFile reads a regular file of at most maxPlainFile bytes and returns its
// first maxKept bytes: that is all a matcher uses, and all that is kept.
func (j *javaFS) readFile(p string) ([]byte, bool) {
	if len(p) > maxJavaPath {
		return nil, false
	}
	if r, ok := j.files[p]; ok {
		return r.data, r.ok
	}
	b, ok := j.readOpen(p, maxPlainFile)
	if int64(len(b)) > maxKept {
		// a copy: a reslice would keep the whole read buffer (a Jetty's
		// VERSION.txt is 748 KB) reachable from j.files
		b = bytes.Clone(b[:maxKept])
	}
	j.files[p] = fileResult{b, ok}
	j.touchedFiles = append(j.touchedFiles, p)
	return b, ok
}

// jarEntry reads one entry of a JAR through the connection's file system,
// never extracting it to disk. An archive over maxJarSize and an entry over
// maxJarEntry are skipped.
func (j *javaFS) jarEntry(jar, name string) ([]byte, bool) {
	b, ok := j.jarEntries(jar, name)[name]
	return b, ok
}

// jarEntries reads the first entry of each name. The archive is read whole once
// per scan, checked before archive/zip sees it (see boundedZip), and hashed
// from the same bytes; a name is tried once per archive. The archive's bytes
// are dropped by release when the process that needed them is done, so a scan
// of 32 installations holds one installation's archives at a time and not all
// of them. The entries and the digest are kept only when the process runs an
// installation that is reported (see release). An entry that was not
// asked for before the release is not there afterwards: the matchers ask for
// the same names of an archive for every process.
func (j *javaFS) jarEntries(jar string, names ...string) map[string][]byte {
	if len(jar) > maxJavaPath {
		return map[string][]byte{}
	}
	ar, ok := j.archives[jar]
	if !ok {
		ar = &javaArchive{entries: map[string]fileResult{}}
		j.archives[jar] = ar
		j.touchedArchives = append(j.touchedArchives, jar)
		if b, ok := j.readOpen(jar, maxJarSize); ok {
			ar.zr = boundedZip(bytes.NewReader(b), int64(len(b)), ordinaryZip)
		}
		if ar.zr == nil {
			// not an archive: not a file to report either
			delete(j.digests, jar)
		}
	}
	res := map[string][]byte{}
	var missing []string
	for _, name := range names {
		if r, ok := ar.entries[name]; ok {
			if r.ok {
				res[name] = r.data
			}
			continue
		}
		missing = append(missing, name)
	}
	if len(missing) > 0 && ar.zr != nil && j.left > 0 {
		got, inflated := readZipEntries(ar.zr, missing)
		// what an entry inflates to is read whether it is kept or not: it is
		// charged like the bytes of a file
		if j.left -= inflated; j.left <= 0 {
			j.left = 0
			j.hit("bytes")
		}
		for _, name := range missing {
			b, ok := got[name]
			ar.entries[name] = fileResult{b, ok}
			if ok {
				res[name] = b
			}
		}
	}
	return res
}

// release ends the examination of a process. The bytes of the archives it read
// are always dropped. What it read is kept (the entries and the digests of its
// archives, its plain files) only when keep is set, because the process runs an
// installation that is reported and the next process of it asks for the same:
// for any other process the archives and files stay on record as unreadable for
// the rest of the scan, so that a scan of a thousand JVMs that are no server
// holds nothing of them. That loses no installation today, because every
// matcher decides from the files alone: what a process of another installation
// or a failed one found unreadable is unreadable for the next one too, and a
// matcher that needed state from an earlier process would have to be handled
// here. The warning of a scan that stopped names the first limit that was hit
// (a thousand Tomcats say installations, though the byte budget may be what
// ends the reading afterwards).
func (j *javaFS) release(keep bool) {
	for _, p := range j.touchedArchives {
		ar := j.archives[p]
		ar.zr = nil
		if !keep {
			ar.entries = map[string]fileResult{}
			delete(j.digests, p)
		}
	}
	if !keep {
		for _, p := range j.touchedFiles {
			j.files[p] = fileResult{}
			delete(j.digests, p)
		}
	}
	j.touchedArchives, j.touchedFiles = nil, nil
}

// readZipEntries reads the first entry of each name and returns what it
// inflated, kept or not. A name is tried once, whether it succeeds or fails: an
// archive with 200 entries of one name that share one bad local header must not
// be opened 200 times. An entry whose compressed or uncompressed size is over
// maxJarEntry is skipped, and what an entry inflates to is cut at maxJarEntry.
func readZipEntries(zr *zip.Reader, names []string) (map[string][]byte, int64) {
	res := map[string][]byte{}
	tried := map[string]bool{}
	var inflated int64
	for _, e := range zr.File {
		if tried[e.Name] || !slices.Contains(names, e.Name) {
			continue
		}
		tried[e.Name] = true
		if e.UncompressedSize64 <= uint64(maxJarEntry) && e.CompressedSize64 <= uint64(maxJarEntry) {
			if rc, err := e.Open(); err == nil {
				b, err := io.ReadAll(io.LimitReader(rc, maxJarEntry+1))
				rc.Close()
				inflated += int64(len(b))
				if err == nil && int64(len(b)) <= maxJarEntry {
					res[e.Name] = b
				}
			}
		}
		if len(tried) == len(names) {
			break
		}
	}
	return res, inflated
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
