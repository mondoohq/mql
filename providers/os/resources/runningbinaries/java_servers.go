// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bufio"
	"bytes"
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
// server it starts becomes an entry of its own, by the launcher archive the
// JVM was started with. That archive is a file of the running process in the
// same sense as the JVM: it is what the process was started from.

// javaProcScriptPrefix and javaProcScriptSuffix surround the pids of the java
// processes in the script that prints their working directory and arguments.
//
// For every pid the script prints a "\001pid <pid>" line, a "\001cwd <dir>"
// line (empty when the scanning user is refused the link, as it is for the
// processes of other users), the arguments one per line, and "\001end". The
// arguments come from /proc/<pid>/cmdline, which separates them with NUL.
// Any other byte is possible inside one, so the framing lines start with a
// control character no real argument holds. An argument that contains a
// newline is split into two by this encoding and may be mishandled. A process
// that exited, or whose command line is refused, prints no "\001end", and the
// parser drops it.
//
// A non-root user can read another user's cmdline, but not its exe or cwd.
const javaProcScriptPrefix = `for p in `
const javaProcScriptSuffix = `; do
  d=/proc/$p
  c=$(readlink "$d/cwd" 2>/dev/null)
  { printf '\001pid %s\n\001cwd %s\n' "$p" "$c"; tr '\0' '\n' <"$d/cmdline" && printf '\n\001end\n'; } 2>/dev/null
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

// parseJavaProcs reads the output of javaProcScript. A block without its end
// line is dropped.
func parseJavaProcs(r io.Reader) []javaProc {
	var res []javaProc
	var cur *javaProc
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, javaFramePid):
			cur = nil
			if pid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFramePid), 10, 64); err == nil {
				cur = &javaProc{Pid: pid}
			}
		case cur == nil:
		case strings.HasPrefix(line, javaFrameCwd) && cur.Args == nil && cur.Cwd == "":
			cur.Cwd = strings.TrimPrefix(line, javaFrameCwd)
		case line == javaFrameEnd:
			// the arguments end in a newline of their own
			for len(cur.Args) > 0 && cur.Args[len(cur.Args)-1] == "" {
				cur.Args = cur.Args[:len(cur.Args)-1]
			}
			res = append(res, *cur)
			cur = nil
		default:
			cur.Args = append(cur.Args, line)
		}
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
	return hostedJavaServers(fs, parseJavaProcs(bytes.NewReader(out)))
}

// hostedJavaServers groups the servers the processes run by launcher archive:
// the JVMs of one installation are one entry.
func hostedJavaServers(fs afero.Fs, procs []javaProc) []Binary {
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
		b.Pids = append(b.Pids, p.Pid)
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
// server. It returns the launcher archive of the installation, which the
// entry is reported at, and what the installation identifies as. Order
// matters: TomEE is a Tomcat with an agent.
func matchJavaServer(fs afero.Fs, p javaProc) (entry string, id Identity, ok bool) {
	if len(p.Args) < 2 {
		return "", Identity{}, false
	}
	args := p.Args[1:]
	for _, match := range []func(afero.Fs, javaProc, []string) (string, Identity, bool){
		matchTomEE, matchTomcat, matchWildFly, matchJetty, matchGlassFish, matchOpenLiberty,
	} {
		if entry, id, ok := match(fs, p, args); ok {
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

func matchTomEE(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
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
	}) && !fileExists(fs, agent) {
		return "", Identity{}, false
	}

	id := Identity{Name: "tomee", Vendor: vendorApache}
	lib := path.Join(home, "lib")
	if entries, err := afero.ReadDir(fs, lib); err == nil {
		core := ""
		for _, e := range entries {
			n := e.Name()
			if strings.HasPrefix(n, "openejb-core") && strings.HasSuffix(n, ".jar") && !strings.Contains(n, "-sources") && !strings.Contains(n, "-tests") {
				core = n
				break
			}
		}
		if v := openejbCoreVersion.FindStringSubmatch(core); v != nil {
			id.setVersion(v[1])
		} else if core != "" {
			if mf := jarManifest(fs, path.Join(lib, core)); mf != nil {
				id.setVersion(mf["implementation-version"])
			}
		}
	}
	return path.Join(home, "bin/bootstrap.jar"), id, true
}

var openejbCoreVersion = regexp.MustCompile(`^openejb-core-(\d.*)\.jar$`)

func matchTomcat(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
	home, ok := tomcatHome(p, args)
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: "tomcat", Vendor: vendorApache}
	catalina := path.Join(home, "lib/catalina.jar")
	if mf := jarManifest(fs, catalina); mf != nil && mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if b, ok := jarEntry(fs, catalina, "org/apache/catalina/util/ServerInfo.properties"); ok {
		// 9.0.125.0: the fourth component is not part of the release
		parts := strings.Split(parseProperties(b)["server.number"], ".")
		if len(parts) > 3 {
			parts = parts[:3]
		}
		id.setVersion(strings.Join(parts, "."))
	}
	return path.Join(home, "bin/bootstrap.jar"), id, true
}

func matchWildFly(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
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
	if mf := wildflyProductManifest(fs, path.Join(home, jbossProduct)); mf != nil {
		// a commercial rebrand is not WildFly
		if name, ok := mf["jboss-product-release-name"]; ok && !strings.HasPrefix(name, "WildFly") {
			return "", Identity{}, false
		}
		id.setVersion(mf["jboss-product-release-version"])
	}
	return path.Join(home, jbossModules), id, true
}

// wildflyProductManifest is the manifest of the product module: a plain file
// in WildFly 26, the manifest of the single jar in the module since 42.
func wildflyProductManifest(fs afero.Fs, dir string) map[string]string {
	if b, ok := readFile(fs, path.Join(dir, "dir/META-INF/MANIFEST.MF")); ok {
		return parseManifest(b)
	}
	entries, err := afero.ReadDir(fs, dir)
	if err != nil {
		return nil
	}
	var jars []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jar") {
			jars = append(jars, e.Name())
		}
	}
	if len(jars) != 1 {
		return nil
	}
	return jarManifest(fs, path.Join(dir, jars[0]))
}

func matchJetty(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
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
	versionTxt, ok := readFile(fs, path.Join(home, "VERSION.txt"))
	if !ok {
		return "", Identity{}, false
	}
	entries, err := afero.ReadDir(fs, path.Join(home, "lib"))
	if err != nil || !slices.ContainsFunc(entries, func(e iofs.FileInfo) bool {
		return strings.HasPrefix(e.Name(), "jetty-server-") && strings.HasSuffix(e.Name(), ".jar")
	}) {
		return "", Identity{}, false
	}

	id := Identity{Name: "jetty", Vendor: vendorEclipse}
	if mf := jarManifest(fs, jar); mf != nil && mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if first, _, _ := strings.Cut(string(versionTxt), "\n"); first != "" {
		// "12.1.16 - 27 November 2026"
		if f := strings.Fields(first); len(f) > 0 {
			id.setVersion(f[0])
		}
	}
	return jar, id, true
}

func matchGlassFish(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
	root, ok := lastProperty(args, "com.sun.aas.installRoot")
	if !ok {
		return "", Identity{}, false
	}
	root, ok = resolvePath(p.Cwd, root)
	if !ok || path.Base(root) != "glassfish" {
		return "", Identity{}, false
	}
	props, ok := readFile(fs, path.Join(root, "config/branding/glassfish-version.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	entry := path.Join(root, "modules/glassfish.jar")

	switch {
	// Payara: product_name=Payara Server, with the release in three keys
	case strings.HasPrefix(kv["product_name"], "Payara"):
		id := Identity{Name: "payara", Vendor: "Payara Foundation"}
		if mf := jarManifest(fs, entry); mf != nil && mf["bundle-version"] != "" {
			id.setVersion(mf["bundle-version"])
		} else if kv["major_version"] != "" && kv["minor_version"] != "" && kv["update_version"] != "" {
			id.setVersion(kv["major_version"] + "." + kv["minor_version"] + "." + kv["update_version"])
		}
		return entry, id, true
	// Eclipse GlassFish: product.name=Eclipse GlassFish
	case strings.Contains(kv["product.name"], "GlassFish"):
		id := Identity{Name: "glassfish", Vendor: vendorEclipse}
		id.setVersion(kv["product.version"])
		return entry, id, true
	}
	return "", Identity{}, false
}

func matchOpenLiberty(fs afero.Fs, p javaProc, args []string) (string, Identity, bool) {
	jar, ok := optionValue(args, "-jar")
	if !ok {
		return "", Identity{}, false
	}
	jar, ok = resolvePath(p.Cwd, jar)
	if !ok || !strings.HasSuffix(jar, "/"+libertyLauncher) {
		return "", Identity{}, false
	}
	home := path.Dir(path.Dir(path.Dir(jar)))
	props, ok := readFile(fs, path.Join(home, "lib/versions/openliberty.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	if kv["com.ibm.websphere.productId"] != "io.openliberty" {
		return "", Identity{}, false
	}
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

func fileExists(fs afero.Fs, p string) bool {
	ok, err := afero.Exists(fs, p)
	return err == nil && ok
}

// readFile reads a plain file of at most maxJarEntry bytes.
func readFile(fs afero.Fs, p string) ([]byte, bool) {
	f, err := fs.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.IsDir() || st.Size() > maxJarEntry {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxJarEntry+1))
	if err != nil || int64(len(b)) > maxJarEntry {
		return nil, false
	}
	return b, true
}

// jarEntry reads one entry of a JAR through the connection's file system,
// never extracting it to disk. An archive over maxJarSize and an entry over
// maxJarEntry are skipped.
func jarEntry(fs afero.Fs, jar, name string) ([]byte, bool) {
	f, err := fs.Open(jar)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() > maxJarSize {
		return nil, false
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		// a file system that cannot read at an offset: read the archive,
		// which is bounded
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return nil, false
		}
		all, rerr := io.ReadAll(io.LimitReader(f, maxJarSize+1))
		if rerr != nil || int64(len(all)) > maxJarSize {
			return nil, false
		}
		if zr, err = zip.NewReader(bytes.NewReader(all), int64(len(all))); err != nil {
			return nil, false
		}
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
func jarManifest(fs afero.Fs, jar string) map[string]string {
	b, ok := jarEntry(fs, jar, "META-INF/MANIFEST.MF")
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
