// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// javaDefaultPath is the default PATH of a Linux or macOS login shell, in the
// order a shell searches it for `java`.
var javaDefaultPath = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// javaImageHome is where the Eclipse Temurin container images install their
// runtime. They put its bin directory on the image's PATH rather than linking
// java into a default PATH directory, so nothing under javaDefaultPath leads
// to it.
const javaImageHome = "/opt/java/openjdk"

// javaMacHomeRoot is the directory macOS's /usr/bin/java stub picks a runtime
// from: the newest version installed there.
const javaMacHomeRoot = "/Library/Java/JavaVirtualMachines"

type mqlJavaRuntimeInternal struct {
	lock   sync.Mutex
	loaded bool
	rel    map[string]string
	err    error
}

func initJavaRuntime(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	conn := runtime.Connection.(shared.Connection)

	if x, ok := args["home"]; ok {
		home, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'home' in java.runtime initialization, it must be a string")
		}
		def := javaDefaultHomeOf(conn)
		args["isDefault"] = llx.BoolData(def != "" && javaSameHome(conn, home, def))
		return args, nil, nil
	}

	def := javaDefaultHomeOf(conn)
	if def == "" {
		return nil, nil, errors.New("no default Java runtime found: no java on the default PATH")
	}
	args["home"] = llx.StringData(def)
	args["isDefault"] = llx.BoolData(true)
	return args, nil, nil
}

func (r *mqlJavaRuntime) id() (string, error) {
	return r.Home.Data, nil
}

func (r *mqlJavaRuntime) releasePath() string {
	if strings.Contains(r.Home.Data, `\`) {
		return windowsPathJoin(r.Home.Data, "release")
	}
	return path.Join(r.Home.Data, "release")
}

// load reads the release file once. It returns nil without an error when the
// runtime has no release file.
func (r *mqlJavaRuntime) load() (map[string]string, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.loaded {
		return r.rel, r.err
	}
	r.loaded = true

	conn := r.MqlRuntime.Connection.(shared.Connection)
	f, err := conn.FileSystem().Open(r.releasePath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			r.err = err
		}
		return nil, r.err
	}
	defer f.Close()
	r.rel, r.err = parseJavaRelease(f)
	return r.rel, r.err
}

func (r *mqlJavaRuntime) value(key string, field *plugin.TValue[string]) (string, error) {
	rel, err := r.load()
	if err != nil {
		return "", err
	}
	v, ok := rel[key]
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (r *mqlJavaRuntime) version() (string, error) {
	return r.value("JAVA_VERSION", &r.Version)
}

func (r *mqlJavaRuntime) runtimeVersion() (string, error) {
	return r.value("JAVA_RUNTIME_VERSION", &r.RuntimeVersion)
}

func (r *mqlJavaRuntime) vendor() (string, error) {
	return r.value("IMPLEMENTOR", &r.Vendor)
}

func (r *mqlJavaRuntime) vendorVersion() (string, error) {
	return r.value("IMPLEMENTOR_VERSION", &r.VendorVersion)
}

func (r *mqlJavaRuntime) release() (map[string]any, error) {
	rel, err := r.load()
	if err != nil {
		return nil, err
	}
	if rel == nil {
		r.Release.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make(map[string]any, len(rel))
	for k, v := range rel {
		res[k] = v
	}
	return res, nil
}

func (r *mqlJavaRuntime) file() (*mqlFile, error) {
	f, err := CreateResource(r.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(r.releasePath()),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// parseJavaRelease reads a JDK's release file: shell-style KEY="value" lines,
// as the JDK build writes them. Comments and lines without a key are skipped.
func parseJavaRelease(r io.Reader) (map[string]string, error) {
	res := map[string]string{}
	scanner := bufio.NewScanner(r)
	// The MODULES line of a full JDK runs to a few kilobytes.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
			val = val[1 : len(val)-1]
		}
		res[key] = val
	}
	return res, scanner.Err()
}

type mqlJavaRuntimesInternal struct {
	defLock   sync.Mutex
	defLoaded bool
	def       string
}

// defaultHome resolves the default runtime once for both homes and list.
func (r *mqlJavaRuntimes) defaultHome(conn shared.Connection) string {
	r.defLock.Lock()
	defer r.defLock.Unlock()
	if !r.defLoaded {
		r.def = javaDefaultHomeOf(conn)
		r.defLoaded = true
	}
	return r.def
}

func (r *mqlJavaRuntimes) id() (string, error) {
	return "java.runtimes", nil
}

func (r *mqlJavaRuntimes) homes() ([]any, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}
	asset := conn.Asset()

	if asset != nil && asset.Platform != nil && asset.Platform.IsFamily("windows") {
		var found []string
		for _, home := range javaWindowsHomes(afs) {
			if javaIsHome(afs, home, `\`) {
				found = append(found, home)
			}
		}
		return stringsToAny(dedupeByRealPath(found, nil, nil)), nil
	}

	var userHomes []string
	if asset != nil && asset.Platform != nil && asset.Platform.IsFamily("darwin") {
		users, err := targetUserHomes(r.MqlRuntime)
		if err != nil {
			log.Debug().Err(err).Msg("could not list user homes for per-user JVMs")
		}
		for _, u := range users {
			userHomes = append(userHomes, u.home)
		}
	}

	found := javaRuntimeCandidates(afs, userHomes)
	if def := r.defaultHome(conn); def != "" && !slices.Contains(found, def) {
		found = append(found, def)
	}
	return stringsToAny(dedupeJavaHomes(found, resolveTruststorePaths(conn, found))), nil
}

func (r *mqlJavaRuntimes) list(homes []any) ([]any, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	names := make([]string, 0, len(homes)+1)
	for i := range homes {
		if home, ok := homes[i].(string); ok {
			names = append(names, home)
		}
	}
	def := r.defaultHome(conn)
	var real map[string]string
	if def != "" {
		real = resolveTruststorePaths(conn, append(slices.Clone(names), def))
	}
	key := func(p string) string {
		if r, ok := real[p]; ok {
			return r
		}
		return p
	}

	res := make([]any, 0, len(names))
	for _, home := range names {
		raw, err := CreateResource(r.MqlRuntime, "java.runtime", map[string]*llx.RawData{
			"home":      llx.StringData(home),
			"isDefault": llx.BoolData(def != "" && key(home) == key(def)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, raw)
	}
	return res, nil
}

// javaIsHome reports whether dir is a JVM home: it has a release file or a
// java launcher in bin. Ubuntu's Java 8 packages ship no release file.
func javaIsHome(afs *afero.Afero, dir string, sep string) bool {
	join := func(elem ...string) string { return strings.Join(append([]string{dir}, elem...), sep) }
	for _, p := range []string{join("release"), join("bin", "java"), join("bin", "java.exe")} {
		if ok, _ := afs.Exists(p); ok {
			return true
		}
	}
	return false
}

// javaRuntimeCandidates returns the JVM homes in the locations the trust
// store search uses, including those under userHomes, sorted.
func javaRuntimeCandidates(afs *afero.Afero, userHomes []string) []string {
	found := []string{}
	for _, home := range javaHomeCandidates(afs, userHomes) {
		if javaIsHome(afs, home, "/") {
			found = append(found, home)
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// dedupeJavaHomes keeps one name per JVM home. Of the names that resolve to
// the same directory, its real name wins when it is among them, so Amazon
// Linux's java, java-17, jre and jre-17-openjdk aliases fold into
// java-17-amazon-corretto.aarch64. real maps the names to the directories
// they resolve to.
func dedupeJavaHomes(found []string, real map[string]string) []string {
	linked := map[string]bool{}
	for _, p := range found {
		if r, ok := real[p]; ok && r != p {
			linked[p] = true
		}
	}
	return dedupeByRealPath(found, real, linked)
}

// javaRealPath returns the directory p names once every link is followed, or
// p itself when it cannot be resolved.
func javaRealPath(conn shared.Connection, p string) string {
	if r, ok := resolveTruststorePaths(conn, []string{p})[p]; ok {
		return r
	}
	return p
}

func javaSameHome(conn shared.Connection, a, b string) bool {
	return a == b || javaRealPath(conn, a) == javaRealPath(conn, b)
}

// javaDefaultHomeOf returns the home of the asset's default runtime, or ""
// when there is none or it cannot be determined (Windows).
func javaDefaultHomeOf(conn shared.Connection) string {
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil || asset.Platform.IsFamily("windows") {
		return ""
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	resolve := func(p string) string { return javaRealPath(conn, p) }
	return javaDefaultHome(afs, resolve, asset.Platform.IsFamily("darwin"))
}

// javaDefaultHome finds the runtime that `java` on the default PATH runs.
// resolve follows every link in a path. The first java on the PATH whose
// resolved location is in a JVM home wins: /usr/bin/java through
// /etc/alternatives on Debian, Red Hat and SUSE. On macOS /usr/bin/java is a
// launcher stub, not a link, and runs the newest runtime under
// /Library/Java/JavaVirtualMachines. Without either, the Temurin image
// location is used when it holds a runtime.
func javaDefaultHome(afs *afero.Afero, resolve func(string) string, darwin bool) string {
	for _, dir := range javaDefaultPath {
		p := path.Join(dir, "java")
		if ok, _ := afs.Exists(p); !ok {
			continue
		}
		home := javaHomeOfLauncher(afs, resolve(p))
		if home != "" {
			return home
		}
	}

	if darwin {
		if home := javaNewestMacHome(afs); home != "" {
			return home
		}
	}

	if javaIsHome(afs, javaImageHome, "/") {
		return javaImageHome
	}
	return ""
}

// javaHomeOfLauncher returns the JVM home of a resolved java launcher path,
// or "" when it is not inside one. A Java 8 JDK's launcher is in jre/bin, so
// a jre directory whose parent is a JVM home reports the parent, where the
// release file is.
func javaHomeOfLauncher(afs *afero.Afero, launcher string) string {
	if path.Base(launcher) != "java" || path.Base(path.Dir(launcher)) != "bin" {
		return ""
	}
	home := path.Dir(path.Dir(launcher))
	if path.Base(home) == "jre" {
		if parent := path.Dir(home); javaIsHome(afs, parent, "/") {
			return parent
		}
	}
	// macOS's /usr/bin/java stub resolves to itself, and /usr is no JVM home.
	if ok, _ := afs.Exists(path.Join(home, "release")); ok {
		return home
	}
	for _, marker := range []string{"lib/jvm.cfg", "lib/modules", "lib/rt.jar"} {
		if ok, _ := afs.Exists(path.Join(home, marker)); ok {
			return home
		}
	}
	return ""
}

// javaNewestMacHome returns the runtime under /Library/Java/JavaVirtualMachines
// with the highest JAVA_VERSION, as /usr/libexec/java_home picks it.
func javaNewestMacHome(afs *afero.Afero) string {
	entries, err := afs.ReadDir(javaMacHomeRoot)
	if err != nil {
		return ""
	}
	best, bestVersion := "", ""
	for _, entry := range entries {
		home := path.Join(javaMacHomeRoot, entry.Name(), "Contents", "Home")
		f, err := afs.Open(path.Join(home, "release"))
		if err != nil {
			continue
		}
		rel, err := parseJavaRelease(f)
		f.Close()
		if err != nil {
			continue
		}
		v := rel["JAVA_VERSION"]
		if best == "" || compareJavaVersions(v, bestVersion) > 0 {
			best, bestVersion = home, v
		}
	}
	return best
}

// compareJavaVersions orders two JAVA_VERSION values numerically, reading
// the legacy 1.8.0_392 form as 8.0.392.
func compareJavaVersions(a, b string) int {
	pa, pb := javaVersionParts(a), javaVersionParts(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func javaVersionParts(v string) []int {
	v = strings.TrimPrefix(v, "1.")
	fields := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '_' })
	parts := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			break
		}
		parts = append(parts, n)
	}
	return parts
}
