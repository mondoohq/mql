// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	iofs "io/fs"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/ssh/sftp"
)

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestParseLaunch(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		jar   string
		class string
		opts  int
		app   []string
		argf  bool
	}{
		{"class", []string{"-Xmx1g", "-Dx=y", "com.example.Main", "a"}, "", "com.example.Main", 2, []string{"a"}, false},
		{"jar", []string{"-Xmx1g", "-jar", "app.jar", "server"}, "app.jar", "", 3 - 1, []string{"server"}, false},
		// the packages' start scripts put options after -jar
		{"options after -jar", []string{"-jar", "-Dlog4j.configurationFile=file:///etc/x.xml", "-Dgraylog2.installation_source=deb", "/usr/share/graylog-server/graylog.jar", "server", "-f", "/etc/graylog/server/server.conf"},
			"/usr/share/graylog-server/graylog.jar", "", 3, []string{"server", "-f", "/etc/graylog/server/server.conf"}, false},
		{"-jar after the main class is the application's", []string{"com.example.Launcher", "-jar", "/opt/jetty/start.jar"}, "", "com.example.Launcher", 0, []string{"-jar", "/opt/jetty/start.jar"}, false},
		{"-D after the class is the application's", []string{"-Da=b", "org.apache.catalina.startup.Bootstrap", "-Dcatalina.home=/x"}, "", "org.apache.catalina.startup.Bootstrap", 1, []string{"-Dcatalina.home=/x"}, false},
		{"value options", []string{"--enable-native-access", "ALL-UNNAMED", "-d", "m", "--source", "21", "-cp", "a:b", "Main"}, "", "Main", 8, nil, false},
		{"module", []string{"-p", "mods", "-m", "mod/cls", "x"}, "", "mod/cls", 2, []string{"x"}, false},
		{"joined module", []string{"--module=mod/cls", "x"}, "", "mod/cls", 0, []string{"x"}, false},
		{"argfile before the target", []string{"-Xmx1g", "@/etc/app.args"}, "", "", 1, nil, true},
		{"argfile after the target is the application's", []string{"Main", "@x"}, "", "Main", 0, []string{"@x"}, false},
		{"-jar and nothing", []string{"-jar"}, "", "", 1, nil, false},
		{"-jar and options only", []string{"-jar", "-Dx=y"}, "", "", 2, nil, false},
		{"-m and nothing", []string{"-m"}, "", "", 1, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := parseLaunch(tt.args)
			assert.Equal(t, tt.jar, l.jar)
			assert.Equal(t, tt.class, l.class)
			assert.Equal(t, tt.argf, l.argfile)
			assert.Len(t, l.opts, tt.opts)
			assert.ElementsMatch(t, tt.app, l.app)
		})
	}
}

func TestJavaServersNeedTheLauncherTheyAreNamedBy(t *testing.T) {
	jetty := map[string]any{
		"/opt/jetty-home-12.1.16/start.jar":                    manifestJar(t, jettyStartManifest),
		"/opt/jetty-home-12.1.16/VERSION.txt":                  jettyVersionTxt,
		"/opt/jetty-home-12.1.16/lib/jetty-server-12.1.16.jar": "x",
		"/opt/wlp/lib/versions/openliberty.properties":         libertyProps,
		"/opt/wlp/bin/tools/ws-server.jar":                     manifestJar(t, libertyServerManifest),
	}
	fs := installation(t, jetty)
	run := func(args ...string) (string, bool) {
		entry, _, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: append([]string{"java"}, args...)})
		return entry, ok
	}
	// the real command lines
	_, ok := run("-jar", "/opt/jetty-home-12.1.16/start.jar", "jetty.http.port=8194")
	assert.True(t, ok)
	_, ok = run("-jar", "-Dx=y", "/opt/jetty-home-12.1.16/start.jar")
	assert.True(t, ok, "options between -jar and the archive")
	_, ok = run("-Djava.awt.headless=true", "-jar", "/opt/wlp/bin/tools/ws-server.jar", "defaultServer")
	assert.True(t, ok)
	// a class that gets -jar as an argument is not Jetty
	_, ok = run("com.example.Launcher", "-jar", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	_, ok = run("-cp", "x.jar", "com.example.Launcher", "-jar", "/opt/wlp/bin/tools/ws-server.jar")
	assert.False(t, ok)
	// an @argfile may hold anything
	_, ok = run("@/etc/java.args", "-jar", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	_, ok = run("-jar", "@/etc/java.args", "/opt/jetty-home-12.1.16/start.jar")
	assert.False(t, ok)
	// Tomcat's main class as an argument of another class
	tc := tomcatFiles(t, "/opt/apache-tomcat-9.0.125")
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: append([]string{"java", "-Dcatalina.home=/opt/apache-tomcat-9.0.125", "com.example.Launcher"}, "org.apache.catalina.startup.Bootstrap", "start")})
	assert.False(t, ok)
	// a -D after the main class is the application's
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: []string{"java", "org.apache.catalina.startup.Bootstrap", "start", "-Dcatalina.home=/opt/apache-tomcat-9.0.125"}})
	assert.False(t, ok)
	// the module form of the main class
	_, _, ok = matchJavaServer(jfs(installation(t, tc)), javaProc{Cwd: "/", Args: []string{"java", "-Dcatalina.home=/opt/apache-tomcat-9.0.125", "--module=m/org.apache.catalina.startup.Bootstrap"}})
	assert.False(t, ok, "module/class is not the class")
}

// The releases of Payara and GlassFish, copied from their upstream archives on
// Maven Central (the branding file, and the Bundle-Version of
// glassfish.jar). The Bundle-Version of Payara 6 is the number of an internal
// module for most of them.
func TestPayaraAndGlassFishVersions(t *testing.T) {
	branding := func(major, minor, update string) string {
		return "product_name=Payara Server\nbrief_product_name=Payara Server\nabbrev_product_name=Payara\nmajor_version=" + major + "\nminor_version=" + minor + "\nupdate_version=" + update + "\nbuild_id=25\n"
	}
	asMain := "Main-Class: com.sun.enterprise.glassfish.bootstrap.ASMain\nBundle-Version: "
	for _, tt := range []struct {
		release, bundle string
		keys            [3]string
	}{
		{"5.2022.5", "5.2022.5", [3]string{"5", "2022", "5"}},
		{"6.2023.12", "6.10.0", [3]string{"6", "2023", "12"}},
		{"6.2024.11", "6.21.0", [3]string{"6", "2024", "11"}},
		{"6.2024.12", "6.22.0", [3]string{"6", "2024", "12"}},
		{"6.2025.1", "6.23.0", [3]string{"6", "2025", "1"}},
		{"6.2025.11", "6.2025.11", [3]string{"6", "2025", "11"}},
	} {
		t.Run(tt.release, func(t *testing.T) {
			fs := installation(t, map[string]any{
				"/opt/payara6/glassfish/config/branding/glassfish-version.properties": branding(tt.keys[0], tt.keys[1], tt.keys[2]),
				"/opt/payara6/glassfish/modules/glassfish.jar":                        manifestJar(t, "Manifest-Version: 1.0\n"+asMain+tt.bundle+"\n"),
			})
			_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
			require.True(t, ok)
			assert.Equal(t, tt.release, id.Version)

			// without the branding keys the Bundle-Version is a release only
			// when it is not that of the internal module
			fs = installation(t, map[string]any{
				"/opt/payara6/glassfish/config/branding/glassfish-version.properties": "product_name=Payara Server\n",
				"/opt/payara6/glassfish/modules/glassfish.jar":                        manifestJar(t, "Manifest-Version: 1.0\n"+asMain+tt.bundle+"\n"),
			})
			_, id, ok = matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: payaraArgs})
			require.True(t, ok)
			if tt.bundle == tt.release {
				assert.Equal(t, tt.release, id.Version)
			} else {
				assert.Empty(t, id.Version, "6.N.0 is not a release")
				assert.Empty(t, id.VersionSource)
			}
		})
	}

	// GlassFish 5 and 6 keep the release in the same three keys, GlassFish 7 in one
	for _, tt := range []struct{ name, branding, version string }{
		{"5.1.0", "product_name=GlassFish Server Open Source Edition\nbrief_product_name=GlassFish Server\nabbrev_product_name=glassfish\nmajor_version=5\nminor_version=1\nupdate_version=0\nversion_prefix=\nversion_suffix=\nadmin_client_command_name=asadmin\n", "5.1.0"},
		{"6.2.5", "product_name=Eclipse GlassFish\nbrief_product_name=GlassFish\nabbrev_product_name=glassfish\nmajor_version=6\nminor_version=2\nupdate_version=5\nversion_prefix=\nversion_suffix=\nadmin_client_command_name=asadmin\n", "6.2.5"},
		{"7.0.20", "product.name=Eclipse GlassFish\nproduct.name.abbreviation=GF\nproduct.version=7.0.20\nproduct.build.git.commit=4920866efcb92712ed5e831a3d1359c7ecc31383\nadmin.command.name=asadmin\n", "7.0.20"},
	} {
		t.Run("glassfish "+tt.name, func(t *testing.T) {
			fs := installation(t, map[string]any{
				"/opt/glassfish7/glassfish/config/branding/glassfish-version.properties": tt.branding,
				"/opt/glassfish7/glassfish/lib/bootstrap/glassfish.jar":                  manifestJar(t, glassfishBootstrapManifest),
			})
			_, id, ok := matchJavaServer(jfs(fs), javaProc{Cwd: "/", Args: glassfishArgs})
			require.True(t, ok)
			assert.Equal(t, "glassfish", id.Name)
			assert.Equal(t, tt.version, id.Version)
		})
	}
}

func TestHostedEntryCarriesTheDigestOfTheBytesItWasProvenFrom(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	files := tomcatFiles(t, home)
	catalina := files[home+"/lib/catalina.jar"].([]byte)
	fs := &swapFs{Fs: installation(t, files), path: home + "/lib/catalina.jar", swapped: []byte("another file")}

	got := hostedJavaServers(jfs(fs), []javaProc{{Pid: 1, Cwd: home, Args: tomcat9Args}, {Pid: 2, Cwd: home, Args: tomcat9Args}})
	require.Len(t, got, 1)
	assert.Equal(t, sha(catalina), got[0].Digest, "the bytes the version was read from")
	assert.Equal(t, 1, fs.opens, "one open for the proof and the digest")

	// the path is not opened again: not by the digest, not by Identify
	nofs := &irregularFs{Fs: installation(t, nil), t: t}
	d, err := SHA256(nofs, got[0])
	require.NoError(t, err)
	assert.Equal(t, sha(catalina), d)
	assert.Equal(t, "9.0.125", Identify(nofs, got[0]).Version)

	// a hosted entry without a digest has none to give, and does not fall back to the path
	_, err = SHA256(nofs, Binary{Path: got[0].Path, Hosted: got[0].Hosted})
	assert.Error(t, err)
}

// swapFs serves the content of a path once, and something else after.
type swapFs struct {
	afero.Fs
	path    string
	swapped []byte
	opens   int
}

func (s *swapFs) Open(name string) (afero.File, error) {
	if name == s.path {
		s.opens++
		if s.opens > 1 {
			f := afero.NewMemMapFs()
			if err := afero.WriteFile(f, name, s.swapped, 0o644); err != nil {
				return nil, err
			}
			return f.Open(name)
		}
	}
	return s.Fs.Open(name)
}

func TestHostedEntriesAreNeverHashedByPath(t *testing.T) {
	conn := &fakeConnection{output: ""}
	digests, err := unixSHA256s(conn, []Binary{{Path: "/opt/x/catalina.jar", Hosted: &Identity{Name: "tomcat"}, Digest: strings.Repeat("a", 64)}})
	require.NoError(t, err)
	assert.Empty(t, digests)
	assert.Empty(t, conn.commands, "no sha256sum for an entry that carries its digest")

	conn = &fakeConnection{output: strings.Repeat("b", 64) + "  /usr/bin/tool\n"}
	digests, err = unixSHA256s(conn, []Binary{
		{Path: "/opt/x/catalina.jar", Hosted: &Identity{Name: "tomcat"}, Digest: strings.Repeat("a", 64)},
		{Path: "/usr/bin/tool"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"/usr/bin/tool": strings.Repeat("b", 64)}, digests)
	require.Len(t, conn.commands, 1)
	assert.NotContains(t, conn.commands[0], "catalina.jar")
}

func TestAnEntryWithoutADigestIsNotReported(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	fs := installation(t, tomcatFiles(t, home))
	j := jfs(fs)
	_, _, ok := matchJavaServer(j, javaProc{Cwd: home, Args: tomcat9Args})
	require.True(t, ok)
	delete(j.digests, home+"/lib/catalina.jar")
	_, _, ok = matchJavaServer(j, javaProc{Cwd: home, Args: tomcat9Args})
	assert.False(t, ok)
}

func TestKindOfFileSystems(t *testing.T) {
	assert.Equal(t, fsLocal, kindOf(afero.NewOsFs()))
	assert.Equal(t, fsSFTP, kindOf(&sftp.Fs{}))
	assert.Equal(t, fsCat, kindOf(cat.New(nil)))
	assert.Equal(t, fsMemory, kindOf(afero.NewMemMapFs()))
	assert.Equal(t, fsOther, kindOf(afero.NewReadOnlyFs(afero.NewOsFs())))
	assert.Equal(t, fsOther, kindOf(&countingFs{}))
}

func TestFileSystemsThatReadInFullAreNotAsked(t *testing.T) {
	home := "/opt/apache-tomcat-9.0.125"
	cfs := &countingFs{Fs: installation(t, tomcatFiles(t, home)), opens: map[string]int{}}
	// the container API and scp read a path whole: nothing is read
	got := hostedJavaServers(newJavaFS(cfs), []javaProc{{Pid: 1, Cwd: home, Args: tomcat9Args}})
	assert.Empty(t, got)
	assert.Empty(t, cfs.opens)
}

func TestProcIsNotRead(t *testing.T) {
	// the SFTP file system sends many /proc paths to cat, which reads a file
	// whole: a home below /proc must not be read
	home := "/proc/1234/task/1234/cwd"
	fs := installation(t, tomcatFiles(t, home))
	j := jfs(fs)
	_, ok := j.readFile(home + "/bin/bootstrap.jar")
	assert.False(t, ok)
	assert.False(t, j.regular(home+"/lib/catalina.jar"))
	assert.Empty(t, j.readDir(home+"/lib"))
	assert.Empty(t, j.jarEntries(home+"/lib/catalina.jar", "META-INF/MANIFEST.MF"))
	_, _, ok = matchJavaServer(jfs(fs), javaProc{Cwd: home, Args: tomcat9Args})
	assert.False(t, ok)
	for _, p := range []string{"/proc", "/proc/self/cwd/x", "/opt/../proc/1/environ", "//proc/1"} {
		assert.True(t, procPath(p), p)
	}
	for _, p := range []string{"/opt/proc/x", "/processes", "/procs"} {
		assert.False(t, procPath(p), p)
	}
}

func TestAScanHasABudget(t *testing.T) {
	var procs []javaProc
	files := map[string]any{}
	for _, n := range []string{"a", "b", "c"} {
		home := "/opt/" + n + "/apache-tomcat-9.0.125"
		for p, c := range tomcatFiles(t, home) {
			files[p] = c
		}
		args := slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)
		procs = append(procs, javaProc{Pid: int64(len(procs) + 1), Cwd: home, Args: args})
	}
	fs := installation(t, files)
	assert.Len(t, hostedJavaServers(jfs(fs), procs), 3)

	t.Run("installations", func(t *testing.T) {
		old := maxHostedInstallations
		maxHostedInstallations = 2
		defer func() { maxHostedInstallations = old }()
		assert.Len(t, hostedJavaServers(jfs(fs), procs), 2)
	})
	t.Run("operations", func(t *testing.T) {
		old := maxJavaOps
		maxJavaOps = 2
		defer func() { maxJavaOps = old }()
		got := hostedJavaServers(jfs(fs), procs)
		assert.Less(t, len(got), 3)
		assert.NotEmpty(t, got, "what fits in the budget is reported")
	})
	t.Run("bytes", func(t *testing.T) {
		old := maxJavaBytes
		maxJavaBytes = int64(len(files["/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"].([]byte))) + 1
		defer func() { maxJavaBytes = old }()
		got := hostedJavaServers(jfs(fs), procs)
		assert.Len(t, got, 1)
	})
}

func slicesReplace(args []string, old, replacement string) []string {
	res := make([]string, len(args))
	for i, a := range args {
		res[i] = strings.ReplaceAll(a, old, replacement)
	}
	return res
}

func TestOpenedFileMustBeRegularByItsHandle(t *testing.T) {
	// a file system whose handle reports another mode or size than its path did
	_, ok := jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), mode: iofs.ModeNamedPipe}).readFile("/f")
	assert.False(t, ok, "a FIFO by its handle")
	_, ok = jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), size: maxJarEntry + 1}).readFile("/f")
	assert.False(t, ok, "the size of the handle over the limit")
	b, ok := jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"})}).readFile("/f")
	assert.True(t, ok)
	assert.Equal(t, "text", string(b))
	// a file that is longer than its handle said is cut at the size it said, and
	// not taken for the whole
	_, ok = jfs(&handleFs{Fs: installation(t, map[string]any{"/f": "text"}), size: 2}).readFile("/f")
	assert.False(t, ok, "it changed while it was read")
}

type handleFs struct {
	afero.Fs
	mode iofs.FileMode
	size int64
}

type handleFile struct {
	afero.File
	mode iofs.FileMode
	size int64
}

type handleInfo struct {
	iofs.FileInfo
	mode iofs.FileMode
	size int64
}

func (i handleInfo) Mode() iofs.FileMode {
	if i.mode != 0 {
		return i.mode
	}
	return i.FileInfo.Mode()
}

func (i handleInfo) Size() int64 {
	if i.size != 0 {
		return i.size
	}
	return i.FileInfo.Size()
}

func (f *handleFs) Open(name string) (afero.File, error) {
	file, err := f.Fs.Open(name)
	return &handleFile{File: file, mode: f.mode, size: f.size}, err
}

func (f *handleFile) Stat() (iofs.FileInfo, error) {
	st, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return handleInfo{FileInfo: st, mode: f.mode, size: f.size}, nil
}

// fourTomcats are four installations with one JVM each: the first two run as an
// ordinary user (and have the lower pids), the others as root.
func fourTomcats(t *testing.T) (afero.Fs, []javaProc) {
	var procs []javaProc
	files := map[string]any{}
	for i, n := range []string{"a", "b", "c", "d"} {
		home := "/opt/" + n + "/apache-tomcat-9.0.125"
		for p, c := range tomcatFiles(t, home) {
			files[p] = c
		}
		uid := int64(0)
		if i < 2 {
			uid = 1000
		}
		procs = append(procs, javaProc{Pid: int64(i + 1), Uid: uid, Cwd: home, Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)})
	}
	return installation(t, files), procs
}

// logged captures what the scan logs.
func logged(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = old })
	return &buf
}

func TestALimitOfTheScanIsLoggedOnceAndLeavesOutOrdinaryUsers(t *testing.T) {
	fs, procs := fourTomcats(t)

	t.Run("installations", func(t *testing.T) {
		buf := logged(t)
		old := maxHostedInstallations
		maxHostedInstallations = 2
		defer func() { maxHostedInstallations = old }()
		got := hostedJavaServers(jfs(fs), procs)
		require.Len(t, got, 2)
		// root's JVMs (pids 3 and 4) were examined first
		assert.Equal(t, []int64{3}, got[0].Pids)
		assert.Equal(t, []int64{4}, got[1].Pids)
		assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
		assert.Contains(t, buf.String(), `"level":"warn"`)
		assert.Contains(t, buf.String(), `"skipped":2`)
		assert.Contains(t, buf.String(), `"limit":"installations"`)
	})
	t.Run("operations", func(t *testing.T) {
		buf := logged(t)
		old := maxJavaOps
		maxJavaOps = 3 // an installation costs a few
		defer func() { maxJavaOps = old }()
		got := hostedJavaServers(jfs(fs), procs)
		require.NotEmpty(t, got)
		for _, b := range got {
			assert.Contains(t, []int64{3, 4}, b.Pids[0], "the ordinary users' JVMs are the ones left out")
		}
		assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
		assert.Contains(t, buf.String(), `"limit":"operations"`)
		assert.Contains(t, buf.String(), `"skipped":`)
	})
	t.Run("bytes", func(t *testing.T) {
		buf := logged(t)
		j := jfs(fs)
		j.left = 1
		assert.Empty(t, hostedJavaServers(j, procs))
		assert.Contains(t, buf.String(), `"limit":"bytes"`)
	})
	t.Run("time", func(t *testing.T) {
		buf := logged(t)
		j := jfs(fs)
		j.deadline = time.Now().Add(-time.Second)
		assert.Empty(t, hostedJavaServers(j, procs))
		assert.Contains(t, buf.String(), `"limit":"time"`)
		assert.Contains(t, buf.String(), `"skipped":4`)
	})
	t.Run("nothing is logged when no limit is hit", func(t *testing.T) {
		buf := logged(t)
		assert.Len(t, hostedJavaServers(jfs(fs), procs), 4)
		assert.Empty(t, buf.String())
	})
}

func TestTheTimeOfAScanStopsAnOperationBeforeItStarts(t *testing.T) {
	fs, _ := fourTomcats(t)
	j := jfs(fs)
	j.deadline = time.Now().Add(-time.Second)
	_, ok := j.readFile("/opt/a/apache-tomcat-9.0.125/lib/catalina.jar")
	assert.False(t, ok)
	assert.Equal(t, "time", j.limit)
}

func TestArchivesAreNotKeptAfterTheirProcess(t *testing.T) {
	fs, procs := fourTomcats(t)
	j := jfs(fs)
	require.Len(t, hostedJavaServers(j, procs), 4)
	require.NotEmpty(t, j.archives)
	for p, ar := range j.archives {
		assert.Nil(t, ar.zr, "the bytes of %s are dropped", p)
	}
	// what was read from them, and their digests, stay
	jar := "/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"
	assert.NotEmpty(t, j.digests[jar])
	assert.NotEmpty(t, j.jarEntries(jar, "META-INF/MANIFEST.MF")["META-INF/MANIFEST.MF"])
	// a name that was not asked for before is not read from a dropped archive
	assert.Empty(t, j.jarEntries(jar, "org/apache/catalina/util/ServerInfo.properties"))
}

func TestAPathIsChargedOnce(t *testing.T) {
	fs, _ := fourTomcats(t)
	j := jfs(fs)
	jar := "/opt/a/apache-tomcat-9.0.125/lib/catalina.jar"
	st, err := fs.Stat(jar)
	require.NoError(t, err)
	for range 3 {
		_, ok := j.readOpen(jar, maxJarSize)
		require.True(t, ok)
	}
	assert.Equal(t, maxJavaBytes-st.Size(), j.left, "three reads of a path cost its size once")
}

func TestParseLaunchEmptyArgumentIsNoOption(t *testing.T) {
	// the launcher takes an empty argument for the main class: what follows it
	// is that class's, not the launcher's
	l := parseLaunch([]string{"", "-jar", "/opt/jetty/start.jar"})
	assert.Empty(t, l.class)
	assert.Empty(t, l.jar)
	assert.Equal(t, []string{"-jar", "/opt/jetty/start.jar"}, l.app)
	l = parseLaunch([]string{"-Dx=y", "", "org.apache.catalina.startup.Bootstrap", "start"})
	assert.Empty(t, l.class)
	assert.Equal(t, []string{"-Dx=y"}, l.opts)
}
