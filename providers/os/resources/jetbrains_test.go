// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"archive/zip"
	"bytes"
	iofs "io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The fixtures under testdata/jetbrains were captured from the plugins bundled
// with a real Rider 2026.2 install, trimmed to the metadata element and its
// direct children; the values are verbatim.
func TestJetBrainsParsePluginXML(t *testing.T) {
	tests := []struct {
		fixture    string
		identifier string
		name       string
		version    string
		vendor     string
		category   string
		since      string
		until      string
	}{
		{
			// id and name differ, which is the whole reason identifier exists:
			// the Title Case name is a label, the id is what the IDE keys on.
			fixture:    "plugin-markdown.xml",
			identifier: "org.intellij.plugins.markdown",
			name:       "Markdown",
			version:    "262.9437.287",
			vendor:     "JetBrains",
			category:   "Languages",
			since:      "262.9437.287",
			until:      "262.9437.287",
		},
		{
			// vendor carries a url attribute alongside its text, and this
			// plugin declares no category.
			fixture:    "plugin-unity.xml",
			identifier: "com.intellij.resharper.unity",
			name:       "Unity Support",
			version:    "262.9437.287",
			vendor:     "JetBrains",
			category:   "",
			since:      "262.9437.287",
			until:      "262.9437.287",
		},
		{
			// name appears before id in this file; element order must not matter.
			fixture:    "plugin-github.xml",
			identifier: "org.jetbrains.plugins.github",
			name:       "GitHub",
			version:    "262.9437.287",
			vendor:     "JetBrains",
			category:   "Version Controls",
			since:      "262.9437.287",
			until:      "262.9437.287",
		},
		{
			fixture:    "plugin-database.xml",
			identifier: "com.intellij.database",
			name:       "Database Tools and SQL",
			version:    "262.9437.287",
			vendor:     "JetBrains",
			category:   "Database",
			since:      "262.9437.287",
			until:      "262.9437.287",
		},
	}

	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "jetbrains", tt.fixture))
			require.NoError(t, err)

			plugin, err := parseJetBrainsPluginXML(data)
			require.NoError(t, err)

			assert.Equal(t, tt.identifier, plugin.Identifier)
			assert.Equal(t, tt.name, plugin.Name)
			assert.Equal(t, tt.version, plugin.Version)
			assert.Equal(t, tt.vendor, plugin.Vendor)
			assert.Equal(t, tt.category, plugin.Category)
			assert.Equal(t, tt.since, plugin.SinceBuild)
			assert.Equal(t, tt.until, plugin.UntilBuild)
			assert.NotEmpty(t, plugin.Description)
		})
	}
}

func TestJetBrainsPluginXMLIdentity(t *testing.T) {
	tests := []struct {
		name           string
		xml            string
		wantIdentifier string
		wantName       string
		wantErr        bool
	}{
		{
			name:           "id only",
			xml:            `<idea-plugin><id>com.example.thing</id><version>1.0</version></idea-plugin>`,
			wantIdentifier: "com.example.thing",
			// With no name declared the identifier is the only label there is.
			wantName: "com.example.thing",
		},
		{
			name: "name only",
			// Older plugins omit id, in which case the IDE treats the name as
			// the identifier, so we have to as well or they collide on "".
			xml:            `<idea-plugin><name>Legacy Thing</name><version>1.0</version></idea-plugin>`,
			wantIdentifier: "Legacy Thing",
			wantName:       "Legacy Thing",
		},
		{
			name:    "neither id nor name",
			xml:     `<idea-plugin><version>1.0</version></idea-plugin>`,
			wantErr: true,
		},
		{
			name:    "not a plugin descriptor",
			xml:     `<project><id>com.example</id></project>`,
			wantErr: true,
		},
		{
			name:    "not xml at all",
			xml:     `this is not xml`,
			wantErr: true,
		},
		{
			name:           "whitespace around values",
			xml:            "<idea-plugin>\n  <id>  com.example.pad  </id>\n  <name>\tPadded\n</name>\n</idea-plugin>",
			wantIdentifier: "com.example.pad",
			wantName:       "Padded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugin, err := parseJetBrainsPluginXML([]byte(tt.xml))
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantIdentifier, plugin.Identifier)
			assert.Equal(t, tt.wantName, plugin.Name)
		})
	}
}

// A plugin.xml from a marketplace plugin is third-party input, so the parser
// must not expand entities. Go's encoding/xml does not, and this pins it.
func TestJetBrainsPluginXMLDoesNotExpandEntities(t *testing.T) {
	bomb := `<?xml version="1.0"?>
<!DOCTYPE idea-plugin [
  <!ENTITY a "aaaaaaaaaa">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<idea-plugin><id>com.example.bomb</id><name>&c;</name></idea-plugin>`

	plugin, err := parseJetBrainsPluginXML([]byte(bomb))
	// Either outcome is acceptable; what must not happen is a name inflated by
	// entity expansion.
	if err == nil {
		assert.Less(t, len(plugin.Name), 100)
	}
}

// zipWithFiles builds an in-memory jar, since a plugin descriptor lives inside
// one rather than on disk.
func zipWithFiles(t *testing.T, files map[string]string) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

const jetbrainsMinimalPluginXML = `<idea-plugin>
  <id>com.example.tool</id>
  <name>Example Tool</name>
  <version>2.4.0</version>
  <vendor>Example Inc</vendor>
  <idea-version since-build="241.1" until-build="243.*" />
</idea-plugin>`

func TestJetBrainsReadPluginFromDir(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	jar := zipWithFiles(t, map[string]string{
		"META-INF/plugin.xml": jetbrainsMinimalPluginXML,
	})
	require.NoError(t, afs.MkdirAll("/plugins/example-plugin/lib", 0o755))
	require.NoError(t, afs.WriteFile("/plugins/example-plugin/lib/example-plugin.jar", jar, 0o644))

	plugin, err := readJetBrainsPlugin(afs, "/plugins/example-plugin")
	require.NoError(t, err)
	assert.Equal(t, "com.example.tool", plugin.Identifier)
	assert.Equal(t, "Example Tool", plugin.Name)
	assert.Equal(t, "2.4.0", plugin.Version)
	assert.Equal(t, "Example Inc", plugin.Vendor)
	assert.Equal(t, "241.1", plugin.SinceBuild)
	assert.Equal(t, "243.*", plugin.UntilBuild)
}

// 18 of the 139 plugins bundled with Rider keep plugin.xml in a jar whose name
// does not match the plugin directory (markdown/intellij.markdown.jar,
// DatabaseTools/database-plugin.jar, and so on). Reading only the name-matched
// jar would silently miss 13% of them, so the scan has to fall through.
func TestJetBrainsFindsDescriptorInNonMatchingJar(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/plugins/markdown/lib", 0o755))

	// A jar named after the directory that does NOT hold the descriptor.
	decoy := zipWithFiles(t, map[string]string{"README.txt": "no descriptor here"})
	require.NoError(t, afs.WriteFile("/plugins/markdown/lib/markdown.jar", decoy, 0o644))

	holder := zipWithFiles(t, map[string]string{
		"META-INF/plugin.xml": `<idea-plugin><id>org.intellij.plugins.markdown</id><name>Markdown</name><version>262.9437.287</version></idea-plugin>`,
	})
	require.NoError(t, afs.WriteFile("/plugins/markdown/lib/intellij.markdown.jar", holder, 0o644))

	plugin, err := readJetBrainsPlugin(afs, "/plugins/markdown")
	require.NoError(t, err)
	assert.Equal(t, "org.intellij.plugins.markdown", plugin.Identifier)
}

func TestJetBrainsReadPluginUnpacked(t *testing.T) {
	// Some plugins ship the descriptor on disk rather than inside a jar.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/plugins/unpacked/META-INF", 0o755))
	require.NoError(t, afs.WriteFile("/plugins/unpacked/META-INF/plugin.xml", []byte(jetbrainsMinimalPluginXML), 0o644))

	plugin, err := readJetBrainsPlugin(afs, "/plugins/unpacked")
	require.NoError(t, err)
	assert.Equal(t, "com.example.tool", plugin.Identifier)
}

func TestJetBrainsReadPluginBareJar(t *testing.T) {
	// A single-jar plugin sits directly in the plugins directory.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	jar := zipWithFiles(t, map[string]string{"META-INF/plugin.xml": jetbrainsMinimalPluginXML})
	require.NoError(t, afs.MkdirAll("/plugins", 0o755))
	require.NoError(t, afs.WriteFile("/plugins/example.jar", jar, 0o644))

	plugin, err := readJetBrainsPlugin(afs, "/plugins/example.jar")
	require.NoError(t, err)
	assert.Equal(t, "com.example.tool", plugin.Identifier)
}

func TestJetBrainsReadPluginNoDescriptor(t *testing.T) {
	// A directory with jars but no descriptor is not a plugin, and must not be
	// reported as one with empty fields.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/plugins/notaplugin/lib", 0o755))
	jar := zipWithFiles(t, map[string]string{"code/Thing.class": "x"})
	require.NoError(t, afs.WriteFile("/plugins/notaplugin/lib/thing.jar", jar, 0o644))

	_, err := readJetBrainsPlugin(afs, "/plugins/notaplugin")
	assert.Error(t, err)
}

func TestJetBrainsDisabledPlugins(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/config", 0o755))
	// The IDE writes one plugin id per line; blank lines and stray whitespace
	// appear in the wild after manual edits.
	require.NoError(t, afs.WriteFile("/config/disabled_plugins.txt",
		[]byte("com.example.tool\n\n  org.jetbrains.plugins.github  \n"), 0o644))

	disabled := readJetBrainsDisabledPlugins(afs, "/config")
	assert.True(t, disabled["com.example.tool"])
	assert.True(t, disabled["org.jetbrains.plugins.github"])
	assert.False(t, disabled["com.intellij.database"])
	assert.Len(t, disabled, 2)
}

func TestJetBrainsDisabledPluginsAbsent(t *testing.T) {
	// No file means nothing is disabled, which must read as an empty set rather
	// than an error: that is the normal state of a fresh install.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/config", 0o755))

	disabled := readJetBrainsDisabledPlugins(afs, "/config")
	assert.Empty(t, disabled)
}

func TestJetBrainsProductFromConfigDir(t *testing.T) {
	// The config directory name carries the product and its version, which is
	// the only place the product is stated for a user-installed plugin.
	tests := []struct {
		dir     string
		product string
		wantOK  bool
	}{
		{dir: "IntelliJIdea2026.2", product: "IntelliJIdea 2026.2", wantOK: true},
		{dir: "GoLand2026.2", product: "GoLand 2026.2", wantOK: true},
		{dir: "PyCharmCE2025.1", product: "PyCharmCE 2025.1", wantOK: true},
		{dir: "DataSpell2026.1", product: "DataSpell 2026.1", wantOK: true},
		{dir: "Toolbox", wantOK: false},
		{dir: "consentOptions", wantOK: false},
		{dir: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			product, ok := jetbrainsProductFromDir(tt.dir)
			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.Equal(t, tt.product, product)
			}
		})
	}
}

func TestJetBrainsPluginOutsideSupportedBuild(t *testing.T) {
	// until-build below the running IDE build is the check nothing else can
	// express, so the comparison has to handle the wildcard form JetBrains uses.
	tests := []struct {
		name       string
		untilBuild string
		ideBuild   string
		outside    bool
	}{
		{name: "within range", untilBuild: "262.9437.287", ideBuild: "262.9437.287", outside: false},
		{name: "older until", untilBuild: "241.1", ideBuild: "262.9437.287", outside: true},
		{name: "wildcard covers", untilBuild: "262.*", ideBuild: "262.9437.287", outside: false},
		{name: "wildcard older", untilBuild: "241.*", ideBuild: "262.9437.287", outside: true},
		{name: "no until declared", untilBuild: "", ideBuild: "262.9437.287", outside: false},
		{name: "no ide build known", untilBuild: "241.1", ideBuild: "", outside: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.outside, jetbrainsBuildOutsideRange(tt.untilBuild, tt.ideBuild))
		})
	}
}

func TestJetBrainsPluginDirCandidates(t *testing.T) {
	// Only directories and jars are plugin candidates; the IDE also drops
	// bookkeeping files into the plugins directory.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/plugins/realplugin/lib", 0o755))
	require.NoError(t, afs.WriteFile("/plugins/single.jar", []byte("x"), 0o644))
	require.NoError(t, afs.WriteFile("/plugins/plugin_classpath.txt", []byte("x"), 0o644))

	got := jetbrainsPluginCandidates(afs, "/plugins")
	names := make([]string, 0, len(got))
	for _, g := range got {
		names = append(names, strings.TrimPrefix(g, "/plugins/"))
	}
	assert.ElementsMatch(t, []string{"realplugin", "single.jar"}, names)
}

func TestJetBrainsReadProductInfo(t *testing.T) {
	// Captured from the installed Rider, trimmed to the identity keys.
	data, err := os.ReadFile(filepath.Join("testdata", "jetbrains", "product-info-rider.json"))
	require.NoError(t, err)

	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/app/Contents/Resources", 0o755))
	require.NoError(t, afs.WriteFile("/app/Contents/Resources/product-info.json", data, 0o644))

	info, ok := readJetBrainsProductInfo(afs, "/app")
	require.True(t, ok)
	assert.Equal(t, "JetBrains Rider", info.Name)
	assert.Equal(t, "2026.2.1", info.Version)
	// buildNumber is what a plugin's until-build has to be compared against,
	// and product-info.json is the only place it is stated.
	assert.Equal(t, "262.9437.287", info.BuildNumber)
	assert.Equal(t, "Rider2026.2", info.DataDirectoryName)
}

// Contents/plugins is a standard macOS bundle directory, not a JetBrains
// marker. On a real Mac it matched 1Password, Bitwarden, Zoom, Tailscale,
// WireGuard and eighteen others, against three actual JetBrains IDEs, so an
// app is only a product when it also ships product-info.json.
func TestJetBrainsBundledRequiresProductInfo(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}

	// A JetBrains IDE: plugins directory plus the product marker.
	require.NoError(t, afs.MkdirAll("/Applications/Rider.app/Contents/plugins", 0o755))
	require.NoError(t, afs.MkdirAll("/Applications/Rider.app/Contents/Resources", 0o755))
	require.NoError(t, afs.WriteFile("/Applications/Rider.app/Contents/Resources/product-info.json",
		[]byte(`{"name":"JetBrains Rider","version":"2026.2.1","buildNumber":"262.9437.287","dataDirectoryName":"Rider2026.2"}`), 0o644))

	// Not a JetBrains IDE, but it has the same bundle subdirectory.
	require.NoError(t, afs.MkdirAll("/Applications/1Password 7.app/Contents/plugins", 0o755))

	dirs := jetbrainsBundledDirs(afs, "/Applications", 501)

	require.Len(t, dirs, 1, "only the app carrying product-info.json is a JetBrains product")
	assert.Equal(t, "/Applications/Rider.app/Contents/plugins", dirs[0].path)
	assert.Equal(t, "JetBrains Rider 2026.2.1", dirs[0].product)
	assert.Equal(t, "262.9437.287", dirs[0].ideBuild)
	assert.True(t, dirs[0].bundled)
}

func TestJetBrainsProductInfoAbsent(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/app/Contents/plugins", 0o755))

	_, ok := readJetBrainsProductInfo(afs, "/app")
	assert.False(t, ok)
}

func TestJetBrainsProductInfoMalformed(t *testing.T) {
	// A file that is not JSON must read as "not a product", not as a product
	// with empty fields that would then be reported as an IDE.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/app/Contents/Resources", 0o755))
	require.NoError(t, afs.WriteFile("/app/Contents/Resources/product-info.json", []byte("{not json"), 0o644))

	_, ok := readJetBrainsProductInfo(afs, "/app")
	assert.False(t, ok)
}

// An IDE installed system-wide is installed once, so its bundled plugins must
// be reported once. /Applications and /opt are absolute, and scanning them per
// user reported every bundled plugin once per account: on a Linux tree with
// root and one login, the Go plugin came back twice.
func TestJetBrainsSystemPluginsNotDuplicatedPerUser(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/opt/goland/plugins/go-core/lib", 0o755))
	require.NoError(t, afs.WriteFile("/opt/goland/product-info.json",
		[]byte(`{"name":"GoLand","version":"2026.2","buildNumber":"262.9437.287","dataDirectoryName":"GoLand2026.2"}`), 0o644))

	users := []targetUser{
		{name: "root", home: "/root", uid: 0},
		{name: "tester", home: "/home/tester", uid: 1000},
		{name: "second", home: "/home/second", uid: 1001},
	}

	dirs := jetbrainsPluginDirs(afs, "linux", users)

	system := 0
	for _, dir := range dirs {
		if dir.path == "/opt/goland/plugins" {
			system++
		}
	}
	assert.Equal(t, 1, system, "a system-wide IDE is scanned once, not once per user")
}

func TestJetBrainsProductInfoNoName(t *testing.T) {
	// JSON that parses but names no product is equally not a product.
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.MkdirAll("/app/Contents/Resources", 0o755))
	require.NoError(t, afs.WriteFile("/app/Contents/Resources/product-info.json", []byte(`{"buildNumber":"262.1"}`), 0o644))

	_, ok := readJetBrainsProductInfo(afs, "/app")
	assert.False(t, ok)
}

func TestJetBrainsPluginsKeepDistinctWindowsProfiles(t *testing.T) {
	winFS := newJetbrainsWindowsFs()
	runtime, _ := vscodeProfileRuntimeOn(t, winFS, map[string]string{
		"S-1-5-21-1-2-3-1001": `C:\Users\alice`, "S-1-5-21-4-5-6-1001": `C:\Users\domain.user`,
	})
	for i, home := range []string{`C:\Users\alice`, `C:\Users\domain.user`} {
		version := []string{"1.0.0", "2.0.0"}[i]
		descriptor := `<idea-plugin><id>example.shared-plugin</id><name>Shared Plugin</name><version>` + version + `</version><vendor>Example</vendor></idea-plugin>`
		winFS.write(t, home+`\AppData\Roaming\JetBrains\PyCharm2026.2\plugins\shared\META-INF\plugin.xml`, descriptor)
	}
	raw, err := CreateResource(runtime, "jetbrains", nil)
	require.NoError(t, err)
	plugins := raw.(*mqlJetbrains).GetPlugins()
	require.NoError(t, plugins.Error)
	require.Len(t, plugins.Data, 2, "the same plugin for uid -1 must not collapse across Windows profiles")
	versions := []string{}
	ids := map[string]bool{}
	for _, entry := range plugins.Data {
		plugin := entry.(*mqlJetbrainsPlugin)
		versions = append(versions, plugin.GetVersion().Data)
		assert.Equal(t, int64(-1), plugin.GetUid().Data)
		ids[plugin.MqlID()] = true
	}
	assert.ElementsMatch(t, []string{"1.0.0", "2.0.0"}, versions)
	assert.Len(t, ids, 2)
}

// jetbrainsWindowsFs serves Windows paths such as C:\Users\alice from an
// in-memory filesystem, whatever host the test runs on. MemMapFs splits paths
// with the host separator, so on macOS and Linux it cannot list a directory
// written with backslashes.
type jetbrainsWindowsFs struct {
	afero.Fs
}

func newJetbrainsWindowsFs() *jetbrainsWindowsFs {
	return &jetbrainsWindowsFs{Fs: afero.NewMemMapFs()}
}

func jetbrainsSlashPath(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

func (w *jetbrainsWindowsFs) Open(name string) (afero.File, error) {
	return w.Fs.Open(jetbrainsSlashPath(name))
}

func (w *jetbrainsWindowsFs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	return w.Fs.OpenFile(jetbrainsSlashPath(name), flag, perm)
}

func (w *jetbrainsWindowsFs) Stat(name string) (os.FileInfo, error) {
	return w.Fs.Stat(jetbrainsSlashPath(name))
}

func (w *jetbrainsWindowsFs) write(t *testing.T, p, content string) {
	t.Helper()
	writeMemFSFile(t, w.Fs, jetbrainsSlashPath(p), []byte(content))
}

// jetbrainsDeniedFs refuses to open one directory, the way a home closed to
// the scanning account does.
type jetbrainsDeniedFs struct {
	afero.Fs
	denied string
}

func (d *jetbrainsDeniedFs) Open(name string) (afero.File, error) {
	if name == d.denied {
		return nil, &iofs.PathError{Op: "open", Path: name, Err: iofs.ErrPermission}
	}
	return d.Fs.Open(name)
}

func jetbrainsDescriptor(id string) string {
	return `<idea-plugin><id>` + id + `</id><name>` + id + `</name><version>1.0</version></idea-plugin>`
}

func linuxJetbrainsRuntime(t *testing.T, mockFS afero.Fs, homes ...string) *plugin.Runtime {
	t.Helper()
	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}})
	users := make([]*mqlUser, 0, len(homes))
	for i, home := range homes {
		users = append(users, &mqlUser{
			Name: plugin.TValue[string]{Data: path.Base(home), State: plugin.StateIsSet},
			Uid:  plugin.TValue[int64]{Data: int64(1000 + i), State: plugin.StateIsSet},
			Home: plugin.TValue[string]{Data: home, State: plugin.StateIsSet},
		})
	}
	seedUsersCache(t, runtime, users...)
	return runtime
}

func TestJetBrainsJoin(t *testing.T) {
	// Synthetic: path shapes of Windows profiles and Unix homes.
	assert.Equal(t, `C:\Users\alice\AppData\Roaming\JetBrains`, jetbrainsJoin(`C:\Users\alice`, "AppData/Roaming/JetBrains"))
	assert.Equal(t, `\\server\share\JetBrains`, jetbrainsJoin(`\\server\share`, "JetBrains"))
	assert.Equal(t, "/home/tester/.config/JetBrains", jetbrainsJoin("/home/tester", ".config/JetBrains"))
	assert.Equal(t, "yaml", jetbrainsBaseName(`C:\Users\alice\AppData\Roaming\JetBrains\IdeaIC2025.2\plugins\yaml`))
}

// The layouts below follow "Directories used by the IDE to store settings,
// caches, plugins and logs":
// https://www.jetbrains.com/help/idea/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html
// The IDE writes disabled_plugins.txt to the configuration directory
// (DisabledPluginsState in intellij-community resolves it against
// PathManager.getConfigDir()).
func TestJetBrainsDisabledListFollowsConfigDir(t *testing.T) {
	tests := []struct {
		name       string
		platform   string
		home       string
		pluginsDir string
		configDir  string
	}{
		{
			// Synthetic: the Linux 2020.1+ layout from the JetBrains docs, with
			// the directory names IntelliJ IDEA CE 2025.2 uses.
			name:       "linux splits plugins from config",
			platform:   "linux",
			home:       "/home/tester",
			pluginsDir: "/home/tester/.local/share/JetBrains/IdeaIC2025.2",
			configDir:  "/home/tester/.config/JetBrains/IdeaIC2025.2",
		},
		{
			// Synthetic: the macOS layout from the JetBrains docs.
			name:       "macos keeps plugins under config",
			platform:   "darwin",
			home:       "/Users/tester",
			pluginsDir: "/Users/tester/Library/Application Support/JetBrains/GoLand2026.2/plugins",
			configDir:  "/Users/tester/Library/Application Support/JetBrains/GoLand2026.2",
		},
		{
			// Synthetic: the Windows layout from the JetBrains docs, under
			// %APPDATA% of a profile.
			name:       "windows keeps plugins under config",
			platform:   "windows",
			home:       `C:\Users\tester`,
			pluginsDir: `C:\Users\tester\AppData\Roaming\JetBrains\PyCharm2026.2\plugins`,
			configDir:  `C:\Users\tester\AppData\Roaming\JetBrains\PyCharm2026.2`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			winFS := newJetbrainsWindowsFs()
			winFS.write(t, jetbrainsJoin(tt.pluginsDir, "yaml", "META-INF", "plugin.xml"), jetbrainsDescriptor("org.jetbrains.plugins.yaml"))
			winFS.write(t, jetbrainsJoin(tt.configDir, "disabled_plugins.txt"), "org.jetbrains.plugins.yaml\n")

			dirs := jetbrainsPluginDirs(&afero.Afero{Fs: winFS}, tt.platform, []targetUser{{name: "tester", home: tt.home, uid: 1000}})
			require.Len(t, dirs, 1)
			assert.Equal(t, tt.pluginsDir, dirs[0].path)
			assert.True(t, dirs[0].disabled["org.jetbrains.plugins.yaml"], "disabled_plugins.txt is read from %s", tt.configDir)
		})
	}
}

func TestJetBrainsLinuxDisabledPluginReportsNotEnabled(t *testing.T) {
	// Synthetic: the Linux 2020.1+ layout from the JetBrains docs, and the
	// reproduction in mql#12263, which disables the YAML plugin by writing its
	// id to the configuration directory.
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/IdeaIC2025.2/yaml/META-INF/plugin.xml", []byte(jetbrainsDescriptor("org.jetbrains.plugins.yaml")))
	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/IdeaIC2025.2/other/META-INF/plugin.xml", []byte(jetbrainsDescriptor("com.example.other")))
	writeMemFSFile(t, mem, "/home/tester/.config/JetBrains/IdeaIC2025.2/disabled_plugins.txt", []byte("org.jetbrains.plugins.yaml\n"))

	raw, err := CreateResource(linuxJetbrainsRuntime(t, mem, "/home/tester"), "jetbrains", nil)
	require.NoError(t, err)
	plugins := raw.(*mqlJetbrains).GetPlugins()
	require.NoError(t, plugins.Error)

	enabled := map[string]bool{}
	for _, entry := range plugins.Data {
		p := entry.(*mqlJetbrainsPlugin)
		enabled[p.GetIdentifier().Data] = p.GetEnabled().Data
	}
	assert.Equal(t, map[string]bool{"org.jetbrains.plugins.yaml": false, "com.example.other": true}, enabled)
}

func TestJetBrainsNoDisabledListMeansEnabled(t *testing.T) {
	// Synthetic: a fresh Linux install, where the IDE has written no
	// disabled_plugins.txt yet.
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/IdeaIC2025.2/yaml/META-INF/plugin.xml", []byte(jetbrainsDescriptor("org.jetbrains.plugins.yaml")))
	require.NoError(t, mem.MkdirAll("/home/tester/.config/JetBrains/IdeaIC2025.2", 0o755))

	raw, err := CreateResource(linuxJetbrainsRuntime(t, mem, "/home/tester"), "jetbrains", nil)
	require.NoError(t, err)
	plugins := raw.(*mqlJetbrains).GetPlugins()
	require.NoError(t, plugins.Error)
	require.Len(t, plugins.Data, 1)
	assert.True(t, plugins.Data[0].(*mqlJetbrainsPlugin).GetEnabled().Data)
}

func TestJetBrainsPathsAndPluginsShareOneWalk(t *testing.T) {
	// Synthetic: a directory that appears between reading paths and plugins
	// stands in for any difference between two walks. With one walk, plugins
	// cannot report a plugin from a directory paths did not list.
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/IdeaIC2025.2/yaml/META-INF/plugin.xml", []byte(jetbrainsDescriptor("org.jetbrains.plugins.yaml")))

	raw, err := CreateResource(linuxJetbrainsRuntime(t, mem, "/home/tester"), "jetbrains", nil)
	require.NoError(t, err)
	jb := raw.(*mqlJetbrains)

	paths := jb.GetPaths()
	require.NoError(t, paths.Error)
	assert.Equal(t, []any{"/home/tester/.local/share/JetBrains/IdeaIC2025.2"}, paths.Data)

	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/GoLand2026.2/go-tool/META-INF/plugin.xml", []byte(jetbrainsDescriptor("com.example.gotool")))

	plugins := jb.GetPlugins()
	require.NoError(t, plugins.Error)
	for _, entry := range plugins.Data {
		pluginPath := entry.(*mqlJetbrainsPlugin).GetPath().Data
		listed := false
		for _, p := range paths.Data {
			if strings.HasPrefix(pluginPath, p.(string)+"/") {
				listed = true
			}
		}
		assert.True(t, listed, "plugin %s is under a directory paths lists", pluginPath)
	}
	assert.Len(t, plugins.Data, 1)
}

func TestJetBrainsUnreadableRootIsLoggedAndSkipped(t *testing.T) {
	// Synthetic: two Linux users, one whose plugins root the scanning account
	// may not open, and one more with no JetBrains directories at all.
	var logged bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logged).Level(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = previous })

	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/home/tester/.local/share/JetBrains/IdeaIC2025.2/yaml/META-INF/plugin.xml", []byte(jetbrainsDescriptor("org.jetbrains.plugins.yaml")))
	writeMemFSFile(t, mem, "/home/closed/.local/share/JetBrains/IdeaIC2025.2/secret/META-INF/plugin.xml", []byte(jetbrainsDescriptor("com.example.secret")))
	require.NoError(t, mem.MkdirAll("/home/empty", 0o755))
	denied := &jetbrainsDeniedFs{Fs: mem, denied: "/home/closed/.local/share/JetBrains"}

	dirs := jetbrainsPluginDirs(&afero.Afero{Fs: denied}, "linux", []targetUser{
		{name: "closed", home: "/home/closed", uid: 1001},
		{name: "tester", home: "/home/tester", uid: 1000},
		{name: "empty", home: "/home/empty", uid: 1002},
	})

	require.Len(t, dirs, 1, "the readable user's plugins are still listed")
	assert.Equal(t, "/home/tester/.local/share/JetBrains/IdeaIC2025.2", dirs[0].path)

	out := logged.String()
	assert.Contains(t, out, `"path":"/home/closed/.local/share/JetBrains"`)
	assert.Contains(t, out, "permission denied")
	assert.Contains(t, out, `"level":"debug"`)
	assert.NotContains(t, out, "/home/empty", "a missing root is the normal state and is not logged")
}
