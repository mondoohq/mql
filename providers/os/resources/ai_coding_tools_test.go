// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestIsRealUserHome(t *testing.T) {
	tests := []struct {
		home string
		want bool
	}{
		{"/home/alice", true},
		{"/Users/bob", true},
		{"/root", true},
		{"/usr/home/carol", true}, // FreeBSD
		{`C:\Users\dave`, true},
		{"", false},
		{"/var/lib/nobody", false},  // system
		{"/Users/Shared", false},    // shared profile
		{`C:\Users\Public`, false},  // shared profile
		{`C:\Users\Default`, false}, // system profile
		{"/nonexistent/prefix", false},
	}
	for _, tt := range tests {
		assert.Equalf(t, tt.want, isRealUserHome(tt.home), "isRealUserHome(%q)", tt.home)
	}
}

// denyFs wraps an afero.Fs and returns a permission error for any path under
// deny, simulating an unprivileged scan of another user's home.
type denyFs struct {
	afero.Fs
	deny string
}

func (d *denyFs) permErr(op, name string) error {
	return &os.PathError{Op: op, Path: name, Err: os.ErrPermission}
}

func (d *denyFs) Open(name string) (afero.File, error) {
	if strings.HasPrefix(name, d.deny) {
		return nil, d.permErr("open", name)
	}
	return d.Fs.Open(name)
}

func (d *denyFs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	if strings.HasPrefix(name, d.deny) {
		return nil, d.permErr("open", name)
	}
	return d.Fs.OpenFile(name, flag, perm)
}

func (d *denyFs) Stat(name string) (os.FileInfo, error) {
	if strings.HasPrefix(name, d.deny) {
		return nil, d.permErr("stat", name)
	}
	return d.Fs.Stat(name)
}

func writeSkill(t *testing.T, fs afero.Fs, dir, name string) {
	t.Helper()
	require.NoError(t, fs.MkdirAll(dir+"/"+name, 0o755))
	content := "---\nname: " + name + "\ndescription: " + name + " skill.\n---\n# " + name + "\n"
	require.NoError(t, afero.WriteFile(fs, dir+"/"+name+"/SKILL.md", []byte(content), 0o644))
}

func TestCollectSkillFilesSkipsUnreadableDir(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeSkill(t, mem, "/home/alice/.cursor/skills", "readable")
	writeSkill(t, mem, "/home/bob/.cursor/skills", "hidden")

	// bob's home is unreadable (permission denied), alice's is fine.
	afs := &afero.Afero{Fs: &denyFs{Fs: mem, deny: "/home/bob"}}

	skills := collectSkillFiles(afs, []string{
		"/home/alice/.cursor/skills",
		"/home/bob/.cursor/skills",
		"/home/carol/.cursor/skills", // missing entirely
	})

	require.Len(t, skills, 1, "should return only the readable user's skill")
	assert.Equal(t, "readable", skills[0].name)
	assert.Contains(t, skills[0].source, "/home/alice/")
}

func TestCollectSkillFilesDedupsSourcePaths(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeSkill(t, mem, "/home/alice/.cursor/skills", "foo")
	afs := &afero.Afero{Fs: mem}

	// same dir passed twice (e.g. default path == override path) yields one skill
	skills := collectSkillFiles(afs, []string{
		"/home/alice/.cursor/skills",
		"/home/alice/.cursor/skills",
	})
	require.Len(t, skills, 1)
}

// writeGitCheckout writes a minimal .git directory with an origin remote and
// a HEAD ref pointing at sha via a loose ref file.
func writeGitCheckout(t *testing.T, fs afero.Fs, root, originURL, sha string) {
	t.Helper()
	gitDir := root + "/.git"
	require.NoError(t, fs.MkdirAll(gitDir+"/refs/heads", 0o755))
	config := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = " + originURL + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	require.NoError(t, afero.WriteFile(fs, gitDir+"/config", []byte(config), 0o644))
	require.NoError(t, afero.WriteFile(fs, gitDir+"/HEAD", []byte("ref: refs/heads/main\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, gitDir+"/refs/heads/main", []byte(sha+"\n"), 0o644))
}

func TestSkillPURL(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"

	t.Run("github origin with loose ref", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "pkg:github/acme/skills@0123456789ab?skill=deploy",
			skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("https origin URL", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "https://github.com/acme/skills.git", sha)
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "pkg:github/acme/skills@0123456789ab?skill=deploy",
			skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("packed refs", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		require.NoError(t, mem.Remove("/repo/.git/refs/heads/main"))
		packed := "# pack-refs with: peeled fully-peeled sorted\n" +
			sha + " refs/heads/main\n" +
			"^deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
		require.NoError(t, afero.WriteFile(mem, "/repo/.git/packed-refs", []byte(packed), 0o644))
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "pkg:github/acme/skills@0123456789ab?skill=deploy",
			skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("detached HEAD resolves", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		require.NoError(t, afero.WriteFile(mem, "/repo/.git/HEAD", []byte(sha+"\n"), 0o644))
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "pkg:github/acme/skills@0123456789ab?skill=deploy",
			skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("linked worktree", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		// main checkout holds the shared config and refs
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		// linked worktree: .git file pointing at the per-worktree git dir
		wtGitDir := "/repo/.git/worktrees/wt"
		require.NoError(t, mem.MkdirAll(wtGitDir, 0o755))
		require.NoError(t, afero.WriteFile(mem, "/wt/.git", []byte("gitdir: "+wtGitDir+"\n"), 0o644))
		require.NoError(t, afero.WriteFile(mem, wtGitDir+"/commondir", []byte("../..\n"), 0o644))
		require.NoError(t, afero.WriteFile(mem, wtGitDir+"/HEAD", []byte("ref: refs/heads/main\n"), 0o644))
		writeSkill(t, mem, "/wt/skills", "deploy")

		assert.Equal(t, "pkg:github/acme/skills@0123456789ab?skill=deploy",
			skillPURL(afs, "/wt/skills/deploy/SKILL.md"))
	})

	t.Run("no git checkout", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeSkill(t, mem, "/plain/skills", "deploy")

		assert.Equal(t, "", skillPURL(afs, "/plain/skills/deploy/SKILL.md"))
	})

	t.Run("non-github origin", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@gitlab.com:acme/skills.git", sha)
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "", skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("no origin remote", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		config := "[remote \"upstream\"]\n\turl = git@github.com:other/skills.git\n"
		require.NoError(t, afero.WriteFile(mem, "/repo/.git/config", []byte(config), 0o644))
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "", skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("unresolvable HEAD ref", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		require.NoError(t, mem.Remove("/repo/.git/refs/heads/main"))
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "", skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})

	t.Run("malformed sha in ref file", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		afs := &afero.Afero{Fs: mem}
		writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
		require.NoError(t, afero.WriteFile(mem, "/repo/.git/refs/heads/main", []byte("not-a-sha\n"), 0o644))
		writeSkill(t, mem, "/repo/skills", "deploy")

		assert.Equal(t, "", skillPURL(afs, "/repo/skills/deploy/SKILL.md"))
	})
}

// TestSkillPURLEncodesTheSkillDirectoryName pins that a skill directory name
// carrying purl syntax cannot break out of its qualifier.
//
// Regression test for https://github.com/mondoohq/mql/issues/10636 (4). The
// purl used to be assembled by string concatenation, so a directory named
// "a&b" produced "...?skill=a&b" -- two qualifiers, the second of them
// valueless -- and a directory with a "#" silently truncated the qualifier
// into a subpath.
func TestSkillPURLEncodesTheSkillDirectoryName(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"

	// Every one of these is a legal directory name on Linux and macOS and is
	// purl syntax at the same time.
	cases := []struct{ skillDir, want string }{
		{"a&b", "pkg:github/acme/skills@0123456789ab?skill=a%26b"},
		{"a?b", "pkg:github/acme/skills@0123456789ab?skill=a%3Fb"},
		{"a#b", "pkg:github/acme/skills@0123456789ab?skill=a%23b"},
		{"a=b", "pkg:github/acme/skills@0123456789ab?skill=a%3Db"},
		{"a%b", "pkg:github/acme/skills@0123456789ab?skill=a%25b"},
		{"deploy to prod", "pkg:github/acme/skills@0123456789ab?skill=deploy%20to%20prod"},
	}

	for _, tc := range cases {
		t.Run(tc.skillDir, func(t *testing.T) {
			mem := afero.NewMemMapFs()
			afs := &afero.Afero{Fs: mem}
			writeGitCheckout(t, mem, "/repo", "git@github.com:acme/skills.git", sha)
			writeSkill(t, mem, "/repo/skills", tc.skillDir)

			rendered := skillPURL(afs, "/repo/skills/"+tc.skillDir+"/SKILL.md")
			assert.Equal(t, tc.want, rendered)

			// ...and the encoding has to be the reversible one, not merely a
			// different set of bytes: what reads the purl back has to recover
			// the directory name the skill actually lives in.
			parsed, err := packageurl.FromString(rendered)
			require.NoError(t, err, "purl %q must parse", rendered)

			assert.Equal(t, "github", parsed.Type)
			assert.Equal(t, "acme", parsed.Namespace)
			assert.Equal(t, "skills", parsed.Name)
			assert.Equal(t, "0123456789ab", parsed.Version)
			assert.Len(t, parsed.Qualifiers, 1,
				"the directory name must stay inside one qualifier, got %q", rendered)
			assert.Equal(t, tc.skillDir, parsed.Qualifiers.Map()["skill"],
				"the directory name must survive the round trip intact")
		})
	}
}

func TestFileURIToPath(t *testing.T) {
	cases := []struct {
		uri  string
		want string
	}{
		{"file:///pub/go/src/go.mondoo.com/mql", "/pub/go/src/go.mondoo.com/mql"},
		{"file:///path/with%20space/repo", "/path/with space/repo"},
		{"file:///C:/Users/dev/repo", "C:/Users/dev/repo"},
		{"vscode-remote://ssh/pub/repo", ""},
		{"", ""},
		{"/not/a/uri", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, fileURIToPath(c.uri), "uri %q", c.uri)
	}
}

func TestVscodeUserDataDir(t *testing.T) {
	assert.Equal(t, "/home/x/.config/Cursor/User", vscodeUserDataDir("/home/x", "linux", "Cursor"))
	assert.Equal(t, "/Users/x/Library/Application Support/Windsurf/User", vscodeUserDataDir("/Users/x", "darwin", "Windsurf"))
	assert.Equal(t, "/home/x/.config/Cursor/User", vscodeUserDataDir("/home/x", "", "Cursor"))
}

func TestExtractZedPaths(t *testing.T) {
	// Simulate a bincode-ish blob: length prefixes (non-printable) between paths.
	blob := []byte{0x1a, 0x00, 0x00, 0x00}
	blob = append(blob, []byte("/pub/go/src/go.mondoo.com/mql")...)
	blob = append(blob, 0x00, 0x08)
	blob = append(blob, []byte("/home/dev/other-repo")...)
	blob = append(blob, 0x00)
	// A quoted JSON-style path and some noise that must be ignored.
	blob = append(blob, []byte(`"/quoted/path/repo"`)...)
	blob = append(blob, 0x00)
	blob = append(blob, []byte("SELECT * FROM workspaces")...)

	got := extractZedPaths(blob)
	assert.Contains(t, got, "/pub/go/src/go.mondoo.com/mql")
	assert.Contains(t, got, "/home/dev/other-repo")
	assert.Contains(t, got, "/quoted/path/repo")
	// the SQL run has no leading absolute path -> not extracted
	for _, p := range got {
		assert.NotContains(t, p, "SELECT")
	}
}

func TestZedCandidatePath(t *testing.T) {
	assert.Equal(t, "/a/b", zedCandidatePath("/a/b"))
	assert.Equal(t, "/a/b", zedCandidatePath(`"/a/b"`))
	assert.Equal(t, "C:/dev/repo", zedCandidatePath("C:/dev/repo"))
	assert.Equal(t, "", zedCandidatePath("no-path-here"))
	assert.Equal(t, "", zedCandidatePath("/"))
}

// An AI tool that has been installed but not configured can leave its JSON
// config file present and empty: Antigravity writes a zero-byte
// mcp_config.json. That is an empty config, and must read as no servers rather
// than as a parse error, which would score every check reading it as errored.
func TestUnmarshalJSONConfigEmptyFile(t *testing.T) {
	for name, data := range map[string]string{
		"empty":      "",
		"whitespace": " \n\t\n",
	} {
		t.Run(name, func(t *testing.T) {
			var config struct {
				McpServers map[string]mcpJSONServer `json:"mcpServers"`
			}
			require.NoError(t, unmarshalJSONConfig([]byte(data), &config))
			assert.Empty(t, config.McpServers)
		})
	}

	t.Run("valid", func(t *testing.T) {
		var config struct {
			McpServers map[string]mcpJSONServer `json:"mcpServers"`
		}
		require.NoError(t, unmarshalJSONConfig([]byte(`{"mcpServers":{"a":{"command":"x"}}}`), &config))
		assert.Len(t, config.McpServers, 1)
	})

	t.Run("malformed is still an error", func(t *testing.T) {
		var config struct {
			McpServers map[string]mcpJSONServer `json:"mcpServers"`
		}
		assert.Error(t, unmarshalJSONConfig([]byte(`{"mcpServers":`), &config))
	})
}

func TestReadJSONFileAferoEmptyFile(t *testing.T) {
	afs := testAfero()
	dir := t.TempDir()
	writeTestFile(t, dir, "settings.json", "")

	var settings geminiSettings
	require.NoError(t, readJSONFileAfero(afs, dir, "settings.json", &settings))
	assert.Empty(t, settings.Theme)
}

func TestResolvePerUserDirsCustomSkipsEnumeration(t *testing.T) {
	runtime, _ := vscodeProfileRuntime(t, nil)
	raw, err := CreateResource(runtime, "registrykey", map[string]*llx.RawData{"path": llx.StringData(windowsProfileListPath)})
	require.NoError(t, err)
	raw.(*mqlRegistrykey).Children.Error = errors.New("must not enumerate profiles for a custom override")
	dirs, err := resolvePerUserDirs(runtime, `C:\custom`, ".cursor", ".cursor/skills", `C:\custom\skills`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\custom\skills`}, dirs)
}

func TestResolvePerUserDirsWindowsDefaultIncludesEveryProfile(t *testing.T) {
	runtime, _ := vscodeProfileRuntime(t, map[string]string{
		"S-1-5-21-1-2-3-1001": `C:\Users\alice`, "S-1-5-21-4-5-6-1001": `C:\Users\domain.user`,
	})
	// Synthetic: a scan from a Linux or macOS host joins Windows profile paths
	// with backslashes, not the scanner's separator.
	dirs, err := resolvePerUserDirs(runtime, `C:\Users\alice\.cursor`, ".cursor", ".cursor/skills", `C:\Users\alice\.cursor\skills`)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{`C:\Users\alice\.cursor\skills`, `C:\Users\domain.user\.cursor\skills`}, dirs)

	// Synthetic: a configPath spelled with forward slashes still names the
	// default.
	dirs, err = resolvePerUserDirs(runtime, `C:\Users\alice/.cursor`, ".cursor", ".cursor/skills", "override")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{`C:\Users\alice\.cursor\skills`, `C:\Users\domain.user\.cursor\skills`}, dirs)
}

func TestTargetPathJoin(t *testing.T) {
	// Synthetic: the target's separator, whichever host runs the scan.
	assert.Equal(t, `C:\Users\alice\.cline\skills`, targetPathJoin("windows", `C:\Users\alice`, ".cline/skills"))
	assert.Equal(t, `C:\Users\alice\AppData\Roaming\Block\goose\config\skills`,
		targetPathJoin("windows", `C:\Users\alice\`, `AppData\Roaming\Block\goose\config`, "skills"))
	assert.Equal(t, `c:\users\alice\.kilo`, targetPathJoin("windows", `c:/users/alice/`, "./.kilo"))
	assert.Equal(t, `\\server\profiles\alice\.agents\skills`, targetPathJoin("windows", `\\server\profiles\alice`, ".agents/skills"))
	assert.Equal(t, `C:\Users\bob\.kilo`, targetPathJoin("windows", `C:\Users\alice`, `..\bob`, ".kilo"))
	assert.Equal(t, `C:\.kilo`, targetPathJoin("windows", `C:\`, "../../.kilo"))
	assert.Equal(t, "/home/alice/.cline/skills", targetPathJoin("linux", "/home/alice/", ".cline/skills"))
	assert.Equal(t, "/Users/alice/.config/goose/skills", targetPathJoin("darwin", "/Users/alice", ".config/goose", "skills"))
}

func TestChildPath(t *testing.T) {
	// Synthetic: a skill below a Windows skills directory keeps backslashes.
	assert.Equal(t, `C:\Users\alice\.cline\skills\review`, childPath(`C:\Users\alice\.cline\skills`, "review"))
	assert.Equal(t, `C:\Users\alice\.cline\skills\review\SKILL.md`, childPath(`C:\Users\alice\.cline\skills\review\`, "SKILL.md"))
	assert.Equal(t, `\\server\share\skills\review`, childPath(`\\server\share\skills`, "review"))
	assert.Equal(t, "/home/alice/.cline/skills/review", childPath("/home/alice/.cline/skills", "review"))
}

func TestReadJSONFileAferoRefusesUnsafeConfig(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/settings.json", []byte(`{"enabled":true}`), 0o644))
	for _, tc := range []struct {
		mode os.FileMode
		size int64
	}{
		{os.ModeNamedPipe, 0}, {0o644, maxConfigFileSize + 1},
	} {
		fs := &boundedReadFS{Fs: mem, path: "/settings.json", mode: tc.mode, size: tc.size}
		var config map[string]any
		err := readJSONFileAfero(&afero.Afero{Fs: fs}, "/", "settings.json", &config)
		require.Error(t, err)
		assert.Nil(t, config)
		assert.Zero(t, fs.opens)
	}
}

func TestParseGitRemotesRedactsCredentials(t *testing.T) {
	// Synthetic: a clone made with a token in the URL, which git stores in
	// .git/config verbatim.
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/repo/.git/config", []byte(`[remote "origin"]
	url = `+credURL("https", "x-access-token", "abc123", "github.com/org/repo.git")+`
	fetch = +refs/heads/*:refs/remotes/origin/*
[remote "upstream"]
	url = git@github.com:org/repo.git
`))
	remotes := parseGitRemotes(&afero.Afero{Fs: mockFS}, "/repo/.git/config")
	assert.Equal(t, credURL("https", "x-access-token", redactedValue, "github.com/org/repo.git"), remotes["origin"])
	assert.Equal(t, "git@github.com:org/repo.git", remotes["upstream"])
}

// Two users on one host configure the same tool with children that share a
// name. Each test resolves both users' instances in one runtime, as a query
// that covers both users does, and checks that every child reports its own
// user's values: a child id that ignores the parent's configPath makes the
// resource cache hand the first user's child to the second.

var aiTestUsers = []string{"ubuntu", "alice"}

func newAIToolsTestRuntime(t *testing.T, files map[string]string) *plugin.Runtime {
	t.Helper()
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}}
	for path, content := range files {
		data.Files[path] = &mock.MockFileData{Path: path, Content: content, StatData: mock.FileInfo{Mode: 0o644}}
		// register every parent directory so ReadDir and DirExists work
		for dir := path[:strings.LastIndex(path, "/")]; dir != ""; dir = dir[:strings.LastIndex(dir, "/")] {
			if _, ok := data.Files[dir]; !ok {
				data.Files[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}}
			}
		}
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix"}},
	}, mock.WithData(data))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// perUserFiles expands a file template for each test user; "{u}" is the user.
func perUserFiles(tmpl map[string]string) map[string]string {
	files := map[string]string{}
	for _, u := range aiTestUsers {
		for path, content := range tmpl {
			files[strings.ReplaceAll(path, "{u}", u)] = strings.ReplaceAll(content, "{u}", u)
		}
	}
	return files
}

// childValues resolves the tool for each user in one runtime and returns, per
// user, the value read from that user's child.
func childValues(t *testing.T, rt *plugin.Runtime, tool, configDir string, read func(parent plugin.Resource) (string, string, error)) map[string]string {
	t.Helper()
	got := map[string]string{}
	ids := map[string]string{}
	for _, u := range aiTestUsers {
		parent, err := NewResource(rt, tool, map[string]*llx.RawData{
			"configPath": llx.StringData("/home/" + u + "/" + configDir),
		})
		require.NoError(t, err)
		id, val, err := read(parent)
		require.NoError(t, err, u)
		got[u] = val
		ids[u] = id
	}
	assert.NotEqual(t, ids["ubuntu"], ids["alice"], "child ids of two users' %s must differ", tool)
	return got
}

func assertPerUser(t *testing.T, got map[string]string, format string) {
	t.Helper()
	for _, u := range aiTestUsers {
		assert.Equal(t, fmt.Sprintf(format, u), got[u], "value read for %s", u)
	}
}

// only returns the single element of a child list.
func only[T plugin.Resource](t *testing.T, list []any, err error) (T, error) {
	t.Helper()
	var zero T
	if err != nil {
		return zero, err
	}
	require.Len(t, list, 1)
	return list[0].(T), nil
}
