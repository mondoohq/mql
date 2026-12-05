// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAntigravityCLIConfigDir(t *testing.T) {
	// Measured: agy 1.4.7 references ~/.gemini/config beside the IDE's
	// ~/.gemini/antigravity.
	assert.Equal(t, filepath.Join("/home/alice", ".gemini", "config"),
		antigravityCLIConfigDir(filepath.Join("/home/alice", defaultAntigravityConfigDir)))
	// Synthetic: a custom configPath names no CLI directory.
	assert.Equal(t, "", antigravityCLIConfigDir("/opt/antigravity"))
	assert.Equal(t, "", antigravityCLIConfigDir("/home/alice/.config/antigravity"))
	assert.Equal(t, "", antigravityCLIConfigDir(""))
}

// skillsTestRuntime is a target on the OS family ("linux" or "darwin") with
// one user per home and an in-memory filesystem.
func skillsTestRuntime(t *testing.T, family string, homes ...string) (*plugin.Runtime, afero.Fs) {
	t.Helper()
	platforms := map[string]*inventory.Platform{
		"linux":  {Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}},
		"darwin": {Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
	}
	mem := afero.NewMemMapFs()
	runtime := memFSRuntimeOn(t, mem, platforms[family])
	users := make([]*mqlUser, 0, len(homes))
	for i, home := range homes {
		users = append(users, &mqlUser{
			MqlRuntime: runtime,
			Name:       plugin.TValue[string]{Data: path.Base(home), State: plugin.StateIsSet},
			Home:       plugin.TValue[string]{Data: home, State: plugin.StateIsSet},
			Uid:        plugin.TValue[int64]{Data: int64(1000 + i), State: plugin.StateIsSet},
		})
	}
	seedUsersCache(t, runtime, users...)
	return runtime, mem
}

// writeSkills writes a SKILL.md into each directory and returns their paths.
func writeSkills(t *testing.T, mem afero.Fs, dirs ...string) []string {
	t.Helper()
	var paths []string
	for _, dir := range dirs {
		p := path.Join(dir, "SKILL.md")
		writeMemFSFile(t, mem, p, []byte("---\nname: "+path.Base(dir)+"\ndescription: test\n---\nbody\n"))
		paths = append(paths, p)
	}
	return paths
}

// skillSources returns the source paths of the skill resources in res.
func skillSources(t *testing.T, res []any) []string {
	t.Helper()
	var sources []string
	for _, r := range res {
		id := r.(plugin.Resource).MqlID()
		_, source, ok := strings.Cut(id, "/")
		require.True(t, ok, id)
		sources = append(sources, source)
	}
	return sources
}

func configPathValue(p string) plugin.TValue[string] {
	return plugin.TValue[string]{Data: p, State: plugin.StateIsSet}
}

func TestClineSkills(t *testing.T) {
	// Synthetic: Cline v4.1.28 reads ~/.cline/skills and ~/.agents/skills on
	// every OS (resolveSkillsConfigSearchPaths,
	// sdk/packages/shared/src/storage/paths.ts:511-522).
	for family, home := range map[string]string{"linux": "/home/alice", "darwin": "/Users/alice"} {
		t.Run(family, func(t *testing.T) {
			runtime, mem := skillsTestRuntime(t, family, home)
			want := writeSkills(t, mem, home+"/.cline/skills/own", home+"/.agents/skills/shared")
			r := &mqlCline{MqlRuntime: runtime, ConfigPath: configPathValue(home + "/.cline")}
			res, err := r.skills()
			require.NoError(t, err)
			assert.ElementsMatch(t, want, skillSources(t, res))
		})
	}

	t.Run("windows", func(t *testing.T) {
		runtime, _ := vscodeProfileRuntime(t, map[string]string{"S-1-5-21-1-2-3-1001": `C:\Users\alice`})
		dirs, err := resolvePerUserDirList(runtime, `C:\Users\alice\.cline`, defaultClineConfigDir, clineSkillsDirs, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{`C:\Users\alice\.cline\skills`, `C:\Users\alice\.agents\skills`}, dirs)
	})

	t.Run("custom configPath", func(t *testing.T) {
		// Synthetic: CLINE_DIR replaces ~/.cline, so its skills dir is read.
		runtime, mem := skillsTestRuntime(t, "linux", "/home/alice")
		want := writeSkills(t, mem, "/opt/cline/skills/custom")
		writeSkills(t, mem, "/home/alice/.cline/skills/default")
		r := &mqlCline{MqlRuntime: runtime, ConfigPath: configPathValue("/opt/cline")}
		res, err := r.skills()
		require.NoError(t, err)
		assert.Equal(t, want, skillSources(t, res))
	})
}

func TestOpencodeSkills(t *testing.T) {
	// Synthetic: OpenCode v2.4.4 roots its global config at
	// $XDG_CONFIG_HOME/opencode, else ~/.config/opencode, on every OS
	// (packages/util/src/global-roots.ts:7,15), and reads skill/ and skills/
	// under it (packages/core/src/config/plugin/skill.ts:124-126).
	for family, home := range map[string]string{"linux": "/home/alice", "darwin": "/Users/alice"} {
		t.Run(family, func(t *testing.T) {
			runtime, mem := skillsTestRuntime(t, family, home)
			want := writeSkills(t, mem, home+"/.config/opencode/skills/plural", home+"/.config/opencode/skill/singular")
			r := &mqlOpencode{MqlRuntime: runtime, ConfigPath: configPathValue(home + "/.config/opencode")}
			res, err := r.skills()
			require.NoError(t, err)
			assert.ElementsMatch(t, want, skillSources(t, res))
		})
	}

	t.Run("windows", func(t *testing.T) {
		runtime, _ := vscodeProfileRuntime(t, map[string]string{"S-1-5-21-1-2-3-1001": `C:\Users\alice`})
		args, _, err := initOpencode(runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		configPath := args["configPath"].Value.(string)
		assert.Equal(t, `C:\Users\alice\.config\opencode`, configPath)
		dirs, err := resolvePerUserDirList(runtime, configPath, defaultOpenCodeConfigDir,
			[]string{".config/opencode/skills", ".config/opencode/skill"}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{`C:\Users\alice\.config\opencode\skills`, `C:\Users\alice\.config\opencode\skill`}, dirs)
	})
}

func TestKilocodeSkills(t *testing.T) {
	// Synthetic: Kilo Code v7.8.43 reads {skill,skills}/**/SKILL.md under
	// ~/.config/kilo, ~/.kilocode and ~/.kilo
	// (packages/opencode/src/config/paths.ts:23-41,
	// packages/opencode/src/skill/index.ts:33,265) and skills/ under
	// ~/.agents (skill/index.ts:28,227-234).
	for family, home := range map[string]string{"linux": "/home/alice", "darwin": "/Users/alice"} {
		t.Run(family, func(t *testing.T) {
			runtime, mem := skillsTestRuntime(t, family, home)
			want := writeSkills(t, mem,
				home+"/.kilocode/skills/legacy",
				home+"/.kilo/skills/current",
				home+"/.kilo/skill/singular",
				home+"/.config/kilo/skills/xdg",
				home+"/.agents/skills/shared",
			)
			r := &mqlKilocode{MqlRuntime: runtime, ConfigPath: configPathValue(home + "/.kilocode")}
			res, err := r.skills()
			require.NoError(t, err)
			assert.ElementsMatch(t, want, skillSources(t, res))
		})
	}

	t.Run("windows", func(t *testing.T) {
		runtime, _ := vscodeProfileRuntime(t, map[string]string{"S-1-5-21-1-2-3-1001": `C:\Users\alice`})
		dirs, err := resolvePerUserDirList(runtime, `C:\Users\alice\.kilocode`, defaultKiloCodeConfigDir, kilocodeSkillsDirs, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{
			`C:\Users\alice\.kilocode\skills`, `C:\Users\alice\.kilocode\skill`,
			`C:\Users\alice\.kilo\skills`, `C:\Users\alice\.kilo\skill`,
			`C:\Users\alice\.config\kilo\skills`, `C:\Users\alice\.config\kilo\skill`,
			`C:\Users\alice\.agents\skills`,
		}, dirs)
	})
}

func TestAntigravitySkills(t *testing.T) {
	// Synthetic: https://antigravity.google/docs/skills lists
	// ~/.gemini/config/skills (app, CLI, IDE), the legacy
	// ~/.gemini/antigravity/skills (IDE), and ~/.gemini/antigravity-cli/skills
	// and ~/.gemini/skills (CLI only).
	for family, home := range map[string]string{"linux": "/home/alice", "darwin": "/Users/alice"} {
		t.Run(family, func(t *testing.T) {
			runtime, mem := skillsTestRuntime(t, family, home)
			want := writeSkills(t, mem,
				home+"/.gemini/antigravity/skills/ide",
				home+"/.gemini/config/skills/global",
				home+"/.gemini/antigravity-cli/skills/cli",
				home+"/.gemini/skills/gemini",
			)
			r := &mqlAntigravity{MqlRuntime: runtime, ConfigPath: configPathValue(home + "/.gemini/antigravity")}
			res, err := r.skills()
			require.NoError(t, err)
			assert.ElementsMatch(t, want, skillSources(t, res))
		})
	}

	t.Run("windows", func(t *testing.T) {
		runtime, _ := vscodeProfileRuntime(t, map[string]string{"S-1-5-21-1-2-3-1001": `C:\Users\alice`})
		dirs, err := resolvePerUserDirList(runtime, `C:\Users\alice\.gemini\antigravity`, defaultAntigravityConfigDir, antigravitySkillsDirs, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{
			`C:\Users\alice\.gemini\antigravity\skills`,
			`C:\Users\alice\.gemini\config\skills`,
			`C:\Users\alice\.gemini\antigravity-cli\skills`,
			`C:\Users\alice\.gemini\skills`,
		}, dirs)
	})
}
