// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// openai.codex.package.version on a Linux host where Codex sits in the user's
// own directory, so no binary is run and the version comes from files.
func TestCodexPackageVersionFromUserFiles(t *testing.T) {
	session := func(version string) string {
		return `{"type":"session_meta","payload":{"cwd":"/home/dev/src","cli_version":"` + version + `"}}` + "\n"
	}
	sessions := map[string]string{
		"/home/dev/.codex/sessions/2026/09/30/rollout-2026-09-30T23-00-00-a.jsonl": session("0.150.0"),
		"/home/dev/.codex/sessions/2026/10/02/rollout-2026-10-02T08-00-00-b.jsonl": session("0.160.0"),
		"/home/dev/.codex/sessions/2026/10/02/rollout-2026-10-02T09-00-00-c.jsonl": session("0.161.0"),
		// newest file without a version: the one before it answers
		"/home/dev/.codex/sessions/2026/10/03/rollout-2026-10-03T09-00-00-d.jsonl": `{"type":"session_meta","payload":{"cwd":"/x"}}` + "\n",
	}
	npmAt := func(path string) map[string]string {
		return map[string]string{path + "/package.json": `{"name":"@openai/codex","version":"0.170.0"}`}
	}

	tests := []struct {
		name    string
		install map[string]string
		want    string
	}{
		{"newest session", nil, "0.161.0"},
		{"standalone install wins over the session", map[string]string{
			"/home/dev/.codex/packages/standalone/current/codex-package.json": `{"version":"0.170.0"}`,
		}, "0.170.0"},
		{"user npm prefix", npmAt("/home/dev/.npm-packages/lib/node_modules/@openai/codex"), "0.170.0"},
		{"root local prefix", npmAt("/root/.local/lib/node_modules/@openai/codex"), "0.170.0"},
		{"volta", npmAt("/home/dev/.volta/tools/image/packages/@openai/codex/lib/node_modules/@openai/codex"), "0.170.0"},
		{"fnm", npmAt("/home/dev/.local/share/fnm/node-versions/v22.1.0/installation/lib/node_modules/@openai/codex"), "0.170.0"},
		{"mise", npmAt("/home/dev/.local/share/mise/installs/node/22.1.0/lib/node_modules/@openai/codex"), "0.170.0"},
		{"asdf", npmAt("/home/dev/.asdf/installs/nodejs/22.1.0/lib/node_modules/@openai/codex"), "0.170.0"},
		{"pnpm", npmAt("/home/dev/.local/share/pnpm/global/5/node_modules/@openai/codex"), "0.170.0"},
		{"bun", npmAt("/home/dev/.bun/install/global/node_modules/@openai/codex"), "0.170.0"},
		{"homebrew on linux", npmAt("/home/linuxbrew/.linuxbrew/lib/node_modules/@openai/codex"), "0.170.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// the by-name package lookup needs a package database
			files := map[string]string{"/var/lib/dpkg/status": ""}
			for p, c := range sessions {
				files[p] = c
			}
			for p, c := range tt.install {
				files[p] = c
			}
			res, err := NewResource(newAIToolsTestRuntime(t, files), "openai.codex", map[string]*llx.RawData{
				"configPath": llx.StringData("/home/dev/.codex"),
			})
			require.NoError(t, err)
			pkg, err := res.(*mqlOpenaiCodex).compute_package()
			require.NoError(t, err)
			assert.Equal(t, tt.want, pkg.Version.Data)
		})
	}
}
