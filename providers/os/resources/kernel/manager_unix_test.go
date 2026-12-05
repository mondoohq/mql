// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package kernel

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// procSysDumpCommand runs the same with and without find. BCI and UBI micro
// images ship no find; there it lists /proc/sys with a shell walk, so the
// read stays one command instead of a docker API round trip per parameter.
func TestProcSysDumpCommandWithoutFind(t *testing.T) {
	// Synthetic: a /proc/sys layout with a multi-line value and a write-only
	// knob (vm/drop_caches is 0200 on every kernel).
	root := t.TempDir()
	files := map[string]struct {
		content string
		mode    os.FileMode
	}{
		"kernel/randomize_va_space":    {"2\n", 0o644},
		"net/ipv4/conf/all/forwarding": {"0\n", 0o644},
		"dev/cdrom/info":               {"CD-ROM information\n\ndrive name:\n", 0o444},
	}
	// Outside procfs root can read a 0200 file, so only another user sees
	// it as write-only.
	if os.Geteuid() != 0 {
		files["vm/drop_caches"] = struct {
			content string
			mode    os.FileMode
		}{"", 0o200}
	}
	for name, file := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(file.content), file.mode))
	}
	script := strings.Replace(procSysDumpCommand, "cd /proc/sys", "cd "+root, 1)
	require.NotEqual(t, procSysDumpCommand, script)

	want := map[string]string{
		"kernel.randomize_va_space":    "2",
		"net.ipv4.conf.all.forwarding": "0",
		"dev.cdrom.info":               "CD-ROM information\n\ndrive name:",
	}
	for _, tools := range [][]string{{"cat", "ls"}, {"cat", "ls", "find"}} {
		t.Run(strings.Join(tools, ","), func(t *testing.T) {
			bin := t.TempDir()
			for _, tool := range tools {
				p, err := exec.LookPath(tool)
				require.NoError(t, err)
				require.NoError(t, os.Symlink(p, filepath.Join(bin, tool)))
			}
			sh, err := exec.LookPath("sh")
			require.NoError(t, err)
			require.NoError(t, os.Symlink(sh, filepath.Join(bin, "sh")))
			var out bytes.Buffer
			cmd := exec.Command(sh, "-c", script)
			cmd.Env = []string{"PATH=" + bin}
			cmd.Stdout = &out
			require.NoError(t, cmd.Run())

			params, denied, err := parseProcSysDump(&out)
			require.NoError(t, err)
			assert.Equal(t, want, params)
			assert.Empty(t, denied)
		})
	}
}
