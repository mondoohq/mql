// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maskedFs answers for anything inside a directory the way a file system that
// runs stat through a shell does without search permission: it is absent.
type maskedFs struct {
	afero.Fs
	dir string
}

func (m maskedFs) Stat(name string) (os.FileInfo, error) {
	if strings.HasPrefix(name, m.dir+"/") {
		return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrNotExist}
	}
	return m.Fs.Stat(name)
}

// Measured: debian:12-slim container scanned as an unprivileged user,
// 2026-12-21. With /home/bob at mode 0700, stat of /home/bob succeeds, and
// stat of /home/bob/. and of every file in it fails.
func TestDeniedDirs(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/home/bob/.codex/auth.json", nil, 0o600))
	require.NoError(t, mem.MkdirAll("/home/alice/.codex", 0o755))

	private := DeniedDirs{Fs: maskedFs{mem, "/home/bob"}}
	assert.True(t, private.Hides("/home/bob", "/home/bob/.codex/auth.json"))
	assert.True(t, private.Hides("/home/bob", "/home/bob/.claude.json"))
	assert.False(t, private.Hides("/home/alice", "/home/alice/.codex/auth.json"))
	assert.False(t, private.Hides("/home/alice", "/home/alice/.gemini/x/y.json"))
	assert.False(t, private.Hides("/home/nobody", "/home/nobody/.codex/auth.json"), "a home that does not exist hides nothing")

	// Synthetic: only a directory inside the home is private
	inner := DeniedDirs{Fs: maskedFs{mem, "/home/bob/.codex"}}
	assert.True(t, inner.Hides("/home/bob", "/home/bob/.codex/auth.json"))
	assert.False(t, inner.Hides("/home/bob", "/home/bob/.claude.json"))
}
