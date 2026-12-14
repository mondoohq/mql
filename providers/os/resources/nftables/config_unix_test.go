// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package nftables

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
)

// Synthetic: real FIFOs on the OS filesystem. Opening a FIFO blocks until a
// writer appears, so without the mode check before the open these loads
// never return.
func TestLoadRealFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.nft")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "glob"), 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "glob", "a.nft"), 0o644))

	cases := map[string]struct {
		entry, content, want string
	}{
		"entry file":    {fifo, "", "not a regular file"},
		"plain include": {filepath.Join(dir, "main.nft"), "include \"" + fifo + "\"\n", "is not a regular file"},
		"glob include":  {filepath.Join(dir, "glob.nft"), "include \"" + filepath.Join(dir, "glob", "*.nft") + "\"\n", "is not a regular file"},
		"relative glob": {filepath.Join(dir, "rel.nft"), "include \"glob/*.nft\"\n", "is not a regular file"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.content != "" {
				require.NoError(t, os.WriteFile(tc.entry, []byte(tc.content), 0o644))
			}
			done := make(chan error, 1)
			go func() {
				_, err := Load(afero.NewOsFs(), tc.entry, Options{IncludePaths: []string{dir}})
				done <- err
			}()
			select {
			case err := <-done:
				require.ErrorContains(t, err, tc.want)
			case <-time.After(5 * time.Second):
				t.Fatal("Load blocked on a FIFO")
			}
		})
	}
}
