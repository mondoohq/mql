// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func zipFile(t *testing.T, files map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "release.zip")
	f, err := os.Create(path)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	return path
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A long-running service runs from the bin path once it has updated itself, so
// its next update replaces the file it is executing. Linux refuses to open a
// running executable for writing (ETXTBSY); replacing the directory entry works.
func TestExtractReplacesARunningBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows swaps the running binary aside, see swapBinaryInPlace")
	}
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	dest := t.TempDir()
	content, err := os.ReadFile(sleepPath)
	require.NoError(t, err)
	running := filepath.Join(dest, "sleep")
	require.NoError(t, os.WriteFile(running, content, 0o755))

	cmd := exec.Command(running, "30")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	name, err := extractTarGz(bytes.NewReader(tarGz(t, map[string][]byte{"sleep": []byte("new")})), dest, "sleep")
	require.NoError(t, err)
	assert.Equal(t, "sleep", name)

	got, err := os.ReadFile(running)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	assert.Equal(t, []string{"sleep"}, dirNames(t, dest), "no temporary file is left behind")
}

type failingReader struct{ data io.Reader }

func (r failingReader) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if err == io.EOF {
		return n, errors.New("disk or stream failed")
	}
	return n, err
}

// An update that dies half way must leave the installed binary as it was: a
// truncated one would be what the next start tries to run.
func TestExtractFailureKeepsTheInstalledBinary(t *testing.T) {
	dest := t.TempDir()
	installed := filepath.Join(dest, "mql")
	require.NoError(t, os.WriteFile(installed, []byte("old"), 0o755))

	err := writeExtracted(installed, failingReader{data: bytes.NewReader([]byte("half of the new"))})
	require.Error(t, err)

	got, err := os.ReadFile(installed)
	require.NoError(t, err)
	assert.Equal(t, "old", string(got))
	assert.Equal(t, []string{"mql"}, dirNames(t, dest), "no temporary file is left behind")
}

func TestExtractZipReplacesTheInstalledBinary(t *testing.T) {
	dest := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dest, "mql.exe"), []byte("old"), 0o755))

	name, err := extractZip(nil, dest, zipFile(t, map[string][]byte{"mql.exe": []byte("new"), "README.md": []byte("x")}), "mql")
	require.NoError(t, err)
	assert.Equal(t, "mql.exe", name)

	got, err := os.ReadFile(filepath.Join(dest, "mql.exe"))
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	assert.Equal(t, []string{"mql.exe"}, dirNames(t, dest))
}
