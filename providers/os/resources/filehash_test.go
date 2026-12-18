// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The expected digests are the published test vectors, not output of this
// code: "abc" from FIPS 180-2 (SHA-256, SHA-1) and RFC 1321 (MD5), and the
// empty input from the same documents.
var (
	abcHashes = fileHashes{
		sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		sha1:   "a9993e364706816aba3e25717850c26c9cd0d89d",
		md5:    "900150983cd24fb0d6963f7d28e17f72",
	}
	emptyHashes = fileHashes{
		sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		sha1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		md5:    "d41d8cd98f00b204e9800998ecf8427e",
	}
)

// Synthetic: the published vectors, links, special files and the size limit;
// no target showed anything here that a temporary directory does not.
func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "abc"), []byte("abc"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "dir"), 0o755))
	require.NoError(t, os.Symlink("abc", filepath.Join(dir, "link")))
	fs := afero.NewBasePathFs(afero.NewOsFs(), dir)

	h, err := hashFile(fs, "/abc", maxFileHashSize)
	require.NoError(t, err)
	assert.Equal(t, abcHashes, h)

	h, err = hashFile(fs, "/empty", maxFileHashSize)
	require.NoError(t, err)
	assert.Equal(t, emptyHashes, h)

	h, err = hashFile(fs, "/link", maxFileHashSize)
	require.NoError(t, err)
	assert.Equal(t, abcHashes, h, "a link is hashed as its target")

	_, err = hashFile(fs, "/dir", maxFileHashSize)
	assert.ErrorContains(t, err, "only a regular file has a hash")

	h, err = hashFile(fs, "/abc", 3)
	require.NoError(t, err, "a file at the limit")
	assert.Equal(t, abcHashes, h)
	_, err = hashFile(fs, "/abc", 2)
	assert.ErrorContains(t, err, "exceeds the 2 byte limit")

	_, err = hashFile(fs, "/missing", maxFileHashSize)
	assert.True(t, isAbsentPath(err))

	denied := &denyFs{Fs: fs, deny: "/abc"}
	_, err = hashFile(denied, "/abc", maxFileHashSize)
	assert.ErrorIs(t, err, llx.ErrForbidden)

	// mkfifo is missing on Windows. Opening a FIFO without a writer blocks
	// forever, so this returns only if the FIFO is refused before Open.
	if exec.Command("mkfifo", filepath.Join(dir, "fifo")).Run() == nil {
		_, err = hashFile(fs, "/fifo", maxFileHashSize)
		assert.ErrorContains(t, err, "only a regular file has a hash")
	}
}

// A file that grows past the limit between the stat and the read is an
// error, not the hash of its first bytes.
func TestHashFileStopsAtLimit(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/config", []byte("abcdef"), 0o644))
	fs := &boundedReadFS{Fs: mem, path: "/config", mode: 0o644, size: 3}
	_, err := hashFile(fs, "/config", 3)
	assert.ErrorContains(t, err, "exceeds the 3 byte limit")
}

// Synthetic: the fields through the resource, present and absent.
func TestFileHashFields(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "abc"), []byte("abc"), 0o644))
	rt := memFSRuntime(t, afero.NewBasePathFs(afero.NewOsFs(), dir))

	f, err := newFile(rt, "/abc")
	require.NoError(t, err)
	sha256 := f.GetSha256()
	require.NoError(t, sha256.Error)
	assert.Equal(t, abcHashes.sha256, sha256.Data)
	assert.Equal(t, abcHashes.sha1, f.GetSha1().Data)
	assert.Equal(t, abcHashes.md5, f.GetMd5().Data)

	missing, err := newFile(rt, "/missing")
	require.NoError(t, err)
	for _, v := range []struct {
		name string
		null bool
		err  error
	}{
		{"sha256", missing.GetSha256().IsNull(), missing.GetSha256().Error},
		{"sha1", missing.GetSha1().IsNull(), missing.GetSha1().Error},
		{"md5", missing.GetMd5().IsNull(), missing.GetMd5().Error},
	} {
		assert.NoError(t, v.err, v.name)
		assert.True(t, v.null, "%s of a missing file is null", v.name)
	}
}
