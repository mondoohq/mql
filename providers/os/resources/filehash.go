// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// maxFileHashSize bounds the file that sha256, sha1 and md5 read. It is far
// above maxFileContentSize because hashing streams the file and keeps none of
// it in memory; the bound is on the time a read takes over a slow connection.
const maxFileHashSize int64 = 1 << 30

// fileHashes are the lower-case hex digests of one file's content.
type fileHashes struct {
	sha256 string
	sha1   string
	md5    string
}

// hashFile computes all three digests of a regular file in one read,
// following symbolic links. Like readBoundedRegularFile, it rejects a special
// file before opening it, so a FIFO or device cannot block the scan, and it
// stops reading past limit, so a file that grows while it is read is an
// error rather than a hash of a prefix.
func hashFile(fs afero.Fs, path string, limit int64) (fileHashes, error) {
	stat, err := fs.Stat(path)
	if err != nil {
		return fileHashes{}, classifyFsError(err)
	}
	if err := checkFileHashBounds(path, stat, limit); err != nil {
		return fileHashes{}, err
	}
	f, err := fs.Open(path)
	if err != nil {
		return fileHashes{}, classifyFsError(err)
	}
	defer f.Close()
	stat, err = f.Stat()
	if err != nil {
		return fileHashes{}, classifyFsError(err)
	}
	if err := checkFileHashBounds(path, stat, limit); err != nil {
		return fileHashes{}, err
	}

	h256, h1, h5 := sha256.New(), sha1.New(), md5.New()
	n, err := io.Copy(io.MultiWriter(h256, h1, h5), io.LimitReader(f, limit+1))
	if err != nil {
		return fileHashes{}, classifyFsError(err)
	}
	if n > limit {
		return fileHashes{}, fmt.Errorf("cannot hash file %q: it exceeds the %d byte limit", path, limit)
	}
	return fileHashes{
		sha256: hex.EncodeToString(h256.Sum(nil)),
		sha1:   hex.EncodeToString(h1.Sum(nil)),
		md5:    hex.EncodeToString(h5.Sum(nil)),
	}, nil
}

func checkFileHashBounds(path string, stat os.FileInfo, limit int64) error {
	if !isRegularTarget(stat) {
		return fmt.Errorf("cannot hash file %q: only a regular file has a hash (mode %s)", path, stat.Mode())
	}
	if stat.Size() > limit {
		return fmt.Errorf("cannot hash file %q: it exceeds the %d byte limit", path, limit)
	}
	return nil
}

// loadHashes reads the file once for sha256, sha1 and md5.
func (s *mqlFile) loadHashes(path string) (fileHashes, error) {
	s.hashLock.Lock()
	defer s.hashLock.Unlock()
	if !s.hashLoaded {
		conn := s.MqlRuntime.Connection.(shared.Connection)
		s.hashes, s.hashErr = hashFile(conn.FileSystem(), path, maxFileHashSize)
		s.hashLoaded = true
	}
	return s.hashes, s.hashErr
}

// fileHash returns the digest pick selects, and sets field to null when the
// path does not exist.
func (s *mqlFile) fileHash(path string, exists bool, field *plugin.TValue[string], pick func(fileHashes) string) (string, error) {
	if !exists {
		*field = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
		return "", nil
	}
	h, err := s.loadHashes(path)
	if err != nil {
		return "", err
	}
	return pick(h), nil
}

func (s *mqlFile) sha256(path string, exists bool) (string, error) {
	return s.fileHash(path, exists, &s.Sha256, func(h fileHashes) string { return h.sha256 })
}

func (s *mqlFile) sha1(path string, exists bool) (string, error) {
	return s.fileHash(path, exists, &s.Sha1, func(h fileHashes) string { return h.sha1 })
}

func (s *mqlFile) md5(path string, exists bool) (string, error) {
	return s.fileHash(path, exists, &s.Md5, func(h fileHashes) string { return h.md5 })
}
