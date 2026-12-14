// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javasecurity

import (
	"archive/tar"
	"io/fs"

	"github.com/pkg/sftp"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// fileOwner returns the uid that owns the file, when the file system reports
// one: a remote connection's shared.FileInfo, a container image's tar header,
// an SFTP stat, or the local stat. A shared.FileInfo with a uid of -1 reports
// no owner: an open file of a running container describes itself with the
// Docker archive API's stat, which has none.
func fileOwner(fi fs.FileInfo) (int64, bool) {
	switch s := fi.Sys().(type) {
	case *shared.FileInfo:
		return s.Uid, s.Uid >= 0
	case *tar.Header:
		return int64(s.Uid), true
	case *sftp.FileStat:
		return int64(s.UID), true
	}
	return localOwner(fi)
}
