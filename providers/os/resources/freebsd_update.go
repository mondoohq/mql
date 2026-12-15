// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	freebsdUpdateConfPath       = "/etc/freebsd-update.conf"
	freebsdUpdateDefaultWorkDir = "/var/db/freebsd-update"
)

type mqlFreebsdUpdateInternal struct {
	confLock    sync.Mutex
	confFetched bool
	confExists  bool
	confWorkDir string
}

func (u *mqlFreebsdUpdate) id() (string, error) {
	return "freebsd.update", nil
}

// parseFreebsdUpdateWorkDir returns the WorkDir that a freebsd-update.conf
// sets, or "" when it sets none. freebsd-update strips comments from "#" to
// the end of the line, matches option names case-sensitively and refuses a
// second WorkDir line, so the first one is the one that counts.
func parseFreebsdUpdateWorkDir(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "WorkDir" {
			return fields[1]
		}
	}
	return ""
}

// freebsdUpdateInstallLink is the name of the link that `freebsd-update fetch`
// leaves in the work directory for an update of the base system at basedir.
// freebsd-update names it after `echo ${BASEDIR} | sha256 -q`, so the hash
// covers the trailing newline that echo adds.
func freebsdUpdateInstallLink(basedir string) string {
	sum := sha256.Sum256([]byte(basedir + "\n"))
	return hex.EncodeToString(sum[:]) + "-install"
}

// fetchConf reads /etc/freebsd-update.conf once and caches the work directory.
func (u *mqlFreebsdUpdate) fetchConf() error {
	if u.confFetched {
		return nil
	}
	u.confLock.Lock()
	defer u.confLock.Unlock()
	if u.confFetched {
		return nil
	}

	res, err := NewResource(u.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(freebsdUpdateConfPath),
	})
	if err != nil {
		return err
	}
	f := res.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		return exists.Error
	}
	if exists.Data {
		content := f.GetContent()
		if content.Error != nil {
			return content.Error
		}
		u.confExists = true
		u.confWorkDir = parseFreebsdUpdateWorkDir(content.Data)
		if u.confWorkDir == "" {
			u.confWorkDir = freebsdUpdateDefaultWorkDir
		}
	}
	u.confFetched = true
	return nil
}

func (u *mqlFreebsdUpdate) workDir() (string, error) {
	if err := u.fetchConf(); err != nil {
		return "", err
	}
	if !u.confExists {
		u.WorkDir.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return u.confWorkDir, nil
}

func (u *mqlFreebsdUpdate) pendingInstall() (bool, error) {
	if err := u.fetchConf(); err != nil {
		return false, err
	}
	if !u.confExists {
		u.PendingInstall.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	conn := u.MqlRuntime.Connection.(shared.Connection)
	link := path.Join(u.confWorkDir, freebsdUpdateInstallLink("/"))
	// freebsd-update tests the link with -L. Without lstat the link is
	// followed to its install.* directory, so there its existence decides.
	var isLink bool
	var err error
	if l, ok := conn.FileSystem().(afero.Lstater); ok {
		var info os.FileInfo
		if info, _, err = l.LstatIfPossible(link); err == nil {
			isLink = info.Mode()&os.ModeSymlink != 0
		}
	} else if _, err = conn.FileSystem().Stat(link); err == nil {
		isLink = true
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, os.ErrPermission) {
			// the work directory is mode 0700 root
			return false, llx.Forbidden(fmt.Errorf("cannot read the freebsd-update work directory %s: %w", u.confWorkDir, err))
		}
		return false, err
	}
	return isLink, nil
}
