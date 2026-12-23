// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"errors"
	iofs "io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	rawsftp "github.com/pkg/sftp"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// A path on a command line is chosen by the user the process runs as, and the
// scan may be a more privileged user. So a path is only used when that user
// could use it: every directory on the way must be searchable (execute) and the
// file readable for the user, the group and the supplementary groups of the
// process, by the mode bits of the file system. The scan reads what the owner of
// the process could read, and nothing it could not.
//
// The rule is evaluated from the metadata of the file system the scan reads
// through (stat of every component, a symbolic link followed one component at a
// time), on every kind of file system (on a file system that runs commands, as
// the sudo and container ones do, that is a stat and a readlink command per
// component that was not looked at yet), and fails closed: a path whose owner
// cannot be read, whose components cannot be examined, or that runs through more
// than maxJavaLinks links is not used. A process of the superuser (the file
// system user 0) is not restricted. What mode bits cannot say is not covered:
// access control lists, capabilities of a process (CAP_DAC_READ_SEARCH), SELinux
// and AppArmor can grant what the bits deny, so an installation that is readable
// to its user only through one of them is not reported, and can deny what the
// bits allow, which the scan then still reads. The user and group 65534 of a
// process are taken as they are: they are the overflow id of unmapped users, and
// also the id of a real "nobody" service. An SFTP server that does not send
// owners reports 0:0, which this takes for root-owned; the package does not say
// whether the server sent them.
//
// On the scanner's own disk the owner and mode of the final file are read from
// the handle that is opened (openFile). The directories above it are checked by
// path before the open, as on every other kind, so a directory the process's
// user controls could be swapped in between: the residual of the check, next to
// the one of SFTP.

// maxJavaLinks is the most symbolic links followed while a path is checked, as
// the kernel's limit of 40.
const maxJavaLinks = 40

// javaCred is the identity a process's file access is judged by: the file
// system user and group of /proc/<pid>/status and its supplementary groups, as
// the scanner sees them. Known is set only when they were read: the zero value
// is an unknown user, which is refused everything, never the superuser.
type javaCred struct {
	Known  bool
	Uid    int64
	Gid    int64
	Groups []int64
}

// key identifies a credential in the caches of a scan.
func (c javaCred) key() string {
	var sb strings.Builder
	sb.WriteString(strconv.FormatInt(c.Uid, 10))
	sb.WriteByte(':')
	sb.WriteString(strconv.FormatInt(c.Gid, 10))
	for _, g := range c.Groups {
		sb.WriteByte(',')
		sb.WriteString(strconv.FormatInt(g, 10))
	}
	return sb.String()
}

// parseJavaCred reads "<Uid line>|<Gid line>|<groups>" of /proc/<pid>/status.
func parseJavaCred(s string) javaCred {
	// the whole Uid and Gid lines of the status and its groups: a user is known
	// only when its real, effective, saved and file system ids are the same, as
	// they are for a process that is not in the middle of changing its identity
	parts := strings.Split(s, "|")
	if len(parts) != 3 {
		return javaCred{}
	}
	same := func(s string) (int64, bool) {
		f := strings.Fields(s)
		if len(f) != 4 {
			return 0, false
		}
		id, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || id < 0 {
			return 0, false
		}
		for _, o := range f[1:] {
			if o != f[0] {
				return 0, false
			}
		}
		return id, true
	}
	c := javaCred{Known: true}
	var ok1, ok2 bool
	c.Uid, ok1 = same(parts[0])
	c.Gid, ok2 = same(parts[1])
	if !ok1 || !ok2 {
		return javaCred{}
	}
	for _, s := range strings.Fields(parts[2]) {
		g, err := strconv.ParseInt(s, 10, 64)
		if err != nil || g < 0 {
			return javaCred{}
		}
		c.Groups = append(c.Groups, g)
	}
	return c
}

// permits says whether the user may do what bit asks (4 read, 1 search) to a
// file of this owner and mode, the way the kernel picks the class: the owner's
// bits when the user is the owner, else the group's when the user is in the
// group, else the others'.
func (c javaCred) permits(uid, gid int64, mode iofs.FileMode, bit uint32) bool {
	perm := uint32(mode.Perm())
	switch {
	case uid == c.Uid:
		perm >>= 6
	case gid == c.Gid || slices.Contains(c.Groups, gid):
		perm >>= 3
	}
	return perm&bit != 0
}

// javaOwner is the owner of a file, when the file system said.
func javaOwner(fi iofs.FileInfo, kind fsKind) (uid, gid int64, ok bool) {
	switch s := fi.Sys().(type) {
	case *shared.FileInfo:
		return s.Uid, s.Gid, s.Uid >= 0 && s.Gid >= 0
	case *rawsftp.FileStat:
		return int64(s.UID), int64(s.GID), true
	}
	if kind == fsLocal {
		// the in-memory file system of the tests reports an owner of its own
		// that means nothing
		return sysOwner(fi)
	}
	return 0, 0, false
}

// javaLstat is what the check keeps of one component.
type javaLstat struct {
	ok       bool
	mode     iofs.FileMode
	uid, gid int64
	owned    bool
	link     string
}

// accessResult is what the check found for a path: allowed, refused for who the
// user is or what the mode says, refused because the user is not known (or the
// owner of what it reaches is not), or not there to be used.
type accessResult uint8

const (
	accessNo accessResult = iota
	accessAllowed
	accessRefused
	accessUnknownUser
)

type accessKey struct {
	cred, path string
	bit        uint32
}

// javaAccess holds the cache of the access check of a scan.
type javaAccess struct {
	cred javaCred
	key  string
	// denied is set when the check refused a path to the process under
	// examination (as opposed to a path that is not there), and unknownUser when
	// the reason was that the user is not known
	denied, unknownUser, handleRefused bool
	// handleRefused is set when the check of an open handle refused the file
	// just asked for (see openFile), which is not remembered as unreadable
	lstats  map[string]javaLstat
	allowed map[accessKey]accessResult
}

// as sets the process whose access the following operations are judged by.
func (j *javaFS) as(c javaCred) {
	j.acc.cred, j.acc.key = c, ""
	j.acc.denied, j.acc.unknownUser = false, false
	if c.Known {
		j.acc.key = c.key()
	}
}

func (j *javaFS) lstat(p string) javaLstat {
	if r, ok := j.acc.lstats[p]; ok {
		return r
	}
	var r javaLstat
	// the in-memory file system of the tests costs nothing, and counting it would
	// change what the tests of the limits count
	if j.kind == fsMemory || j.op() {
		if fi, err := j.lstatOf(p); err == nil {
			r = javaLstat{ok: true, mode: fi.Mode()}
			r.uid, r.gid, r.owned = javaOwner(fi, j.kind)
			if fi.Mode()&iofs.ModeSymlink != 0 {
				r.ok = false
				if lr, ok := j.fs.(afero.LinkReader); ok && (j.kind == fsMemory || j.op()) {
					if l, err := lr.ReadlinkIfPossible(p); err == nil && l != "" {
						r.link, r.ok = l, true
					}
				}
			}
		}
	}
	if j.acc.lstats == nil {
		j.acc.lstats = map[string]javaLstat{}
	}
	j.acc.lstats[p] = r
	return r
}

// lstatOf looks at a path without following a link at its end. A file system
// that cannot say whether it did is not trusted: a link it followed would be
// taken for what it leads to.
func (j *javaFS) lstatOf(p string) (iofs.FileInfo, error) {
	l, ok := j.fs.(afero.Lstater)
	if !ok {
		if j.kind == fsMemory {
			// the wrappers of the tests
			return j.fs.Stat(p)
		}
		return nil, errors.New("no lstat")
	}
	fi, lstated, err := l.LstatIfPossible(p)
	if err == nil && !lstated && j.kind != fsMemory {
		return nil, errors.New("lstat not possible")
	}
	return fi, err
}

// mayUse says whether the process under examination could search every
// directory of p and, for bit 4, read what p is. It is false when that cannot
// be told.
func (j *javaFS) mayUse(p string, bit uint32) bool {
	c := j.acc.cred
	if c.Known && c.Uid == 0 {
		return true
	}
	k := accessKey{j.acc.key, p, bit}
	r, ok := j.acc.allowed[k]
	if !ok {
		r = j.walk(p, bit)
		if j.acc.allowed == nil {
			j.acc.allowed = map[accessKey]accessResult{}
		}
		j.acc.allowed[k] = r
	}
	// a refusal counts for the process whether it was found now or earlier
	switch r {
	case accessRefused:
		j.acc.denied = true
	case accessUnknownUser:
		j.acc.denied, j.acc.unknownUser = true, true
	}
	return r == accessAllowed
}

// walk follows p one component at a time from the root. cur is always a path
// without links, so ".." is the parent of what was really reached.
func (j *javaFS) walk(p string, bit uint32) accessResult {
	if !path.IsAbs(p) {
		return accessNo
	}
	why := accessRefused
	c := j.acc.cred
	check := func(l javaLstat, bit uint32) bool {
		if !l.owned {
			// the in-memory file system of the tests has no owners; any other
			// file system that does not say who owns a file is not trusted
			if j.kind == fsMemory {
				return true
			}
			j.unknownOwners++
			log.Debug().Str("path", p).Msg("running binaries: Java server detection skips a path whose owner is not known")
			return false
		}
		if !c.Known {
			why = accessUnknownUser
			log.Debug().Str("path", p).Msg("running binaries: Java server detection skips a path of a process whose user is not known")
			return false
		}
		if j.permitted(l, bit) {
			return true
		}
		log.Debug().Str("path", p).Msg("running binaries: Java server detection skips a path that the user of the process could not use")
		return false
	}
	cur, rest, links := "/", strings.Split(p, "/"), 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		}
		dir := j.lstat(cur)
		if !dir.ok || !dir.mode.IsDir() {
			return accessNo
		}
		if !check(dir, 1) {
			return why
		}
		if name == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, name)
		l := j.lstat(next)
		if !l.ok {
			return accessNo
		}
		if l.mode&iofs.ModeSymlink != 0 {
			if links++; links > maxJavaLinks {
				return accessNo
			}
			target := strings.Split(l.link, "/")
			if path.IsAbs(l.link) {
				cur = "/"
			}
			rest = append(target, rest...)
			continue
		}
		cur = next
	}
	if bit == 0 {
		return accessAllowed
	}
	last := j.lstat(cur)
	if !last.ok {
		return accessNo
	}
	if check(last, bit) {
		return accessAllowed
	}
	return why
}

// permitted says whether the mode of a file lets the user do what bit asks. An
// SFTP server that does not send owners is read as root-owned (0:0), which says
// nothing of the real owner: there the bit must be set for the owner, the group
// and everybody, so that no class the real owner might not belong to grants it.
func (j *javaFS) permitted(l javaLstat, bit uint32) bool {
	if j.kind == fsSFTP && l.uid == 0 && l.gid == 0 {
		all := bit * 0o111
		return uint32(l.mode.Perm())&all == all
	}
	return j.acc.cred.permits(l.uid, l.gid, l.mode, bit)
}

// handleReadable says whether the process's user could read a file that is
// open, from the owner and mode of the handle itself: the final check on the
// scanner's own disk, which cannot be swapped between the check and the read.
func (j *javaFS) handleReadable(fi iofs.FileInfo) bool {
	c := j.acc.cred
	if c.Known && c.Uid == 0 {
		return true
	}
	uid, gid, ok := javaOwner(fi, j.kind)
	if c.Known && ok && c.permits(uid, gid, fi.Mode(), 4) {
		return true
	}
	j.acc.denied, j.acc.handleRefused = true, true
	return false
}
