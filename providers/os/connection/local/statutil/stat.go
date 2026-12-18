// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package statutil

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type CommandRunner interface {
	RunCommand(command string) (*shared.Command, error)
}

// linuxStatScript detects symlinks, verifies existence, and stats in one
// round-trip. SL=1 if symlink. Falls back to stat without -L for dangling
// symlinks, which then print the symlink file type: Stat reports those as not
// existing, Lstat as the link. Captures stat -L stdout before checking exit code so SELinux
// %C errors don't trigger a spurious fallback. Path is passed as $1.
const linuxStatScript = `sh -c '` +
	`SL=0; test -L "$1" && SL=1; ` +
	`test -e "$1" -o $SL -eq 1 || exit 1; ` +
	`r=$(stat -L "$1" -c "$SL.%s.%f.%u.%g.%X.%Y.%d.%C" 2>/dev/null) ` +
	`&& printf "%s\n" "$r" ` +
	`|| { [ -n "$r" ] && printf "%s\n" "$r" ` +
	`|| stat "$1" -c "$SL.%s.%f.%u.%g.%X.%Y.%d.%C" 2>/dev/null; }` +
	`' _ `

// bsdStatScript detects symlinks and stats in one round-trip. Falls back
// to stat without -L for dangling symlinks, as linuxStatScript does. Path is
// passed as $1.
const bsdStatScript = `sh -c '` +
	`SL=0; test -L "$1" && SL=1; ` +
	`test -e "$1" -o $SL -eq 1 || exit 1; ` +
	`stat -L -f "$SL:%z:%p:%u:%g:%a:%m" "$1" 2>/dev/null ` +
	`|| stat -f "$SL:%z:%p:%u:%g:%a:%m" "$1"` +
	`' _ `

// statParser stats name with run the way the dialect's script does. linkOnly
// is set when name is a symlink whose target could not be stat'ed, so the
// result describes the link itself.
type statParser func(run CommandRunner, name string) (fi os.FileInfo, linkOnly bool, err error)

func New(cmdRunner CommandRunner) *statHelper {
	return &statHelper{
		commandRunner: cmdRunner,
	}
}

// NewCached is New for a connection that lives for one scan, such as a
// container's, where every stat is a remote command and the same paths are
// asked about many times. It keeps what each path's stat answered, that it
// exists or that it does not, for the life of the helper. An answer from a
// command that failed to run is not kept, nor one for a path under /proc,
// /sys or /dev, whose entries come and go while the scan runs.
func NewCached(cmdRunner CommandRunner) *statHelper {
	s := New(cmdRunner)
	s.cache = &statCache{entries: map[string]statResult{}}
	return s
}

type statResult struct {
	fi       os.FileInfo
	linkOnly bool
	err      error
}

type statCache struct {
	mu      sync.Mutex
	entries map[string]statResult
}

func (c *statCache) get(name string) (statResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.entries[name]
	return r, ok
}

func (c *statCache) set(name string, r statResult) {
	if IsVolatilePath(name) {
		return
	}
	c.mu.Lock()
	c.entries[name] = r
	c.mu.Unlock()
}

// IsVolatilePath reports whether path is in a kernel file system whose
// entries change on their own, such as a process's open files in /proc.
func IsVolatilePath(path string) bool {
	for _, v := range []string{"/proc", "/sys", "/dev"} {
		if path == v || strings.HasPrefix(path, v+"/") {
			return true
		}
	}
	return false
}

// failureRecorder is the runner of one stat, which remembers whether a
// command failed to run.
type failureRecorder struct {
	CommandRunner
	failed bool
}

func (r *failureRecorder) RunCommand(command string) (*shared.Command, error) {
	cmd, err := r.CommandRunner.RunCommand(command)
	if err != nil || cmd == nil {
		r.failed = true
	}
	return cmd, err
}

// Stat helper implements the stat command for various unix systems
// since this helper is used by transports itself, we cannot rely on the
// platform detection mechanism (since it may rely on stat to determine the system)
// therefore we implement the minimum required to detect the right stat parser
type statHelper struct {
	commandRunner CommandRunner
	detected      bool
	statParser    statParser
	// isLinux is set when the target's stat prints the Linux format
	isLinux bool
	// cache is set by NewCached
	cache *statCache
}

var bsdunix = map[string]bool{
	"openbsd":   true,
	"dragonfly": true,
	"freebsd":   true,
	"netbsd":    true,
	"darwin":    true, // use bsd stat for macOS
}

// Stat follows symlinks the way os.Stat does: a dangling symlink does not
// exist. A symlink whose target exists keeps fs.ModeSymlink beside the
// target's metadata.
func (s *statHelper) Stat(name string) (os.FileInfo, error) {
	fi, linkOnly, err := s.stat(name)
	if err != nil {
		return nil, err
	}
	if linkOnly {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: syscall.ENOENT}
	}
	return fi, nil
}

// Lstat reports a symlink as existing even when its target does not, the way
// os.Lstat does. A dangling symlink is described by the link itself; for
// any other symlink the result is the target's metadata with fs.ModeSymlink.
func (s *statHelper) Lstat(name string) (os.FileInfo, error) {
	fi, _, err := s.stat(name)
	return fi, err
}

func (s *statHelper) stat(name string) (os.FileInfo, bool, error) {
	if err := s.detect(); err != nil {
		log.Debug().Err(err).Str("file", name).Msg("could not detect platform for file stat")
		return nil, false, err
	}
	if s.cache == nil {
		return s.statParser(s.commandRunner, name)
	}
	if r, ok := s.cache.get(name); ok {
		return r.fi, r.linkOnly, r.err
	}
	run := &failureRecorder{CommandRunner: s.commandRunner}
	fi, linkOnly, err := s.statParser(run, name)
	if !run.failed && (err == nil || errors.Is(err, fs.ErrNotExist)) {
		s.cache.set(name, statResult{fi: fi, linkOnly: linkOnly, err: err})
	}
	return fi, linkOnly, err
}

// detect picks the stat dialect of the target, once.
func (s *statHelper) detect() error {
	if s.detected {
		return nil
	}
	cmd, err := s.commandRunner.RunCommand("uname -s")
	if err != nil {
		return err
	}

	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return err
	}

	// only switch to unix if we properly detected it, otherwise fallback to linux
	val := strings.ToLower(strings.TrimSpace(string(data)))

	isUnix, ok := bsdunix[val]
	if ok && isUnix {
		s.statParser = s.unix
	} else if val == "aix" {
		s.statParser = s.aix
	} else {
		s.statParser = s.linux
		s.isLinux = true
	}
	s.detected = true
	return nil
}

func (s *statHelper) linux(run CommandRunner, name string) (os.FileInfo, bool, error) {
	path := shared.ShellEscape(name)

	command := linuxStatScript + path

	cmd, err := run.RunCommand(command)
	if err != nil {
		log.Debug().Str("path", path).Str("command", command).Err(err).Send()
	}

	if cmd == nil {
		return nil, false, errors.New("could not parse file stat: " + path)
	}

	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, false, err
	}

	return parseLinuxStat(name, string(data))
}

// parseLinuxStat parses what linuxStatScript prints for name. linkOnly is set
// when stat could not follow a symlink and fell back to the link itself, the
// only case in which the printed file type is a symlink.
func parseLinuxStat(name string, data string) (fi os.FileInfo, linkOnly bool, err error) {
	path := shared.ShellEscape(name)
	// Output format: SL.size.mode.uid.gid.atime.mtime.device.selinux
	// where SL is 1 (symlink) or 0 (not a symlink). The SELinux context comes
	// last because an MLS range (s0:c0.c1023) can hold a dot.
	// Take only the first line in case stderr leaked into the output.
	output := strings.TrimSpace(data)
	if output == "" {
		return nil, false, &fs.PathError{Op: "stat", Path: name, Err: syscall.ENOENT}
	}
	if idx := strings.IndexByte(output, '\n'); idx >= 0 {
		output = output[:idx]
	}
	statsData := strings.SplitN(output, ".", 9)
	if len(statsData) != 9 {
		log.Debug().Str("path", path).Msg("could not parse file stat information")
		return nil, false, errors.New("could not parse file stat: " + path)
	}

	isSymlink := statsData[0] == "1"

	// Note: The SElinux context may not be supported by stats on all OSs.
	// For example: Alpine does not support it, resulting in statsData[8] == "C"

	size, err := strconv.Atoi(statsData[1])
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	uid, err := strconv.ParseInt(statsData[3], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	gid, err := strconv.ParseInt(statsData[4], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	mask, err := strconv.ParseUint(statsData[2], 16, 32)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	// statsData[5] is the access time (%X), statsData[6] the modification time (%Y)
	atime, err := strconv.ParseInt(statsData[5], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}
	mtime, err := strconv.ParseInt(statsData[6], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	// statsData[7] is the device (%d), which find -xdev compares
	device, err := strconv.ParseUint(statsData[7], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	mapMode := toFileMode(mask)
	if isSymlink {
		mapMode |= fs.ModeSymlink
	}

	return &shared.FileInfo{
		FName:       filepath.Base(name),
		FSize:       int64(size),
		FMode:       mapMode,
		FIsDir:      mapMode.IsDir(),
		FModTime:    time.Unix(mtime, 0),
		FAccessTime: time.Unix(atime, 0),
		Uid:         uid,
		Gid:         gid,
		Dev:         device,
		HasDev:      true,
	}, mask&S_IFMT == syscall.S_IFLNK, nil
}

// linuxStatDirScript stats the entries of a directory in one command, the way
// linuxStatScript stats one path: $1 is the directory, the rest are entry
// names. Each entry is printed as "<stat fields>/<name>", and one that is gone
// is left out.
const linuxStatDirScript = `sh -c '` +
	`cd "$1" 2>/dev/null || exit 2; shift; ` +
	`for f do ` +
	`SL=0; test -L "./$f" && SL=1; ` +
	`test -e "./$f" -o $SL -eq 1 || continue; ` +
	`r=$(stat -L "./$f" -c "$SL.%s.%f.%u.%g.%X.%Y.%d.%C" 2>/dev/null); ` +
	`[ -n "$r" ] || r=$(stat "./$f" -c "$SL.%s.%f.%u.%g.%X.%Y.%d.%C" 2>/dev/null); ` +
	`[ -n "$r" ] && printf "%s/%s\n" "$r" "$f"; ` +
	`done' _ `

// statDirChunk bounds how many names one command stats.
const statDirChunk = 500

// StatDir stats the named entries of dir with one command per chunk of
// entries, instead of a command per entry, where the target's stat prints the
// Linux format. ok is false where it does not, or when the command fails, and
// the caller stats each entry itself. An entry missing from the result could
// not be stat'ed in the batch.
func (s *statHelper) StatDir(dir string, names []string) (map[string]os.FileInfo, bool) {
	if s.detect() != nil || !s.isLinux {
		return nil, false
	}
	res := make(map[string]os.FileInfo, len(names))
	for start := 0; start < len(names); start += statDirChunk {
		end := min(start+statDirChunk, len(names))
		var cmd strings.Builder
		cmd.WriteString(linuxStatDirScript)
		cmd.WriteString(shared.ShellEscape(dir))
		for _, name := range names[start:end] {
			cmd.WriteByte(' ')
			cmd.WriteString(shared.ShellEscape(name))
		}
		out, err := s.commandRunner.RunCommand(cmd.String())
		if err != nil || out == nil || out.ExitStatus != 0 {
			return nil, false
		}
		data, err := io.ReadAll(out.Stdout)
		if err != nil {
			return nil, false
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields, name, ok := strings.Cut(line, "/")
			if !ok || name == "" {
				continue
			}
			fi, linkOnly, err := parseLinuxStat(filepath.Join(dir, name), fields)
			if err != nil {
				continue
			}
			res[name] = fi
			if s.cache != nil {
				// the target's path, which is POSIX whatever the OS mql runs on
				s.cache.set(path.Join(dir, name), statResult{fi: fi, linkOnly: linkOnly})
			}
		}
	}
	return res, true
}

func (s *statHelper) unix(run CommandRunner, name string) (os.FileInfo, bool, error) {
	path := shared.ShellEscape(name)

	cmd, err := run.RunCommand(bsdStatScript + path)
	if err != nil {
		log.Debug().Err(err).Send()
	}

	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, false, err
	}

	// Output format: SL:size:mode:uid:gid:atime:mtime
	statsData := strings.Split(strings.TrimSpace(string(data)), ":")
	if len(statsData) != 7 {
		return nil, false, &fs.PathError{Op: "stat", Path: name, Err: syscall.ENOENT}
	}

	isSymlink := statsData[0] == "1"

	size, err := strconv.Atoi(statsData[1])
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	uid, err := strconv.ParseInt(statsData[3], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	gid, err := strconv.ParseInt(statsData[4], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	// NOTE: the base is 8 instead of 16 on linux systems
	mask, err := strconv.ParseUint(statsData[2], 8, 32)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	mode := toFileMode(mask)
	if isSymlink {
		mode |= fs.ModeSymlink
	}

	// statsData[5] is the access time (%a), statsData[6] the modification time (%m)
	atime, err := strconv.ParseInt(statsData[5], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}
	mtime, err := strconv.ParseInt(statsData[6], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	return &shared.FileInfo{
		FName:       filepath.Base(name),
		FSize:       int64(size),
		FMode:       mode,
		FIsDir:      mode.IsDir(),
		FModTime:    time.Unix(mtime, 0),
		FAccessTime: time.Unix(atime, 0),
		Uid:         uid,
		Gid:         gid,
	}, mask&S_IFMT == syscall.S_IFLNK, nil
}

func (s *statHelper) aix(run CommandRunner, name string) (os.FileInfo, bool, error) {
	path := shared.ShellEscape(name)
	var sb strings.Builder

	// AIX does not ship with stat, therefore we use perl stat function to retrieve the same information as on linux.
	// perl's -l operator detects symlinks; the result is prepended as the first colon-separated field.
	// Codes are taken from https://perldoc.perl.org/functions/stat
	//0 dev      device number of filesystem
	//1 ino      inode number
	//2 mode     file mode  (type and permissions)
	//3 nlink    number of (hard) links to the file
	//4 uid      numeric user ID of file's owner
	//5 gid      numeric group ID of file's owner
	//6 rdev     the device identifier (special files only)
	//7 size     total size of file, in bytes
	//8 atime    last access time since the epoch
	//9 mtime    last modify time since the epoch
	//10 ctime    inode change time (NOT creation time!) since the epoch
	//11 blksize  preferred block size for file system I/O
	//12 blocks   actual number of blocks allocated
	// perl stat() follows symlinks; lstat() fallback handles dangling symlinks
	script := `perl -e '$p = shift; $l = -l $p ? 1 : 0; @a = stat($p); @a = lstat($p) if !@a && $l; exit 2 if !@a; $u = getpwuid($a[4]); $g = getgrgid($a[5]); printf("%d:0%o:%s:%d:%s:%d:%d:%d", $l, $a[2], $u, $a[4], $g, $a[5], $a[7], $a[9])'`
	sb.WriteString(script)
	sb.WriteString(" ")
	sb.WriteString(path)

	cmd, err := run.RunCommand(sb.String())
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	data, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	statsData := strings.Split(string(data), ":")
	if len(statsData) != 8 {
		return nil, false, &fs.PathError{Op: "stat", Path: name, Err: syscall.ENOENT}
	}

	isSymlink := statsData[0] == "1"

	size, err := strconv.Atoi(statsData[6])
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	uid, err := strconv.ParseInt(statsData[3], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	gid, err := strconv.ParseInt(statsData[5], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	// NOTE: the base is 8 instead of 16 on linux systems
	mask, err := strconv.ParseUint(statsData[1], 8, 32)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	mode := toFileMode(mask)
	if isSymlink {
		mode |= fs.ModeSymlink
	}

	mtime, err := strconv.ParseInt(statsData[7], 10, 64)
	if err != nil {
		return nil, false, errors.Wrap(err, "could not stat "+name)
	}

	return &shared.FileInfo{
		FName:    filepath.Base(name),
		FSize:    int64(size),
		FMode:    mode,
		FIsDir:   mode.IsDir(),
		FModTime: time.Unix(mtime, 0),
		Uid:      uid,
		Gid:      gid,
	}, mask&S_IFMT == syscall.S_IFLNK, nil
}

const (
	S_IFMT  = 0o170000
	S_IFBLK = 0o60000
	S_IFCHR = 0o20000
	S_IFDIR = 0o40000
	S_IFIFO = 0o10000
	S_ISUID = 0o4000
	S_ISGID = 0o2000
	S_ISVTX = 0o1000
)

func toFileMode(mask uint64) os.FileMode {
	mode := os.FileMode(uint32(mask) & 0o0777)

	// taken from https://github.com/golang/go/blob/2ebe77a2fda1ee9ff6fd9a3e08933ad1ebaea039/src/os/stat_linux.go
	switch mask & S_IFMT {
	case S_IFBLK:
		mode |= fs.ModeDevice
	case S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case S_IFDIR:
		mode |= fs.ModeDir
	case S_IFIFO:
		mode |= fs.ModeNamedPipe
	case syscall.S_IFLNK:
		mode |= fs.ModeSymlink
	case syscall.S_IFREG:
		// nothing to do
	case syscall.S_IFSOCK:
		mode |= fs.ModeSocket
	}
	if mask&syscall.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if mask&syscall.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if mask&syscall.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}
