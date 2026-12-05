// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
)

// serverLaunchSpec says how to recognize a server's processes.
type serverLaunchSpec struct {
	// Names are the process names (comm) the server runs as, which pgrep
	// matches. Names[0] is also the program an image's entrypoint script
	// passes options to (see serverlaunch.ImageArgv).
	Names []string
	// IsServer reports whether a command line starts the server. It
	// defaults to argv[0]'s base name being one of Names.
	IsServer func(argv []string) bool
	// Env asks for the environment as well.
	Env bool
}

func (s serverLaunchSpec) isServer() func(argv []string) bool {
	if s.IsServer != nil {
		return s.IsServer
	}
	return serverlaunch.IsProgram(s.Names...)
}

// serverLaunchSource says where a serverLaunch was read from.
type serverLaunchSource string

const (
	// serverLaunchProcess is a running process, read from /proc.
	serverLaunchProcess serverLaunchSource = "process"
	// serverLaunchImage is the configuration of a scanned container image.
	serverLaunchImage serverLaunchSource = "image"
)

// serverLaunch is how a server was started.
type serverLaunch struct {
	Source serverLaunchSource
	// Pid is the master process, 0 for an image.
	Pid int
	// Argv is the command line, argv[0] included.
	Argv []string
	// Dir is the working directory relative paths on the command line
	// resolve against, "" when it is not known.
	Dir string
	// Env is the environment, nil when it was not asked for or could not be
	// read.
	Env map[string]string
	// EnvErr is why the environment of a running process could not be read:
	// /proc/<pid>/environ is only readable by the process's own user and
	// root.
	EnvErr error
}

// imageLauncher is a connection that scans a container image and knows the
// process the image starts.
type imageLauncher interface {
	LaunchConfig() *tar.ImageConfig
}

// findServerLaunches returns how the server is started where no unit or pid
// file says so: the command line (and, when asked, the environment) of every
// running master process, lowest pid first, or else the process a scanned
// container image starts. Official container images start servers without a
// unit and often without a pid file, with their options on the command line
// (`haproxy -f /opt/alt.cfg`) or in the environment (OLLAMA_HOST). It returns
// nil when neither applies.
func findServerLaunches(runtime *plugin.Runtime, spec serverLaunchSpec) []serverLaunch {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	if launches := runningServerLaunches(runtime, conn, afs, spec); len(launches) > 0 {
		return launches
	}
	if l := imageServerLaunch(conn, spec); l != nil {
		return []serverLaunch{*l}
	}
	return nil
}

// errNoProcfs is why the environment of a running process was not read on a
// system whose /proc holds no per-process files (macOS, AIX).
var errNoProcfs = errors.New("the environment of a running process cannot be read without /proc")

// runningServerLaunches reads the master processes of the server from /proc.
// Where commands run, pgrep narrows the processes to read; where it cannot
// run (no command support, or an image without procps), every /proc entry
// is read. A process whose command line cannot be read is skipped: it may be
// gone by now. A /proc without command lines (AIX) is not walked: ps lists
// the processes instead, in one command rather than one read per process.
// macOS ships pgrep but has no /proc at all, so when none of the pids pgrep
// lists can be read and /proc has no command lines, ps lists them too.
func runningServerLaunches(runtime *plugin.Runtime, conn shared.Connection, afs *afero.Afero, spec serverLaunchSpec) []serverLaunch {
	// This backend reads Unix process data. Windows has neither /proc nor
	// these command interfaces, and PowerShell's ps alias is Get-Process.
	if isWindowsAsset(conn) {
		return nil
	}

	var procs []serverlaunch.Process
	fromPs := false
	pids, listed := pgrepPids(runtime, conn, spec.Names)
	switch {
	case listed:
		procs = procfsProcesses(afs, pids)
		if len(procs) == 0 && len(pids) > 0 && !hasProcfsCmdlines(afs) {
			procs, fromPs = listedPsProcesses(psProcesses(runtime, conn), pids), true
		}
	case hasProcfsCmdlines(afs):
		entries, err := afs.ReadDir("/proc")
		if err != nil {
			return nil
		}
		for _, e := range entries {
			pids = append(pids, e.Name())
		}
		procs = procfsProcesses(afs, pids)
	default:
		procs, fromPs = psProcesses(runtime, conn), true
	}

	masters := serverlaunch.Masters(procs, spec.isServer())
	out := make([]serverLaunch, 0, len(masters))
	for _, m := range masters {
		l := serverLaunch{Source: serverLaunchProcess, Pid: m.Pid, Argv: m.Argv}
		// ps prints a command line any user can set, and on macOS pgrep
		// matches it too, so a process found this way must be trusted
		// before anything acts on it.
		if fromPs && listed && !trustedLaunch(runtime, conn, l) {
			continue
		}
		if fromPs {
			// ps answered because /proc has no files per process to read
			// the environment or working directory from.
			if spec.Env {
				l.EnvErr = errNoProcfs
			}
			out = append(out, l)
			continue
		}
		// /proc/<pid>/cwd, like environ, can only be read for the
		// process's own user and root.
		if lr, ok := afs.Fs.(afero.LinkReader); ok {
			if dir, err := lr.ReadlinkIfPossible(path.Join("/proc", strconv.Itoa(m.Pid), "cwd")); err == nil && path.IsAbs(dir) {
				l.Dir = dir
			}
		}
		if spec.Env {
			raw, err := afs.ReadFile(path.Join("/proc", strconv.Itoa(m.Pid), "environ"))
			if err != nil {
				l.EnvErr = err
			} else {
				l.Env = serverlaunch.ParseEnviron(raw)
			}
		}
		out = append(out, l)
	}
	return out
}

// listedPsProcesses keeps the processes ps lists whose pid pgrep reported:
// ps lists every process, and only the ones pgrep matched are candidates.
func listedPsProcesses(procs []serverlaunch.Process, pids []string) []serverlaunch.Process {
	want := make(map[int]bool, len(pids))
	for _, p := range pids {
		if n, err := strconv.Atoi(p); err == nil {
			want[n] = true
		}
	}
	out := procs[:0:0]
	for _, p := range procs {
		if want[p.Pid] {
			out = append(out, p)
		}
	}
	return out
}

// procfsProcesses reads the command line and parent of each pid from /proc.
func procfsProcesses(afs *afero.Afero, pids []string) []serverlaunch.Process {
	var procs []serverlaunch.Process
	for _, pid := range pids {
		n, err := strconv.Atoi(pid)
		if err != nil {
			continue
		}
		raw, err := afs.ReadFile(path.Join("/proc", pid, "cmdline"))
		if err != nil {
			continue
		}
		p := serverlaunch.Process{Pid: n, Argv: serverlaunch.SplitCmdline(raw)}
		if stat, err := afs.ReadFile(path.Join("/proc", pid, "stat")); err == nil {
			p.PPid, _ = serverlaunch.ParseStatPPid(stat)
		}
		procs = append(procs, p)
	}
	return procs
}

// hasProcfsCmdlines reports whether /proc holds a command line per process,
// as Linux does. pid 1 always runs.
func hasProcfsCmdlines(afs *afero.Afero) bool {
	_, err := afs.Stat("/proc/1/cmdline")
	return err == nil
}

// psProcesses lists the processes with ps, where commands run.
func psProcesses(runtime *plugin.Runtime, conn shared.Connection) []serverlaunch.Process {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil
	}
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(serverlaunch.PsCommand),
	})
	if err != nil {
		return nil
	}
	cmd := o.(*mqlCommand)
	if exit := cmd.GetExitcode(); exit.Error != nil || exit.Data != 0 {
		return nil
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return nil
	}
	return serverlaunch.ParsePs(stdout.Data)
}

// pgrepPids lists the processes named one of names. It reports false when
// pgrep could not answer, and the caller then reads /proc. pgrep exits 1
// when nothing matches, which is an answer.
func pgrepPids(runtime *plugin.Runtime, conn shared.Connection, names []string) ([]string, bool) {
	if len(names) == 0 || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, false
	}
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData("pgrep -x '" + strings.Join(names, "|") + "'"),
	})
	if err != nil {
		return nil, false
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, false
	}
	switch exit.Data {
	case 0:
		stdout := cmd.GetStdout()
		if stdout.Error != nil {
			return nil, false
		}
		return strings.Fields(stdout.Data), true
	case 1:
		return nil, true
	}
	return nil, false
}

// pgrepNames returns which of names a running process has, from one pgrep
// that prints each match's name. It returns nil when pgrep could not answer;
// exit status 1 means nothing matched, which is an answer.
func pgrepNames(runtime *plugin.Runtime, conn shared.Connection, names []string) map[string]bool {
	if len(names) == 0 || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil
	}
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData("pgrep -lx '" + strings.Join(names, "|") + "'"),
	})
	if err != nil {
		return nil
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil
	}
	switch exit.Data {
	case 0:
		stdout := cmd.GetStdout()
		if stdout.Error != nil {
			return nil
		}
		return parsePgrepNames(stdout.Data)
	case 1:
		return map[string]bool{}
	}
	return nil
}

// parsePgrepNames reads the output of `pgrep -l`, one `<pid> <name>` per
// line, into the set of names.
func parsePgrepNames(out string) map[string]bool {
	names := map[string]bool{}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		names[fields[1]] = true
	}
	return names
}

// imageServerLaunch returns the server process a scanned container image
// starts, nil when the connection is not an image or the image starts
// something else.
func imageServerLaunch(conn shared.Connection, spec serverLaunchSpec) *serverLaunch {
	il, ok := conn.(imageLauncher)
	if !ok {
		return nil
	}
	cfg := il.LaunchConfig()
	if cfg == nil {
		return nil
	}
	defaultName := ""
	if len(spec.Names) > 0 {
		defaultName = spec.Names[0]
	}
	argv := serverlaunch.ImageArgv(cfg.Entrypoint, cfg.Cmd, spec.isServer(), defaultName)
	if argv == nil {
		return nil
	}
	l := &serverLaunch{Source: serverLaunchImage, Argv: argv, Dir: cfg.WorkingDir}
	if spec.Env {
		l.Env = serverlaunch.EnvList(cfg.Env)
	}
	return l
}

// resolve makes a path from the command line absolute: relative to the
// working directory, or to / (where systemd starts services, and where a
// container starts without a WORKDIR) when it is not known.
func (l serverLaunch) resolve(p string) string {
	if p == "" || path.IsAbs(p) {
		return p
	}
	dir := l.Dir
	if dir == "" {
		dir = "/"
	}
	return path.Join(dir, p)
}

// scanUID returns the user id the scan's commands run as: 0 for a root scan
// or an SSH scan with --sudo.
func scanUID(runtime *plugin.Runtime) (int64, bool) {
	out, ok := runCommandQuiet(runtime, "id -u")
	if !ok {
		return 0, false
	}
	uid, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return uid, err == nil
}

// processUID returns the real user id a process runs as: from Linux's
// /proc/<pid>/status where it has one, otherwise from ps (macOS has no /proc,
// and Solaris and AIX keep a binary status file there).
func processUID(runtime *plugin.Runtime, afs *afero.Afero, pid int) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	if status, err := afs.ReadFile(path.Join("/proc", strconv.Itoa(pid), "status")); err == nil {
		if uid, ok := parseProcStatusRealUID(string(status)); ok {
			return uid, true
		}
	}
	out, ok := runCommandQuiet(runtime, "ps -o uid= -p "+strconv.Itoa(pid))
	if !ok {
		return 0, false
	}
	uid, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return uid, err == nil
}

// packagePrefixes are the directories a package manager installs into as a
// regular user: Homebrew on Apple Silicon and on Intel Macs. A server run
// from a binary under one, by the account that owns the prefix, is that
// account's install.
var packagePrefixes = []string{"/opt/homebrew", "/usr/local"}

// trustedServerProcess reports whether the scan may act on what the command
// line of a running server names: run its binary, read the binary's
// compiled-in paths, or read the configuration it names. Any user can start a
// process with any command line, so a process is trusted only when it runs
// as root or as the scanning user, or as the owner of the binary it names
// where that binary sits in a package prefix the same account owns
// (Homebrew's services run as the admin who installed them). The binary,
// when argv names one, must exist, be writable by its owner alone, and belong
// to root, the scanning user, or that prefix owner. A relative argv[0] names
// no binary to check, and the process alone decides.
func trustedServerProcess(runtime *plugin.Runtime, conn shared.Connection, procUID int64, bin string) bool {
	scan, ok := scanUID(runtime)
	if !ok {
		return false
	}
	if bin == "" || !path.IsAbs(bin) {
		return procUID == 0 || procUID == scan
	}
	if path.Clean(bin) != bin {
		return false
	}
	info, err := conn.FileInfo(bin)
	if err != nil || info.Mode.IsDir() || info.Mode.Perm()&0o022 != 0 {
		return false
	}
	owner := info.Uid
	switch {
	case owner == 0 || owner == scan:
		return procUID == 0 || procUID == scan || procUID == owner
	case owner == procUID:
		return ownsPackagePrefix(conn, bin, owner)
	}
	return false
}

// runnableServerBinary reports whether the scan may run the binary a
// running server's command line names (bin -V): it must belong to root or to
// the scanning user and be writable by its owner alone. A binary that a less
// privileged account owns, such as a Homebrew install run by a root scan, is
// read but never run, since that account could replace it.
func runnableServerBinary(runtime *plugin.Runtime, conn shared.Connection, bin string) bool {
	if !path.IsAbs(bin) || path.Clean(bin) != bin {
		return false
	}
	scan, ok := scanUID(runtime)
	if !ok {
		return false
	}
	info, err := conn.FileInfo(bin)
	if err != nil || info.Mode.IsDir() || info.Mode.Perm()&0o022 != 0 {
		return false
	}
	return info.Uid == 0 || info.Uid == scan
}

// ownsPackagePrefix reports whether bin sits in a package prefix that uid
// owns and no one else may write.
func ownsPackagePrefix(conn shared.Connection, bin string, uid int64) bool {
	for _, prefix := range packagePrefixes {
		if !strings.HasPrefix(bin, prefix+"/") {
			continue
		}
		info, err := conn.FileInfo(prefix)
		return err == nil && info.Uid == uid && info.Mode.Perm()&0o022 == 0
	}
	return false
}

// trustedLaunch reports whether a running server's launch may be acted on
// (see trustedServerProcess). Launches from a container image's
// configuration are the image's own and always are.
func trustedLaunch(runtime *plugin.Runtime, conn shared.Connection, l serverLaunch) bool {
	if l.Source != serverLaunchProcess {
		return true
	}
	uid, ok := processUID(runtime, &afero.Afero{Fs: conn.FileSystem()}, l.Pid)
	if !ok || len(l.Argv) == 0 {
		return false
	}
	return trustedServerProcess(runtime, conn, uid, l.Argv[0])
}
