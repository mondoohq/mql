// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package runningbinaries

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/ssh/sftp"
)

// A Java application server runs as `java`: the executable of its process is
// the JVM, which says nothing about the server it hosts. The server is
// installed from an archive that no package owns, and its command line names
// it. For every running java process the command line is read, and a known
// server it starts becomes an entry of its own, by the archive of the
// installation that identifies its release (for Tomcat lib/catalina.jar), so
// that its digest can be looked up. A launcher such as jboss-modules.jar is
// shared by several releases and identifies the launcher, not the server.
//
// Only the arguments on the command line are read: --class-path=<path>,
// @argfiles and the options of the JDK_JAVA_OPTIONS environment variable are
// not. The vendors' start scripts do not use them for the properties read
// here.
//
// A user controls the command line, and the scan may run as root. So nothing
// is reported that was not read from the file the entry names, and no path is
// read that is not what the process runs:
//
//   - A special file is never opened. On the local disk (Linux) a path is first
//     opened with O_PATH, which resolves it without calling the driver's open,
//     and only a regular file is then opened for reading, through the
//     descriptor, and compared by device and inode (see openLocal): opening a
//     watchdog, a tty or a FIFO is an effect of its own that a check of the
//     handle after the open cannot undo. Mode and size then come from fstat of
//     the opened handle, and at most that size and the limits below are read.
//     SFTP offers a stat and an open and no flags: the path is stat'ed right
//     before it is opened and the opened handle is stat'ed again, but a FIFO
//     swapped in between still blocks the server's open (the window is the
//     round trip), and an open over SFTP cannot be cancelled: the deadline
//     below does not interrupt it and the scan waits for it. That is the known
//     residual of SFTP. The sudo (cat) file system reads with "head -c" under
//     a time limit, so it cannot read more than the limit whatever the path is
//     swapped for, and cannot wait for ever. The container API and scp read a
//     path in full, so no path from a command line is read there. (The WinRM
//     file system is a cat file system, but this detector reads command lines
//     from /proc and runs on Linux only.)
//   - /proc is refused: the SFTP file system routes many of its paths to cat,
//     which reads the whole file, so a home of /proc/<pid>/task/<pid>/cwd would
//     defeat what is said above.
//   - A path is only used when the user the process runs as could use it: the
//     directories on the way searchable and the file readable by the mode bits
//     of that user's class, from the stat of every component, on every kind of
//     file system (see java_access.go). A user or owner that is not known fails
//     closed; the superuser is not restricted. On a file system that runs
//     commands this is a stat and a readlink per directory on the way.
//   - The digest of a reported archive is that of the bytes the proof was
//     parsed from, taken from the same open handle (Binary.Digest). The entry is
//     not hashed again by path.
//   - What a scan may do is bounded as a whole: at most maxJavaOps file system
//     operations, maxJavaBytes read (the archives and files read through the
//     file system, what was read of a file that proved too big or changed, the
//     directory of a large archive, and what the entries asked for inflated to,
//     kept or not), maxHostedInstallations entries and
//     maxJavaTime of wall-clock time. When one is spent the remaining JVMs get
//     no hosted entry, and their java entries stay; one warning says how many
//     were skipped and which limit was hit first. The JVMs of root and the system
//     users are examined first, then the others, each group in pid order.
//
// What a process runs can still be replaced between the read and the report,
// which at most makes a wrong release appear for files the user controls.
// A pid that is reused between the read of the status of a process and the read
// of its command line is not told from the process that was listed.

// javaProcScriptPrefix and javaProcScriptSuffix surround the pids of the java
// processes in the script that prints their identity, working directory and
// arguments.
//
// For every pid the script prints a "\001pid <pid>" line, a "\001cred" line
// (the Uid and Gid lines of /proc/<pid>/status and its groups, see javaCred; it
// comes first, before anything the process controls, and is read with the
// shell's own read: no process is spawned for it), a "\001exe <path>" line (the
// executable of the process, which the parser compares with the one it was
// listed with), a "\001cwd <dir>" line (empty when the scanning user is refused
// the link, as it is for the processes of other users), a "\001uid <uid>" line
// (the real user), the arguments one per line each prefixed with "+", and
// "\001end". The arguments come from /proc/<pid>/cmdline, which separates them
// with NUL. Any other byte is possible inside one, so every argument line
// carries the "+" prefix and the framing lines start with a control character;
// a line inside a record that is neither is invalid and ends the record. An
// argument that contains a newline is split into two by this encoding and may
// be mishandled. A link target (the executable, the working directory) that
// contains a newline is printed empty, a trailing one included: the script
// appends a character to the output of readlink, so that the shell does not
// strip trailing newlines, removes it again, and then removes the one newline
// that readlink itself adds. The command line of a process is read up to 1 MiB
// and one byte more, so that the parser can tell a longer one (maxJavaArgs). The parser does not rely on any of this (see
// parseJavaProcs). A process whose command line cannot be read prints no
// arguments and is dropped by the parser.
//
// A non-root user can read another user's cmdline, but not its exe or cwd.
//
// The status, the executable and the command line are three reads, in that
// order, of a process that may change in between. A process that replaced its
// program is told by the executable, and one whose ids are not all the same by
// the credential; a pid that is reused between the reads is not told.
const javaProcScriptPrefix = `for p in `
const javaProcScriptSuffix = `; do
  d=/proc/$p
  nl='
'
  u=; g=; x=; while read -r k v; do case $k in Uid:) u=$v;; Gid:) g=$v;; Groups:) x=$v; break;; esac; done 2>/dev/null <"$d/status"
  e=$(readlink "$d/exe" 2>/dev/null; printf x); e=${e%x}; e=${e%"$nl"}; case $e in *"$nl"*) e= ;; esac
  c=$(readlink "$d/cwd" 2>/dev/null; printf x); c=${c%x}; c=${c%"$nl"}; case $c in *"$nl"*) c= ;; esac
  set -- $u; ru=$1
  printf '\001pid %s\n\001cred %s|%s|%s\n\001exe %s\n\001cwd %s\n\001uid %s\n' "$p" "$u" "$g" "$x" "$e" "$c" "$ru"
  { head -c 1048577 <"$d/cmdline" | tr '\0' '\n'; echo; } 2>/dev/null | sed 's/^/+/'
  printf '\001end\n'
done; exit 0`

// Limits for what is read from a server installation.
var (
	// maxJarSize is the largest archive that is read whole (an ordinary
	// archive). The server jars of the search engines are the largest that
	// identify a product, and they grow: opensearch-3.10.1.jar is 18,234,907
	// bytes, elasticsearch-8.19.26.jar 18,337,138 and elasticsearch-9.6.0.jar
	// 23,221,546, and the 2.19.9 release (16,031,129) was under the former limit
	// of 16 MiB by chance. 32 MiB leaves 1.4 times the largest. Under sudo the
	// whole archive is read through one command bounded by head -c, which is the
	// cost of recognising these products there: the base64 text of the command's
	// output (a third more than the archive) and the decoded bytes are in memory
	// together. Measured through a command run on the test machine, after the
	// output is used in place and decoded without a copy: an 18 MB archive peaks
	// at 70 MiB of heap, a 23 MB one at 74 MiB and a 31 MiB one at 131 MiB (the
	// copies through a string and a growing buffer before that: 119, 130 and, for
	// 47 MiB, 241 MiB). The read must finish within cat.LimitedReadTimeout.
	maxJarSize int64 = 32 << 20
	// maxLargeJarSize is the largest archive that is read at offsets, and the
	// most that a scan reads of such archives in all (see largeArchive).
	maxLargeJarSize int64 = 1 << 30
	// maxLargeFailures is how many archives over maxJarSize a scan may give up
	// on after they were proven by a matcher and then could not be read to the
	// end as they were parsed (a file that is rewritten while it is read). An
	// archive that is refused or not proven costs its directory and no attempt.
	maxLargeFailures = 2
	// maxJarEntry is the largest entry read from an archive, in bytes inflated.
	// What is read is a manifest or a properties file: the largest real ones of
	// the products are the manifest of TomEE's openejb-core (27,572 bytes), the
	// manifests of Tomcat's catalina.jar (10.8 KB) and a properties file of
	// 2.3 KB, so 128 KiB leaves more than four times the largest.
	maxJarEntry int64 = 128 << 10
	// maxPlainFile is the largest plain file read. Jetty's VERSION.txt is the
	// largest real one (748,472 bytes: its release notes); only its first line is
	// used.
	maxPlainFile int64 = 1 << 20
	// maxKept is how much of a plain file is kept and handed to the matchers.
	// The properties and manifests are 85 bytes to 2.3 KB; the first line of
	// VERSION.txt is a few dozen. The digest is of the whole file.
	maxKept int64 = 16 << 10
)

// entryKeep says how much of an entry a matcher uses, for the entries that are
// not manifests or properties files: the class file that identifies Kafka's
// broker jar is read for its magic number.
var entryKeep = map[string]int{kafkaMainClassEntry: 4}

// largeZip are the limits of the one large archive of a scan: 24 MiB of
// directory and 256k entries against Graylog's real 16 MB and 147,454 entries.
var largeZip = zipLimits{dir: 24 << 20, entries: 256 << 10, slack: 4 << 20}

// Limits for one scan. A host runs dozens of JVMs of a few installations (a
// Tomcat with 40 JVMs is one installation, and one entry); an installation
// needs 10 to 30 operations and reads under 5 MB.
var (
	// maxHostedInstallations is the most hosted entries of a scan.
	maxHostedInstallations = 32
	// maxJavaOps is the most file system operations (stat, listing, open).
	maxJavaOps = 2048
	// maxJavaBytes is the most bytes read from archives and files through the
	// file system: an ordinary archive in full, the directory of a large one
	// (not the sequential read of its digest, which largeLeft bounds) and the
	// bytes of the files read and what the entries inflated to. A path is charged once, for what was
	// read of it, which is never more than its size. The largest installations
	// that identify a product are search engines, whose server jar is up to 23
	// MB (elasticsearch-9.6.0.jar 23,221,546, opensearch-3.10.1.jar 18,234,907),
	// so a host with four Elasticsearch 9 installations, three OpenSearch 3, a
	// Kafka (4.7 MB), a Keycloak, a Tomcat and a Graylog directory (16 MB) reads
	// 4*23.2 + 3*18.2 + 4.7 + 2 + 2 + 16 = 172 MB, and 128 MiB would leave
	// installations out of a legitimate scan.
	maxJavaBytes int64 = 256 << 20
	// maxJavaTime is the wall-clock time of the file system work of the whole
	// detection, counted from its first operation. It is checked
	// before every operation; it cannot interrupt an operation that is already
	// blocked (an SFTP open), which is why the cat file system has a time limit
	// of its own for a read.
	maxJavaTime = 60 * time.Second
)

const (
	javaFramePid = "\x01pid "
	javaFrameCwd = "\x01cwd "
	javaFrameUid = "\x01uid "
	// javaFrameCred carries the file system user and group and the
	// supplementary groups of the process (see javaCred)
	javaFrameCred = "\x01cred "
	// javaFrameExe carries the executable of the process
	javaFrameExe = "\x01exe "
	javaFrameEnd = "\x01end"
)

// javaProc is a java process: its working directory, empty when it could not
// be read, and its arguments, the first being how java was started.
type javaProc struct {
	Pid int64
	// Uid is the real user of the process, -1 when it could not be read
	Uid int64
	// Cred is who the file access of the process is judged by
	Cred javaCred
	Cwd  string
	// Exe is the executable of the process as its link says, empty when it
	// could not be read
	Exe  string
	Args []string
}

// systemUser says whether the process runs as root or a system account, which
// the scan examines first: what a budget leaves out should be the processes of
// ordinary users.
func (p javaProc) systemUser() bool {
	return p.Uid >= 0 && p.Uid < 1000
}

// javaProcScript builds the script that reads the command lines of pids.
func javaProcScript(pids []int64) string {
	var sb strings.Builder
	sb.WriteString(javaProcScriptPrefix)
	for i, pid := range pids {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(strconv.FormatInt(pid, 10))
	}
	sb.WriteString(javaProcScriptSuffix)
	return sb.String()
}

// maxJavaLine is the longest line of the output that is read: the arguments of
// a process are up to 128 KiB each. A longer line is discarded to its end.
const maxJavaLine = 4 << 20

// maxJavaOutput is the most that is read of the output of the script, which is
// the sum of the command lines of the java processes of a host.
var maxJavaOutput int64 = 256 << 20

// maxJavaArgs is the most of the command line of one process that is read: the
// script cuts it one byte over, and a record that has more is dropped.
const maxJavaArgs = 1 << 20

// readJavaLine reads one line of at most maxJavaLine bytes, its newline
// included, and returns it without the newline and one carriage return before
// it, as bufio.ScanLines does.
// A longer line is read to its end and not kept, and over says so. A last line
// without a newline is a line.
func readJavaLine(r *bufio.Reader, buf []byte) (line []byte, over bool, err error) {
	buf = buf[:0]
	for {
		part, err := r.ReadSlice('\n')
		if !over {
			if len(buf)+len(part) > maxJavaLine {
				over, buf = true, buf[:0]
			} else {
				buf = append(buf, part...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && len(part) == 0 && len(buf) == 0 && !over {
			return nil, false, err
		}
		return bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")), over, nil
	}
}

// parseJavaProcs reads the output of javaProcScript. Only records of the
// requested pids are kept, each pid once.
//
// The output holds text that a user controls (the working directory, the
// executable and the arguments of a process can carry newlines and any other
// byte), so lines of it can look like frames, and the credential frame decides
// what a process may read. Nothing is filtered: the layout does not let a
// forged frame count. The script prints a record's credential first, before
// anything the process controls, and the parser takes it only there. A record
// that holds anything out of its place (a second credential, a frame out of
// order, a pid frame while it is open, a line that is neither frame nor
// argument, a line over maxJavaLine) is dropped, and so is a pid that has a
// second record: the real record of a pid is always printed, so a forged one is
// followed by it and drops the pid. A record that was forged for another pid
// ends up dropped by that pid's own record, and a record that has no credential
// frame, or an unreadable one, has an unknown user. A line that is too long, or
// arguments that are over maxJavaArgs, cost the record that holds them and
// nothing else. Output that ends inside a record loses that record only.
func parseJavaProcs(r io.Reader, pids []int64) []javaProc {
	procs, _ := parseJavaProcsCounted(r, pids)
	return procs
}

// parseJavaProcsCounted also says how many lines were over maxJavaLine.
func parseJavaProcsCounted(r io.Reader, pids []int64) (res []javaProc, overlong int) {
	want := map[int64]bool{}
	for _, pid := range pids {
		want[pid] = true
	}
	seen := map[int64]bool{}
	dropped := map[int64]bool{}
	var cur *javaProc
	argBytes := 0
	gotExe, gotCwd, gotUID, gotCred := false, false, false, false
	drop := func() {
		if cur != nil {
			dropped[cur.Pid] = true
		}
		cur = nil
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	for {
		b, over, err := readJavaLine(br, buf)
		if err != nil {
			// a record that is open at the end of the output is not complete,
			// and is not kept; the ones before it are
			break
		}
		buf = b[:0]
		if over {
			overlong++
			drop()
			continue
		}
		line := string(b)
		switch {
		case strings.HasPrefix(line, javaFramePid):
			drop()
			argBytes = 0
			gotExe, gotCwd, gotUID, gotCred = false, false, false, false
			if pid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFramePid), 10, 64); err == nil && want[pid] {
				if seen[pid] {
					dropped[pid] = true
				} else {
					seen[pid] = true
					cur = &javaProc{Pid: pid, Uid: -1}
				}
			}
		case cur == nil:
		case strings.HasPrefix(line, javaFrameCred) && !gotCred && !gotExe && !gotCwd && cur.Args == nil:
			gotCred = true
			cur.Cred = parseJavaCred(strings.TrimPrefix(line, javaFrameCred))
		case strings.HasPrefix(line, javaFrameExe) && !gotExe && !gotCwd && cur.Args == nil:
			gotExe = true
			cur.Exe = strings.TrimPrefix(line, javaFrameExe)
		case strings.HasPrefix(line, javaFrameCwd) && !gotCwd && cur.Args == nil:
			gotCwd = true
			cur.Cwd = strings.TrimPrefix(line, javaFrameCwd)
		case strings.HasPrefix(line, javaFrameUid) && gotCwd && !gotUID && cur.Args == nil:
			// the order of the examination only
			gotUID = true
			if uid, err := strconv.ParseInt(strings.TrimPrefix(line, javaFrameUid), 10, 64); err == nil && uid >= 0 {
				cur.Uid = uid
			}
		case line == javaFrameEnd:
			// the arguments end in an empty one of the script's own
			for len(cur.Args) > 0 && cur.Args[len(cur.Args)-1] == "" {
				cur.Args = cur.Args[:len(cur.Args)-1]
			}
			res = append(res, *cur)
			cur = nil
		case strings.HasPrefix(line, "+"):
			// the lines hold the command line and the empty argument of the script
			if argBytes += len(line); argBytes > maxJavaArgs+1 {
				overlong++
				drop()
				continue
			}
			cur.Args = append(cur.Args, line[1:])
		default:
			drop()
		}
	}
	res = slices.DeleteFunc(res, func(p javaProc) bool { return dropped[p.Pid] })
	return res, overlong
}

// javaServerBinaries returns an entry for every Java application server the
// java processes among bins run. It issues no command when none runs, and a
// command line that cannot be read is no failure: that process yields no
// entry.
func javaServerBinaries(conn shared.Connection, bins []Binary) []Binary {
	var pids []int64
	listed := map[int64]string{}
	for _, b := range bins {
		if executableName(b.Path) == "java" {
			pids = append(pids, b.Pids...)
			for _, pid := range b.Pids {
				listed[pid] = b.Path
			}
		}
	}
	if len(pids) == 0 {
		return nil
	}
	slices.Sort(pids)
	pids = slices.Compact(pids)

	cmd, err := runCommand(conn, javaProcScript(pids))
	if err != nil || cmd.ExitStatus != 0 {
		return nil
	}
	fs := conn.FileSystem()
	if fs == nil {
		return nil
	}
	out := &io.LimitedReader{R: cmd.Stdout, N: maxJavaOutput}
	procs, overlong := parseJavaProcsCounted(out, pids)
	if out.N <= 0 {
		// the records that were complete before the cap are kept
		log.Warn().Int64("limit", maxJavaOutput).Msg("running binaries: the command lines of the java processes are over the limit of what is read, the processes after it are not examined")
	}
	// A process that replaced its program since it was listed is not the one
	// that was listed: its command line is not what that program was started
	// with. The executable is compared as the listing compared it.
	exeMismatch, setidExe := 0, 0
	procs = slices.DeleteFunc(procs, func(p javaProc) bool {
		exe, _ := strings.CutSuffix(p.Exe, deletedSuffix)
		if exe == "" || exe != listed[p.Pid] {
			exeMismatch++
			return true
		}
		return false
	})
	// A program that runs with the identity of its file, not of its caller, is
	// not told by the status of the process from what it does with it.
	setid := map[string]bool{}
	procs = slices.DeleteFunc(procs, func(p javaProc) bool {
		path := listed[p.Pid]
		v, ok := setid[path]
		if !ok {
			fi, err := fs.Stat(path)
			v = err == nil && fi.Mode()&(iofs.ModeSetuid|iofs.ModeSetgid) != 0
			setid[path] = v
		}
		if v {
			setidExe++
		}
		return v
	})
	// one reader for the scan: 40 JVMs of one Tomcat read its files once
	j := newJavaFS(fs)
	j.overlong, j.exeMismatch, j.setidExe = overlong, exeMismatch, setidExe
	return hostedJavaServers(j, procs)
}

// hostedJavaServers groups the servers the processes run by that archive:
// the JVMs of one installation are one entry. An entry without the digest of
// the archive it names is not reported. The processes of root and the system
// users are examined first, then the others, each group in pid order, so that
// when a budget of the scan runs out it leaves out the ordinary users' JVMs.
// What is left out is counted and logged once.
func hostedJavaServers(fs *javaFS, procs []javaProc) []Binary {
	procs = slices.Clone(procs)
	slices.SortStableFunc(procs, func(a, b javaProc) int {
		if a.systemUser() != b.systemUser() {
			if a.systemUser() {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Pid, b.Pid)
	})
	byEntry := map[string]*Binary{}
	var order []string
	skipped := 0
	for i, p := range procs {
		if fs.spent() {
			skipped += len(procs) - i
			break
		}
		// the access state of the previous process is not this one's
		fs.as(p.Cred)
		entry, id, ok := matchJavaServer(fs, p)
		if fs.acc.unknownUser {
			fs.unknownUsers++
		}
		// the archives of this installation are not needed any more: their
		// entries are kept, their bytes are not
		_, known := byEntry[entry]
		fs.release(ok && (known || len(byEntry) < maxHostedInstallations))
		fs.settleLarge(ok, entry)
		if !ok {
			if fs.spent() {
				// the budget ran out in the middle of this process
				skipped += len(procs) - i
				break
			}
			continue
		}
		b, ok := byEntry[entry]
		if !ok {
			if len(byEntry) >= maxHostedInstallations {
				fs.hit("installations")
				skipped++
				continue
			}
			b = &Binary{Path: entry, Hosted: &id, Digest: fs.digests[entry]}
			byEntry[entry] = b
			order = append(order, entry)
		}
		if !slices.Contains(b.Pids, p.Pid) {
			b.Pids = append(b.Pids, p.Pid)
		}
	}
	switch {
	case skipped > 0:
		log.Warn().Int("skipped", skipped).Int("archives", fs.largeDropped).Str("limit", fs.limit).
			Int("unknown_users", fs.unknownUsers).Int("unknown_owners", fs.unknownOwners).Int("overlong_records", fs.overlong).Int("exe_mismatch", fs.exeMismatch).Int("setid_exe", fs.setidExe).
			Msg("running binaries: Java server detection stopped at a limit of the scan, the remaining JVMs get no hosted entry")
	case fs.largeDropped > 0:
		log.Warn().Int("archives", fs.largeDropped).Str("limit", "large-archives").
			Int("unknown_users", fs.unknownUsers).Int("unknown_owners", fs.unknownOwners).Int("overlong_records", fs.overlong).Int("exe_mismatch", fs.exeMismatch).Int("setid_exe", fs.setidExe).
			Msg("running binaries: an archive over the size of an ordinary one was not read: a scan reads one such archive, and gives up after two that fail")
	case fs.unknownUsers > 0 || fs.unknownOwners > 0 || fs.overlong > 0 || fs.exeMismatch > 0 || fs.setidExe > 0:
		log.Warn().Int("unknown_users", fs.unknownUsers).Int("unknown_owners", fs.unknownOwners).Int("overlong_records", fs.overlong).Int("exe_mismatch", fs.exeMismatch).Int("setid_exe", fs.setidExe).
			Msg("running binaries: Java server detection skipped what it could not tell the user of a process may read (processes whose user is not known, paths whose owner is not known) or lines of the process listing that were too long, or processes whose executable is not the one they were listed with or is set-id")
	}
	res := make([]Binary, 0, len(order))
	for _, entry := range order {
		b := byEntry[entry]
		slices.Sort(b.Pids)
		res = append(res, *b)
	}
	return res
}

const (
	vendorApache    = "Apache Software Foundation"
	vendorEclipse   = "Eclipse Foundation"
	tomcatMain      = "org.apache.catalina.startup.Bootstrap"
	jbossModules    = "jboss-modules.jar"
	jbossProduct    = "modules/system/layers/base/org/jboss/as/product/main"
	libertyLauncher = "bin/tools/ws-server.jar"
)

// matchJavaServer decides whether the process runs a known Java application
// server. It returns the archive of the installation that identifies its
// release, which the entry is reported at, and what the installation identifies
// as. Order matters: TomEE is a Tomcat with an agent.
func matchJavaServer(fs *javaFS, p javaProc) (entry string, id Identity, ok bool) {
	if len(p.Args) < 2 {
		return "", Identity{}, false
	}
	fs.as(p.Cred)
	l := parseLaunch(p.Args[1:])
	// an @argfile may hold the main class or the archive: not read
	if l.argfile {
		return "", Identity{}, false
	}
	for _, match := range []func(*javaFS, javaProc, launch) (string, Identity, bool){
		matchTomEE, matchTomcat, matchWildFly, matchJetty, matchGlassFish, matchOpenLiberty,
		// These are recognised by their main class or a launcher jar of their
		// own, which no rule above shares, so their order among themselves does
		// not matter: OpenSearch and Elasticsearch have different main classes
		// and each needs the manifest key of its own product in the jar.
		matchOpenSearch, matchElasticsearch, matchGraylog, matchKafka, matchKeycloak,
	} {
		if entry, id, ok := match(fs, p, l); ok {
			// The entry is reported with the digest of the archive that proved
			// it: an ordinary archive was hashed when it was read, a large one
			// is hashed now that it is proven; one that was not read has none.
			if !fs.hashLarge(entry) || fs.digests[entry] == "" {
				return "", Identity{}, false
			}
			return entry, id, true
		}
	}
	return "", Identity{}, false
}

// resolvePath makes p absolute against the working directory. A relative
// path with no working directory is unknown.
func resolvePath(cwd, p string) (string, bool) {
	if p == "" {
		return "", false
	}
	if !path.IsAbs(p) {
		if cwd == "" {
			return "", false
		}
		p = path.Join(cwd, p)
	}
	return path.Clean(p), true
}

// lastProperty returns the value of the last -Dname=value argument.
func lastProperty(args []string, name string) (string, bool) {
	prefix := "-D" + name + "="
	for _, a := range slices.Backward(args) {
		if v, ok := strings.CutPrefix(a, prefix); ok {
			return v, true
		}
	}
	return "", false
}

// modulePath returns the value of the only --module-path (-p) option in the
// options of the launcher, in the forms "--module-path <v>", "--module-path=<v>"
// and "-p <v>". The value of any other option that takes a separate one is
// skipped the way parseLaunch does (javaValueOptions), so a "-p" that is the
// value of --add-modules or of -cp is not an option. A value with several
// elements, or several options, are no single directory: not found.
func modulePath(opts []string) (string, bool) {
	var found []string
	for i := 0; i < len(opts); i++ {
		a := opts[i]
		switch {
		case a == "--module-path" || a == "-p":
			if i+1 < len(opts) {
				found = append(found, opts[i+1])
			}
			i++
		case strings.HasPrefix(a, "--module-path="):
			found = append(found, strings.TrimPrefix(a, "--module-path="))
		case slices.Contains(javaValueOptions, a):
			i++
		}
	}
	if len(found) != 1 || found[0] == "" || strings.Contains(found[0], ":") {
		return "", false
	}
	return found[0], true
}

// optionValue returns the argument that follows the first of the options.
func optionValue(args []string, options ...string) (string, bool) {
	for i, a := range args {
		if slices.Contains(options, a) && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

// tomcatHome is the installation of a Tomcat that Bootstrap starts: the
// catalina.home property, or the directory above bin/bootstrap.jar of the
// class path. Not catalina.base, which holds only the instance's own
// configuration.
func tomcatHome(p javaProc, l launch) (string, bool) {
	if l.class != tomcatMain {
		return "", false
	}
	if v, ok := lastProperty(l.opts, "catalina.home"); ok && v != "" {
		return resolvePath(p.Cwd, v)
	}
	cp, _ := optionValue(l.opts, "-classpath", "-cp", "--class-path")
	for _, elem := range strings.Split(cp, ":") {
		if !strings.HasSuffix(elem, "bin/bootstrap.jar") {
			continue
		}
		if abs, ok := resolvePath(p.Cwd, elem); ok && path.Base(path.Dir(abs)) == "bin" {
			return path.Dir(path.Dir(abs)), true
		}
	}
	return "", false
}

func matchTomEE(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	home, ok := tomcatHome(p, l)
	if !ok {
		return "", Identity{}, false
	}
	agent := path.Join(home, "lib/openejb-javaagent.jar")
	if !slices.ContainsFunc(l.opts, func(a string) bool {
		v, ok := strings.CutPrefix(a, "-javaagent:")
		if !ok {
			return false
		}
		v, _, _ = strings.Cut(v, "=")
		abs, ok := resolvePath(p.Cwd, v)
		return ok && abs == agent
	}) && !fs.regular(agent) {
		return "", Identity{}, false
	}

	id := Identity{Name: "tomee", Vendor: vendorApache}
	// The version of openejb-core is TomEE's in the releases observed
	// (10.3.0), but very old TomEE 1.x shipped an openejb-core numbered
	// differently. So it only counts when a tomee-catalina jar of the same
	// version sits beside it (tomee-catalina-10.3.0.jar is there in 10.3.0);
	// otherwise the entry is tomee with no version. The entry is that
	// tomee-catalina jar, which identifies the release; without it there is
	// nothing release-specific to report, and the entry falls back to
	// bin/bootstrap.jar so that it still exists.
	lib := path.Join(home, "lib")
	core := ""
	for _, n := range fs.readDir(lib) {
		if strings.HasPrefix(n, "openejb-core") && strings.HasSuffix(n, ".jar") && !strings.Contains(n, "-sources") && !strings.Contains(n, "-tests") {
			core = n
			break
		}
	}
	version := ""
	if v := openejbCoreVersion.FindStringSubmatch(core); v != nil {
		version = v[1]
	} else if core != "" {
		version = fs.jarManifest(path.Join(lib, core))["implementation-version"]
	}
	// The entry is hashed, so it must have been opened as an archive and be
	// what it is named: tomee-catalina has a TomEE title, and the bootstrap.jar
	// of the fallback starts Tomcat's Bootstrap.
	if version != "" {
		tc := path.Join(lib, "tomee-catalina-"+version+".jar")
		if strings.HasPrefix(fs.jarManifest(tc)["implementation-title"], "TomEE") {
			id.setVersion(version)
			return tc, id, true
		}
	}
	boot := path.Join(home, "bin/bootstrap.jar")
	if fs.jarManifest(boot)["main-class"] != tomcatMain {
		return "", Identity{}, false
	}
	return boot, id, true
}

var openejbCoreVersion = regexp.MustCompile(`^openejb-core-(\d.*)\.jar$`)

func matchTomcat(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	home, ok := tomcatHome(p, l)
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: "tomcat", Vendor: vendorApache}
	catalina := path.Join(home, "lib/catalina.jar")
	const serverInfo = "org/apache/catalina/util/ServerInfo.properties"
	ents := fs.jarEntries(catalina, "META-INF/MANIFEST.MF", serverInfo)
	mf := parseManifest(ents["META-INF/MANIFEST.MF"])
	info, hasInfo := ents[serverInfo]
	// the archive is hashed: it must be Tomcat's catalina.jar
	if mf["implementation-title"] != "Apache Tomcat" && !hasInfo {
		return "", Identity{}, false
	}
	if mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if hasInfo {
		// 9.0.125.0: the fourth component is not part of the release
		parts := strings.Split(parseProperties(info)["server.number"], ".")
		if len(parts) > 3 {
			parts = parts[:3]
		}
		id.setVersion(strings.Join(parts, "."))
	}
	return catalina, id, true
}

func matchWildFly(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar := l.jar
	if jar == "" || path.Base(jar) != jbossModules {
		return "", Identity{}, false
	}
	jar, ok := resolvePath(p.Cwd, jar)
	if !ok {
		return "", Identity{}, false
	}
	home := path.Dir(jar)
	if v, ok := lastProperty(l.opts, "jboss.home.dir"); ok && v != "" {
		home, ok = resolvePath(p.Cwd, v)
		if !ok {
			return "", Identity{}, false
		}
	} else if v, ok := optionValue(l.app, "-jboss-home"); ok {
		if home, ok = resolvePath(p.Cwd, v); !ok {
			return "", Identity{}, false
		}
	}

	id := Identity{Name: "wildfly", Vendor: "Red Hat"}
	// Not the jars under org/jboss/as/version or org/jboss/as/server: they
	// carry the version of WildFly Core, 34.0.1 inside WildFly 42.0.1.
	mf, entry := wildflyProductManifest(fs, path.Join(home, jbossProduct))
	// Without a product module that says WildFly it is a bare WildFly Core or
	// a rebrand, and not named wildfly.
	if name, ok := mf["jboss-product-release-name"]; !ok || !strings.HasPrefix(name, "WildFly") {
		return "", Identity{}, false
	}
	id.setVersion(mf["jboss-product-release-version"])
	return entry, id, true
}

// wildflyProductManifest is the manifest of the product module and the file
// it came from, which is the entry: a plain file in WildFly 26, which has no
// archive of its own for the product version, and the manifest of the single
// jar in the module since 42 (wildfly-feature-pack-product-conf-42.0.1.Final.jar).
//
// The plain file is read through whatever the last path component is: a symlink
// there is followed. That is accepted: the file must itself be a WildFly
// product manifest with a release line for the entry to exist, and what it
// shows is that line's version and the file's digest, so a link to a root-only
// file that is not one yields nothing, and a link to one that is says what that
// file says. Refusing the link would drop installations whose packagers link
// the module's manifest.
func wildflyProductManifest(fs *javaFS, dir string) (map[string]string, string) {
	plain := path.Join(dir, "dir/META-INF/MANIFEST.MF")
	if b, ok := fs.readFile(plain); ok {
		return parseManifest(b), plain
	}
	var jars []string
	for _, n := range fs.readDir(dir) {
		if strings.HasSuffix(n, ".jar") && fs.regular(path.Join(dir, n)) {
			jars = append(jars, n)
		}
	}
	if len(jars) != 1 {
		return nil, ""
	}
	jar := path.Join(dir, jars[0])
	return fs.jarManifest(jar), jar
}

func matchJetty(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar := l.jar
	if jar == "" || path.Base(jar) != "start.jar" {
		return "", Identity{}, false
	}
	// Solr starts its own copy of Jetty this way
	if _, solr := lastProperty(l.opts, "solr.install.dir"); solr {
		return "", Identity{}, false
	}
	jar, ok := resolvePath(p.Cwd, jar)
	if !ok {
		return "", Identity{}, false
	}
	home := path.Dir(jar)
	versionTxt, ok := fs.readFile(path.Join(home, "VERSION.txt"))
	if !ok {
		return "", Identity{}, false
	}
	if !slices.ContainsFunc(fs.readDir(path.Join(home, "lib")), func(n string) bool {
		return strings.HasPrefix(n, "jetty-server-") && strings.HasSuffix(n, ".jar")
	}) {
		return "", Identity{}, false
	}

	// the launcher is hashed: it must be Jetty's
	mf := fs.jarManifest(jar)
	if mf["main-class"] != "org.eclipse.jetty.start.Main" {
		return "", Identity{}, false
	}
	id := Identity{Name: "jetty", Vendor: vendorEclipse}
	if mf["implementation-version"] != "" {
		id.setVersion(mf["implementation-version"])
	} else if first, _, _ := strings.Cut(string(versionTxt), "\n"); first != "" {
		// "12.1.16 - 27 November 2026". Older release files start with
		// "jetty-9.4.53.v2023... - date"; that form is not observed on a
		// real installation.
		if f := strings.Fields(first); len(f) > 0 {
			id.setVersion(strings.TrimPrefix(f[0], "jetty-"))
		}
	}
	return jar, id, true
}

func matchGlassFish(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	root, ok := lastProperty(l.opts, "com.sun.aas.installRoot")
	if !ok {
		return "", Identity{}, false
	}
	root, ok = resolvePath(p.Cwd, root)
	if !ok || path.Base(root) != "glassfish" {
		return "", Identity{}, false
	}
	props, ok := fs.readFile(path.Join(root, "config/branding/glassfish-version.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	entry := path.Join(root, "modules/glassfish.jar") // Payara

	switch {
	// Payara: product_name=Payara Server, with the release in three keys
	case strings.HasPrefix(kv["product_name"], "Payara"):
		id := Identity{Name: "payara", Vendor: "Payara Foundation"}
		mf := fs.jarManifest(entry)
		if !glassfishBootstrap(mf) {
			return "", Identity{}, false
		}
		id.setVersion(payaraVersion(kv, mf))
		return entry, id, true
	// Eclipse GlassFish 6 and earlier: product_name=Eclipse GlassFish, or
	// "GlassFish Server Open Source Edition" in 5, with the release in three
	// keys as Payara has them
	case strings.Contains(kv["product_name"], "GlassFish"):
		return glassfishEntry(fs, root, Identity{Name: "glassfish", Vendor: vendorEclipse}, brandingVersion(kv))
	// Eclipse GlassFish 7: product.name=Eclipse GlassFish
	case strings.Contains(kv["product.name"], "GlassFish"):
		return glassfishEntry(fs, root, Identity{Name: "glassfish", Vendor: vendorEclipse}, kv["product.version"])
	}
	return "", Identity{}, false
}

// glassfishEntry is the entry of a GlassFish installation: the glassfish.jar
// that starts it, proven by its main class. GlassFish 7.1.1 has no
// modules/glassfish.jar: the JVM runs from lib/bootstrap (--module-path),
// which holds glassfish.jar. The modules/ location is the older layout.
func glassfishEntry(fs *javaFS, root string, id Identity, version string) (string, Identity, bool) {
	boot := path.Join(root, "lib/bootstrap/glassfish.jar")
	if !fs.regular(boot) {
		boot = path.Join(root, "modules/glassfish.jar")
	}
	if !glassfishBootstrap(fs.jarManifest(boot)) {
		return "", Identity{}, false
	}
	id.setVersion(version)
	return boot, id, true
}

// brandingVersion is the release the branding file of GlassFish 5 and 6 and
// of Payara gives in three keys: 5.1.0, 6.2.5, and for Payara the release
// number 6.2024.12.
func brandingVersion(kv map[string]string) string {
	if kv["major_version"] == "" || kv["minor_version"] == "" || kv["update_version"] == "" {
		return ""
	}
	return kv["major_version"] + "." + kv["minor_version"] + "." + kv["update_version"]
}

// osgiRelease is the form of the Bundle-Version of Payara 6's glassfish.jar for
// a release of 2023 and after: 6.10.0 for 6.2023.12, 6.21.0 for 6.2024.11,
// 6.22.0 for 6.2024.12, 6.23.0 for 6.2025.1. It is the number of Payara's
// internal module, not the release, so a vulnerability matched against it
// would be matched against the wrong release.
var osgiRelease = regexp.MustCompile(`^\d+\.\d{1,3}\.0$`)

// payaraVersion is the release of a Payara installation. The branding file
// says it in the form Payara publishes (6.2024.12). The Bundle-Version of the
// jar is the same only for some releases (5.2022.5, 6.2025.11), so it is used
// only when the branding file has no release and it is not of the form of the
// module's own number; otherwise there is no version.
func payaraVersion(kv, mf map[string]string) string {
	if v := brandingVersion(kv); v != "" {
		return v
	}
	if v := mf["bundle-version"]; v != "" && !osgiRelease.MatchString(v) {
		return v
	}
	return ""
}

// glassfishBootstrap says whether a manifest is that of the glassfish.jar that
// starts GlassFish and Payara (com.sun.enterprise.glassfish.bootstrap.ASMain or
// GlassFishMain).
func glassfishBootstrap(mf map[string]string) bool {
	return strings.HasPrefix(mf["main-class"], "com.sun.enterprise.glassfish.bootstrap.")
}

func matchOpenLiberty(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	jar, ok := resolvePath(p.Cwd, l.jar)
	if !ok || !strings.HasSuffix(jar, "/"+libertyLauncher) {
		return "", Identity{}, false
	}
	home := path.Dir(path.Dir(path.Dir(jar)))
	props, ok := fs.readFile(path.Join(home, "lib/versions/openliberty.properties"))
	if !ok {
		return "", Identity{}, false
	}
	kv := parseProperties(props)
	if kv["com.ibm.websphere.productId"] != "io.openliberty" {
		return "", Identity{}, false
	}
	// The entry is the launcher: no archive that identifies the release was
	// verified for Open Liberty.
	// WebSphere Liberty, the commercial edition, may carry the same properties
	// file and would then be reported as open-liberty. Not observed.
	// the launcher is hashed: it must be the kernel boot jar
	if !strings.HasPrefix(fs.jarManifest(jar)["bundle-symbolicname"], "com.ibm.ws.kernel.boot") {
		return "", Identity{}, false
	}
	id := Identity{Name: "open-liberty", Vendor: "IBM"}
	id.setVersion(kv["com.ibm.websphere.productVersion"])
	return jar, id, true
}

// agreedVersion picks the version of a product that several files carry. A
// source that is empty does not count against the others, and sources that
// differ say nothing: a file that was replaced or copied from another release
// is not evidence.
func agreedVersion(vs ...string) string {
	res := ""
	for _, v := range vs {
		switch v = strings.TrimSpace(v); {
		case v == "":
		case res == "":
			res = v
		case res != v:
			return ""
		}
	}
	return res
}

// versionedJar finds the single file of dir that is named prefix, a version and
// ".jar" and whose manifest has the key, which names the product that built
// it. A directory with none or with two of them has no archive that identifies
// the release. It returns the path, the manifest and the version of the name.
func versionedJar(fs *javaFS, dir, prefix, manifestKey string) (string, map[string]string, string, bool) {
	var found, ver string
	var mf map[string]string
	candidates := 0
	for _, n := range fs.readDir(dir) {
		rest, ok := strings.CutPrefix(n, prefix)
		v, isJar := strings.CutSuffix(rest, ".jar")
		if !ok || !isJar || v == "" || v[0] < '0' || v[0] > '9' {
			continue
		}
		// a directory the command line names may hold any number of them: an
		// installation has one
		if candidates++; candidates > 3 {
			return "", nil, "", false
		}
		m := fs.jarManifest(path.Join(dir, n))
		if m[manifestKey] == "" {
			continue
		}
		if found != "" {
			return "", nil, "", false
		}
		found, ver, mf = path.Join(dir, n), v, m
	}
	return found, mf, ver, found != ""
}

// matchSearchEngine recognises OpenSearch and Elasticsearch. The JVM starts the
// server's own main class (the class path form of OpenSearch and Elasticsearch
// up to 7, the module form of Elasticsearch since 8) and the installation is
// named by the -D<prefix>.path.home property. Every launcher sets that
// property; the home is trusted only when lib/ holds the server jar of the
// product (opensearch-<version>.jar), which carries the product's own
// X-Compile-<Product>-Version key. Graylog embeds a client library of either
// product but runs neither main class, and Elasticsearch is not OpenSearch: the
// main class, the property and the manifest key all differ.
func matchSearchEngine(fs *javaFS, p javaProc, l launch, classes []string, homeProperty, jarPrefix, manifestKey, name, vendor string) (string, Identity, bool) {
	if !slices.Contains(classes, l.class) {
		return "", Identity{}, false
	}
	home, ok := lastProperty(l.opts, homeProperty)
	if !ok {
		// Elasticsearch 8.3 to 8.19.4 and 9.0 start the server JVM in module form
		// without -Des.path.home (the launcher keeps it in its own process and
		// hands it over on standard input): the one module path is the lib/
		// directory of the home. The versioned server jar with the manifest key of
		// the product still has to be in it.
		mp, found := modulePath(l.opts)
		if !found || !strings.Contains(l.class, "/") {
			return "", Identity{}, false
		}
		lib, ok := resolvePath(p.Cwd, mp)
		if !ok || path.Base(lib) != "lib" {
			return "", Identity{}, false
		}
		home = path.Dir(lib)
	}
	home, ok = resolvePath(p.Cwd, home)
	if !ok {
		return "", Identity{}, false
	}
	jar, mf, nameVersion, ok := versionedJar(fs, path.Join(home, "lib"), jarPrefix, manifestKey)
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: name, Vendor: vendor}
	// the manifest of the server jar; the name of the file confirms it
	id.setVersion(agreedVersion(firstNonEmpty(mf["implementation-version"], mf[manifestKey]), nameVersion))
	return jar, id, true
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func matchOpenSearch(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	return matchSearchEngine(fs, p, l, []string{"org.opensearch.bootstrap.OpenSearch"},
		"opensearch.path.home", "opensearch-", "x-compile-opensearch-version", "opensearch", "OpenSearch")
}

func matchElasticsearch(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	return matchSearchEngine(fs, p, l,
		[]string{"org.elasticsearch.bootstrap.Elasticsearch", "org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch"},
		"es.path.home", "elasticsearch-", "x-compile-elasticsearch-version", "elasticsearch", "Elastic")
}

// matchGraylog recognises the Graylog server: java -jar .../graylog.jar server.
// The Graylog data node is graylog-datanode.jar and not this; the OpenSearch it
// starts is an OpenSearch process of its own. The packages and the container
// image put options between -jar and the archive, which parseLaunch skips. graylog.jar
// names no version, so the entry is that file, proven by the Main-Class of its
// manifest, and the version is read from the archive's version.properties
// (project.version). Without that entry the server is reported with no version:
// the plugin jars beside it are no second source, as files left from an upgrade
// name a release that does not run.
func matchGraylog(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	if l.jar == "" || path.Base(l.jar) != "graylog.jar" || len(l.app) == 0 || l.app[0] != "server" {
		return "", Identity{}, false
	}
	jar, ok := resolvePath(p.Cwd, l.jar)
	if !ok {
		return "", Identity{}, false
	}
	entries := fs.jarEntries(jar, "META-INF/MANIFEST.MF", "version.properties")
	if mf := parseManifest(entries["META-INF/MANIFEST.MF"]); mf["main-class"] != "org.graylog2.bootstrap.Main" {
		return "", Identity{}, false
	}
	id := Identity{Name: "graylog", Vendor: "Graylog"}
	id.setVersion(parseProperties(entries["version.properties"])["project.version"])
	return jar, id, true
}

// kafkaMainClassEntry is the class kafka.Kafka that the broker jar holds.
const kafkaMainClassEntry = "kafka/Kafka.class"

// apacheKafkaVersion is the version of an Apache Kafka release: 3.9.2, 4.4.0,
// 0.10.2.1, 4.0.0-rc1.
var apacheKafkaVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(\.\d+)?(-rc\d+)?$`)

// confluentKafkaVersion is the version of the community build of the Confluent
// Platform: 7.9.0-ccs.
var confluentKafkaVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(\.\d+)?-ccs$`)

var kafkaServerJar = regexp.MustCompile(`^kafka_\d+\.\d+-(\d[^/]*)\.jar$`)

// kafkaLibDir says whether a directory is where a Kafka distribution keeps its
// libraries: libs/ of the Apache tarball, or share/java/kafka/ of the
// Confluent Platform packages (verified on confluent-kafka 7.9.0: the broker
// runs with the class path <prefix>/share/java/kafka/* and holds
// kafka_2.13-7.9.0-ccs.jar there, with the manifest "Version: 7.9.0-ccs").
func kafkaLibDir(dir string) bool {
	return path.Base(dir) == "libs" || strings.HasSuffix(dir, "/share/java/kafka")
}

// matchKafka recognises a Kafka broker: the main class kafka.Kafka, which both
// the ZooKeeper and the KRaft start run. A ZooKeeper, a Connect worker or an
// application that has the Kafka client jars on its class path runs another
// main class. The home is where the class path puts the libraries (a directory
// libs/ with the entries kafka_<scala>-<version>.jar, or share/java/kafka/ of
// a Confluent Platform package), not the -Dkafka.logs.dir
// property, which often points to /var/log.
func matchKafka(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	if l.class != "kafka.Kafka" {
		return "", Identity{}, false
	}
	cp, _ := optionValue(l.opts, "-classpath", "-cp", "--class-path")
	tried := map[string]bool{}
	for elem := range strings.SplitSeq(cp, ":") {
		abs, ok := resolvePath(p.Cwd, elem)
		if !ok {
			continue
		}
		// "libs/*" and "libs/kafka-clients-4.4.0.jar" both name the directory
		dir := path.Dir(abs)
		if kafkaLibDir(abs) {
			dir = abs
		}
		if !kafkaLibDir(dir) || tried[dir] || len(tried) >= 8 {
			continue
		}
		tried[dir] = true
		var jar, nameVersion string
		for _, n := range fs.readDir(dir) {
			if m := kafkaServerJar.FindStringSubmatch(n); m != nil && !strings.Contains(m[1], "-test") && !strings.Contains(m[1], "-sources") && !strings.Contains(m[1], "-javadoc") {
				if jar != "" {
					jar = "" // two broker jars: not an installation
					break
				}
				jar, nameVersion = path.Join(dir, n), m[1]
			}
		}
		if jar == "" {
			continue
		}
		// The jar is hashed, so it must have been opened as an archive and be
		// the broker's: a manifest with "Version:" alone is what any Scala
		// library jar carries, so the archive must also hold the class of the
		// main class the process runs, kafka/Kafka.class (a class file starts
		// with the magic 0xCAFEBABE). Both kafka_2.13-3.9.2.jar and
		// kafka_2.13-4.4.0.jar do; the file name only confirms the version.
		entries := fs.jarEntries(jar, "META-INF/MANIFEST.MF", kafkaMainClassEntry)
		if !bytes.HasPrefix(entries[kafkaMainClassEntry], []byte{0xCA, 0xFE, 0xBA, 0xBE}) {
			continue
		}
		manifestVersion := parseManifest(entries["META-INF/MANIFEST.MF"])["version"]
		// Apache Kafka numbers its releases 3.9.2, 4.4.0, 4.0.0-rc1 or 0.10.2.1.
		// The community build of the Confluent Platform adds -ccs (7.9.0-ccs): it
		// is not Apache Kafka 7.9.0, which a comparison with the ranges of
		// Apache's advisories would read as newer than all of them, so it is
		// reported as its own product, wherever its jar is. Any other version
		// (another vendor's suffix such as 7.9.0-ce, a snapshot) is not claimed
		// as Apache Kafka: the jar is not reported. Verified for -ccs on
		// confluent-kafka 7.9.0; the -ce build of confluent-server is not.
		id := Identity{Name: "kafka", Vendor: vendorApache}
		switch {
		case apacheKafkaVersion.MatchString(manifestVersion):
		case confluentKafkaVersion.MatchString(manifestVersion):
			id = Identity{Name: "confluent-kafka", Vendor: "Confluent"}
		default:
			continue
		}
		id.setVersion(agreedVersion(manifestVersion, nameVersion))
		return jar, id, true
	}
	return "", Identity{}, false
}

var keycloakServerJar = regexp.MustCompile(`^org\.keycloak\.keycloak-quarkus-server-(\d[^/]*)\.jar$`)

// matchKeycloak recognises the Quarkus distribution of Keycloak. A Quarkus
// application starts with io.quarkus.bootstrap.runner.QuarkusEntryPoint, so the
// main class alone says nothing: the installation named by -Dkc.home.dir (or
// the directory above lib/quarkus-run.jar) must hold the Keycloak server
// module, lib/lib/main/org.keycloak.keycloak-quarkus-server-<version>.jar, which
// is the entry, and version.txt.
func matchKeycloak(fs *javaFS, p javaProc, l launch) (string, Identity, bool) {
	if l.class != "io.quarkus.bootstrap.runner.QuarkusEntryPoint" {
		return "", Identity{}, false
	}
	home := ""
	if v, ok := lastProperty(l.opts, "kc.home.dir"); ok && v != "" {
		home, _ = resolvePath(p.Cwd, v)
	} else {
		cp, _ := optionValue(l.opts, "-classpath", "-cp", "--class-path")
		for elem := range strings.SplitSeq(cp, ":") {
			if abs, ok := resolvePath(p.Cwd, elem); ok && strings.HasSuffix(abs, "/lib/quarkus-run.jar") {
				home = path.Dir(path.Dir(abs))
				break
			}
		}
	}
	if home == "" {
		return "", Identity{}, false
	}
	dir := path.Join(home, "lib/lib/main")
	var jar, nameVersion string
	for _, n := range fs.readDir(dir) {
		if m := keycloakServerJar.FindStringSubmatch(n); m != nil {
			if jar != "" {
				return "", Identity{}, false
			}
			jar, nameVersion = path.Join(dir, n), m[1]
		}
	}
	if jar == "" {
		return "", Identity{}, false
	}
	// The server module is hashed: it must have been opened as an archive and
	// say which Maven module it is (the manifest of 26.8.4 carries nothing that
	// names the product).
	const pom = "META-INF/maven/org.keycloak/keycloak-quarkus-server/pom.properties"
	pomProps, ok := fs.jarEntry(jar, pom)
	if !ok {
		return "", Identity{}, false
	}
	pomKV := parseProperties(pomProps)
	if pomKV["groupId"] != "org.keycloak" || pomKV["artifactId"] != "keycloak-quarkus-server" {
		return "", Identity{}, false
	}
	// "Keycloak - Version 26.8.4"
	versionTxt, ok := fs.readFile(path.Join(home, "version.txt"))
	if !ok {
		return "", Identity{}, false
	}
	first, _, _ := strings.Cut(string(versionTxt), "\n")
	v, ok := strings.CutPrefix(strings.TrimSpace(first), "Keycloak - Version ")
	if !ok {
		return "", Identity{}, false
	}
	id := Identity{Name: "keycloak", Vendor: "Red Hat"}
	id.setVersion(agreedVersion(v, pomKV["version"], nameVersion))
	return jar, id, true
}

// javaValueOptions are the options of the java launcher whose value may be the
// next argument (the launcher's own list of options that accept a space: the
// class path, the module options and --source). Options with a value joined by
// "=" or ":" need no entry.
var javaValueOptions = []string{
	"-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
	"--add-modules", "--limit-modules", "--add-opens", "--add-exports", "--add-reads", "--patch-module",
	"--enable-native-access", "-d", "--describe-module", "--source",
}

// launch is what the arguments of a java command line start: the options of
// the launcher, then one archive (-jar) or one main class, then the arguments
// of the application. Only the options are the JVM's: a -D or -jar after the
// main class belongs to the application.
type launch struct {
	// opts are the arguments before the archive or the main class
	opts []string
	// jar is the archive -jar starts, empty when it starts a class
	jar string
	// class is the main class, or module/class for a module, empty when the
	// archive is started or the target is not known
	class string
	// app are the arguments after the archive or the main class
	app []string
	// argfile is set when an @argfile precedes the target: its content may hold
	// the main class or the archive, and it is not read.
	argfile bool
}

// parseLaunch reads a command line the way the java launcher does. The
// launcher takes the first argument that is not an option (nor the value of
// one that has a separate value) for the main class, or, after -jar, for the
// archive: the packages' start scripts put options after -jar
// (java -jar -Dgraylog2.installation_source=deb graylog.jar server), and
// java com.example.Launcher -jar x.jar starts Launcher.
func parseLaunch(args []string) launch {
	var l launch
	jarMode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-jar":
			jarMode = true
		case a == "-m" || a == "--module":
			if i+1 < len(args) {
				l.class, l.opts, l.app = args[i+1], args[:i], args[i+2:]
			} else {
				l.opts = args
			}
			return l
		case strings.HasPrefix(a, "--module="):
			l.class, l.opts, l.app = strings.TrimPrefix(a, "--module="), args[:i], args[i+1:]
			return l
		case strings.HasPrefix(a, "@"):
			l.argfile, l.opts = true, args[:i]
			return l
		case slices.Contains(javaValueOptions, a):
			i++
		case a == "":
			// not an option: the launcher takes it for the main class, which
			// is no class, so nothing is started that is known
			l.opts, l.app = args[:i], args[i+1:]
			return l
		case strings.HasPrefix(a, "-"):
		default:
			l.opts, l.app = args[:i], args[i+1:]
			if jarMode {
				l.jar = a
			} else {
				l.class = a
			}
			return l
		}
	}
	l.opts = args
	return l
}

// setVersion records a version read from the installation. An empty one
// leaves the identity without version and source.
func (id *Identity) setVersion(v string) {
	if v = strings.TrimSpace(v); v != "" {
		id.Version = v
		id.VersionSource = SourceInstallMetadata
	}
}

// fsKind is how a file system reads a path, which decides whether a path from
// a command line may be read and how.
type fsKind int

const (
	// fsOther reads a path in full with no bound (the container API, scp) or
	// is unknown: a command-line path is not read.
	fsOther fsKind = iota
	// fsLocal is the scanner's own disk
	fsLocal
	// fsSFTP reads at an offset through SFTP
	fsSFTP
	// fsCat reads through a command; a read is bounded by head -c
	fsCat
	// fsMemory is an in-memory file system, which the tests use
	fsMemory
)

func kindOf(fs afero.Fs) fsKind {
	switch fs.(type) {
	case *afero.OsFs:
		return fsLocal
	case *sftp.Fs:
		return fsSFTP
	case *cat.Fs:
		return fsCat
	case *afero.MemMapFs:
		return fsMemory
	}
	return fsOther
}

// limitedOpener is a file system that can open a file for at most a number of
// bytes, whatever the path is swapped for.
type limitedOpener interface {
	OpenLimited(name string, limit int64) (afero.File, error)
}

// javaFS reads an installation through the connection's file system for one
// scan. Every answer is kept, so the files of an installation are read once
// however many JVMs run it. A path comes from a command line: it is checked
// with Stat (following symlinks) to be a regular file or a directory before it
// is opened, and the handle that was opened is checked again (see the comment
// at the top of the file).
type javaFS struct {
	fs       afero.Fs
	kind     fsKind
	modes    map[string]iofs.FileMode
	sizes    map[string]int64
	files    map[string]fileResult
	archives map[string]*javaArchive
	dirs     map[string][]string
	// digests are the sha256 of the files that were read whole, by path, taken
	// from the bytes that were parsed
	digests map[string]string
	// charged are the paths whose bytes were counted against the budget: a
	// path costs at most its size, once
	charged map[string]bool
	ops     int
	left    int64
	// deadline is the end of the scan's time. It is zero until the first file
	// system operation, which starts the clock: the time spent before it (running
	// the process script, parsing its output) is not the file system's.
	deadline time.Time
	// limit is the first limit of the scan that was hit, for the warning
	limit string
	// touchedArchives and touchedFiles are what the process under examination
	// read; release drops it when the process is no server, or runs one that is
	// not reported (a server past the limit of installations)
	touchedArchives []string
	touchedFiles    []string
	// largeDone is set once an archive over maxJarSize passed the proof of a
	// matcher and is reported: one such archive per scan. largePending is the
	// one that was opened by the process under examination and has not been
	// settled yet, largeFailed counts the archives whose sequential read for the
	// digest failed, and largeLeft is what may still be read of such archives in
	// all, the sequential read for the digest included.
	largeDone    bool
	largePending string
	// largeFile is the open handle of the pending archive (closed by
	// settleLarge), largeSize its size and largeRegions the parts of it that
	// were validated, which the sequential read for the digest must match.
	largeFile    afero.File
	largeSize    int64
	largeRegions *zipRegions
	largeFailed  int
	largeLeft    int64
	// largeDropped counts the archives over maxJarSize that were not read
	// because of a limit of the scan
	largeDropped int
	// afterEntries is called by tests between the read of the entries of a large
	// archive and the read of the whole file, where the owner of the file could
	// rewrite it
	afterEntries func()
	// acc is who the process under examination is, and what the check of its
	// access to a path has found (see java_access.go)
	acc javaAccess
	// unknownUsers counts the processes that were refused a path because their
	// user was not known, unknownOwners the paths refused because the file
	// system did not say who owns them
	unknownUsers, unknownOwners int
	// overlong counts the lines of the output of the process script that were
	// too long to read, each of which cost the record that held it
	overlong int
	// exeMismatch counts the processes dropped because their executable is not
	// the one they were listed with, setidExe those whose executable is set-id
	exeMismatch, setidExe int
}

type fileResult struct {
	data []byte
	ok   bool
}

// javaArchive is an archive that was read once. zr is nil when it was not
// readable as one.
type javaArchive struct {
	zr      *zip.Reader
	entries map[string]fileResult
	// sealed is set for an archive read at offsets from a handle that is
	// closed: its names were read when it was opened
	sealed bool
}

func newJavaFS(fs afero.Fs) *javaFS {
	return &javaFS{
		fs:        fs,
		kind:      kindOf(fs),
		modes:     map[string]iofs.FileMode{},
		sizes:     map[string]int64{},
		files:     map[string]fileResult{},
		archives:  map[string]*javaArchive{},
		dirs:      map[string][]string{},
		digests:   map[string]string{},
		charged:   map[string]bool{},
		left:      maxJavaBytes,
		largeLeft: maxLargeJarSize,
	}
}

// spent says whether the scan's budget for operations, bytes or time is used
// up, and remembers which was hit first.
func (j *javaFS) spent() bool {
	switch {
	case j.ops >= maxJavaOps:
		j.hit("operations")
	case j.left <= 0:
		j.hit("bytes")
	case !j.deadline.IsZero() && time.Now().After(j.deadline):
		j.hit("time")
	default:
		return false
	}
	return true
}

// hit records the first limit of the scan that was reached.
func (j *javaFS) hit(limit string) {
	if j.limit == "" {
		j.limit = limit
	}
}

// op counts one operation on the file system. It is false when the budget is
// spent, and the operation is not made.
func (j *javaFS) op() bool {
	if j.spent() {
		return false
	}
	j.ops++
	if j.deadline.IsZero() {
		// the first operation starts the clock
		j.deadline = time.Now().Add(maxJavaTime)
	}
	return true
}

// procPath says whether p is /proc or below it. The SFTP file system sends
// many of those to cat, which reads a file whole, and none of them is part of
// an installation.
func procPath(p string) bool {
	c := path.Clean(p)
	return c == "/proc" || strings.HasPrefix(c, "/proc/")
}

// maxJavaPath is the longest path that is looked at. The paths come from the
// command lines of processes (up to 128 KiB an argument), and every one that is
// tried becomes the key of a cache, so that 2048 operations on long paths could
// hold hundreds of MB of keys. Linux's PATH_MAX is 4096.
const maxJavaPath = 4096

func (j *javaFS) stat(p string) (iofs.FileMode, int64, bool) {
	if len(p) > maxJavaPath {
		return 0, 0, false
	}
	if m, ok := j.modes[p]; ok {
		return m, j.sizes[p], m != iofs.ModeIrregular && j.mayUse(p, 0)
	}
	if j.kind == fsOther || procPath(p) || !j.op() {
		return 0, 0, false
	}
	st, err := j.fs.Stat(p)
	if err != nil {
		j.modes[p] = iofs.ModeIrregular
		return 0, 0, false
	}
	// the metadata of a path is looked at before the check, which needs the path
	// to exist; it is used only when the check allows it
	j.modes[p], j.sizes[p] = st.Mode(), st.Size()
	if !j.mayUse(p, 0) {
		return 0, 0, false
	}
	return st.Mode(), st.Size(), true
}

// regular reports whether p is an existing regular file.
func (j *javaFS) regular(p string) bool {
	m, _, ok := j.stat(p)
	return ok && m.IsRegular()
}

// readDir lists the names in a directory, nothing for anything else.
func (j *javaFS) readDir(dir string) []string {
	if len(dir) > maxJavaPath {
		return nil
	}
	if !j.mayUse(dir, 4) {
		return nil
	}
	if names, ok := j.dirs[dir]; ok {
		return names
	}
	var names []string
	if m, _, ok := j.stat(dir); ok && m.IsDir() && j.op() {
		names = j.listDir(dir)
	}
	j.dirs[dir] = names
	return names
}

func (j *javaFS) listDir(dir string) []string {
	if j.kind == fsLocal {
		return listLocalDir(dir)
	}
	entries, err := afero.ReadDir(j.fs, dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// openFile opens a regular file of at most limit bytes and returns the handle
// and the number of bytes it may be read for. The decision is made on the open
// handle where the file system offers one: on the local disk with O_NONBLOCK,
// so that a FIFO is not waited for, and with the mode and the size of fstat on
// the handle; on SFTP with the stat of the handle after a stat of the path.
// The cat file system reads at most limit+1 bytes by itself.
func (j *javaFS) openFile(p string, limit int64) (afero.File, int64, bool) {
	if len(p) > maxJavaPath || j.kind == fsOther || procPath(p) || !j.mayUse(p, 4) || !j.op() {
		return nil, 0, false
	}
	var f afero.File
	var err error
	switch j.kind {
	case fsLocal:
		f, err = openLocal(p)
	case fsSFTP, fsMemory:
		// SFTP has a stat and an open and no flags to open with
		if m, _, ok := j.statFresh(p); !ok || !m.IsRegular() {
			return nil, 0, false
		}
		f, err = j.fs.Open(p)
	case fsCat:
		o, ok := j.fs.(limitedOpener)
		if !ok {
			return nil, 0, false
		}
		f, err = o.OpenLimited(p, limit)
	}
	if err != nil || f == nil {
		return nil, 0, false
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit || (j.kind == fsLocal && !j.handleReadable(st)) {
		f.Close()
		return nil, 0, false
	}
	if j.kind == fsCat {
		// the size of a stat of the path says nothing about what head reads,
		// which is bounded by the limit
		return f, limit, true
	}
	return f, st.Size(), true
}

// statFresh stats a path again, so that the check is as close to the open as it
// can be.
func (j *javaFS) statFresh(p string) (iofs.FileMode, int64, bool) {
	st, err := j.fs.Stat(p)
	if err != nil {
		return 0, 0, false
	}
	return st.Mode(), st.Size(), true
}

// readOpen reads a regular file of at most limit bytes whole, from one open
// handle, counted against the scan's budget, and records its digest. The bytes
// that are returned are the bytes that are hashed.
func (j *javaFS) readOpen(p string, limit int64) ([]byte, bool) {
	f, size, ok := j.openFile(p, limit)
	if !ok {
		return nil, false
	}
	defer f.Close()
	return j.readWhole(p, f, size, limit)
}

// readWhole reads what an open handle holds, size bytes of at most limit, and
// records the digest of the bytes.
func (j *javaFS) readWhole(p string, f afero.File, size, limit int64) ([]byte, bool) {
	if size > j.left {
		// what is left of the budget is less than this path may be: the scan
		// ends here, and says so
		j.left = 0
		j.hit("bytes")
		return nil, false
	}
	// never more than the handle reported (the limit for a file that cannot
	// say), and one more byte to tell a file that grew
	var b []byte
	var err error
	if held, ok := f.(interface{ Bytes() ([]byte, error) }); ok && j.kind == fsCat {
		// the cat file holds what head printed: it is used in place, not copied
		// into a second buffer
		b, err = held.Bytes()
		b = b[:min(int64(len(b)), size+1)]
	} else {
		b, err = io.ReadAll(io.LimitReader(f, size+1))
	}
	// what was read is charged before any check of it: a file that is over the
	// limit, or was swapped for a bigger one after its stat, costs what it cost
	// to read, not nothing
	if !j.charged[p] {
		j.charged[p] = true
		n := int64(len(b))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// a read that timed out left its command running on the target, which
			// goes on reading up to the limit: it is charged in full
			n = size
		}
		j.charge(n)
	}
	if err != nil || int64(len(b)) > limit {
		return nil, false
	}
	if j.kind != fsCat && int64(len(b)) != size {
		// it changed while it was read
		return nil, false
	}
	sum := sha256.Sum256(b)
	j.digests[p] = hex.EncodeToString(sum[:])
	return b, true
}

// readFile reads a regular file of at most maxPlainFile bytes and returns its
// first maxKept bytes: that is all a matcher uses, and all that is kept.
func (j *javaFS) readFile(p string) ([]byte, bool) {
	if len(p) > maxJavaPath {
		return nil, false
	}
	if !j.mayUse(p, 4) {
		return nil, false
	}
	if r, ok := j.files[p]; ok {
		return r.data, r.ok
	}
	j.acc.handleRefused = false
	b, ok := j.readOpen(p, maxPlainFile)
	if j.acc.handleRefused {
		// refused to this user by the handle: another may read it
		return nil, false
	}
	if int64(len(b)) > maxKept {
		// a copy: a reslice would keep the whole read buffer (a Jetty's
		// VERSION.txt is 748 KB) reachable from j.files
		b = bytes.Clone(b[:maxKept])
	}
	j.files[p] = fileResult{b, ok}
	j.touchedFiles = append(j.touchedFiles, p)
	return b, ok
}

// jarEntry reads one entry of a JAR through the connection's file system,
// never extracting it to disk. An archive over maxJarSize and an entry over
// maxJarEntry are skipped.
func (j *javaFS) jarEntry(jar, name string) ([]byte, bool) {
	b, ok := j.jarEntries(jar, name)[name]
	return b, ok
}

// jarEntries reads the first entry of each name. The archive is read whole once
// per scan, checked before archive/zip sees it (see boundedZip), and hashed
// from the same bytes; a name is tried once per archive. The archive's bytes are
// dropped as soon as the names of this call are read from it, so that a process
// that names eight directories of archives of 32 MiB holds one of them at a
// time and not eight. Every matcher asks all its names of an archive in one
// call; a name asked for later, in the same process or another, is not read: it
// is not there (the request fails closed), and only the entries that were read
// and the digest are kept, and only for a process that runs an installation that
// is reported (see release). An archive over maxJarSize is read at offsets
// instead (see largeArchive), which only a file that is read at an offset can
// be.
func (j *javaFS) jarEntries(jar string, names ...string) map[string][]byte {
	if len(jar) > maxJavaPath {
		return map[string][]byte{}
	}
	if !j.mayUse(jar, 4) {
		return map[string][]byte{}
	}
	ar, ok := j.archives[jar]
	if !ok {
		ar = &javaArchive{entries: map[string]fileResult{}}
		j.archives[jar] = ar
		j.touchedArchives = append(j.touchedArchives, jar)
		j.acc.handleRefused = false
		j.openArchive(jar, ar, names)
		if j.acc.handleRefused {
			// refused to this user by the handle: another may read it
			delete(j.archives, jar)
			j.touchedArchives = j.touchedArchives[:len(j.touchedArchives)-1]
			return map[string][]byte{}
		}
		if ar.zr == nil {
			// not an archive: not a file to report either
			delete(j.digests, jar)
		}
	}
	res := map[string][]byte{}
	var missing []string
	for _, name := range names {
		if r, ok := ar.entries[name]; ok {
			if r.ok {
				res[name] = r.data
			}
			continue
		}
		missing = append(missing, name)
	}
	// a large archive is read once, for the names the first call asked for
	if len(missing) > 0 && ar.zr != nil && !ar.sealed && j.left > 0 {
		got, inflated := readZipEntries(ar.zr, missing)
		// what an entry inflates to is read whether it is kept or not: it is
		// charged like the bytes of a file
		j.charge(inflated)
		for _, name := range missing {
			b, ok := got[name]
			ar.entries[name] = fileResult{b, ok}
			if ok {
				res[name] = b
			}
		}
	}
	// the archive's bytes are not needed any more
	ar.zr = nil
	return res
}

// release ends the examination of a process. The bytes of the archives it read
// are always dropped. What it read is kept (the entries and the digests of its
// archives, its plain files) only when keep is set, because the process runs an
// installation that is reported and the next process of it asks for the same:
// for any other process the archives and files stay on record as unreadable for
// the rest of the scan, so that a scan of a thousand JVMs that are no server
// holds nothing of them. A process whose user was refused a path (denied) leaves
// nothing on record instead: what one user could not read, another may, so the
// entries are dropped and the next process asks again. Apart from that every
// matcher decides from the files alone: what a process of another installation
// or a failed one found unreadable is unreadable for the next one too. The warning of a scan that stopped names the first limit that was hit
// (a thousand Tomcats say installations, though the byte budget may be what
// ends the reading afterwards).
func (j *javaFS) release(keep bool) {
	if !keep && j.acc.denied {
		for _, p := range j.touchedArchives {
			delete(j.archives, p)
			delete(j.digests, p)
			delete(j.charged, p)
		}
		for _, p := range j.touchedFiles {
			delete(j.files, p)
			delete(j.digests, p)
			delete(j.charged, p)
		}
		j.touchedArchives, j.touchedFiles = nil, nil
		return
	}
	for _, p := range j.touchedArchives {
		ar := j.archives[p]
		ar.zr = nil
		if !keep {
			ar.entries = map[string]fileResult{}
			delete(j.digests, p)
		}
	}
	if !keep {
		for _, p := range j.touchedFiles {
			j.files[p] = fileResult{}
			delete(j.digests, p)
		}
	}
	j.touchedArchives, j.touchedFiles = nil, nil
}

// openArchive opens an archive for the names of the first call.
func (j *javaFS) openArchive(jar string, ar *javaArchive, names []string) {
	limit := maxJarSize
	if j.offsetKind() {
		limit = maxLargeJarSize
	}
	f, size, ok := j.openFile(jar, limit)
	if !ok {
		return
	}
	kept := false
	defer func() {
		// a large archive that is waiting for the proof of a matcher keeps its
		// handle, for the read of its digest
		if !kept {
			f.Close()
		}
	}()
	if size <= maxJarSize {
		if b, ok := j.readWhole(jar, f, size, maxJarSize); ok {
			ar.zr = boundedZip(bytes.NewReader(b), int64(len(b)), ordinaryZip)
		}
		return
	}
	kept = j.largeArchive(jar, ar, f, size, names)
}

// largeArchive opens an archive over maxJarSize: graylog.jar is 290 MB with
// 147,000 entries in a 16 MB directory, and its version is in a 22-byte entry.
// It is read at offsets, so that the directory, a few entries and the end of
// the file are what is read, but only from a handle that reads at an offset
// (an *os.File of the local disk or an *sftp.File, by the type of the open
// handle, not of the file system): the sudo (cat) file system, the container
// API and scp are never asked for it, because they read the whole file into
// memory or download it. One such archive is reported per scan.
//
// The archive is checked before it is used (see boundedZip), and its names are
// read now. Its digest is taken only after a matcher has proven it (hashLarge):
// one sequential read from the same handle, during which the bytes at the
// validated regions and of the entries that were read are compared with what was
// parsed, so that a file that its owner rewrites in between is dropped and the
// digest and the version come from the same bytes. An archive that is refused or
// that no matcher proves costs its directory, which is charged to the byte budget
// of the scan, and nothing else; only one that fails the sequential read counts
// as a failure (at most maxLargeFailures per scan). The sequential read is
// charged to largeLeft (a scan reads at most maxLargeJarSize of it).
//
// It returns whether the handle is kept for hashLarge.
func (j *javaFS) largeArchive(jar string, ar *javaArchive, f afero.File, size int64, names []string) bool {
	if !offsetHandle(f) {
		return false
	}
	if j.largeDone || j.largePending != "" || j.largeFailed >= maxLargeFailures || size > j.largeLeft {
		// an archive that is not read because of a limit of the scan is said
		// once, next to the other limits (see hostedJavaServers)
		j.largeDropped++
		return false
	}
	zr, regions := boundedZipRecorded(f, size, largeZip)
	// what was read to validate it is charged, whether it was an archive or not
	j.charge(regions.dirBytes())
	if zr == nil {
		return false
	}
	got, inflated := readZipEntries(zr, names)
	j.charge(inflated)
	for _, name := range names {
		b, ok := got[name]
		ar.entries[name] = fileResult{b, ok}
	}
	ar.sealed = true
	j.largePending, j.largeFile, j.largeSize, j.largeRegions = jar, f, size, regions
	return true
}

// hashLarge takes the digest of the large archive the process under examination
// opened, once a matcher has proven it. It is false when the archive cannot be
// read as it was parsed: a read that fails, the time of the scan that is spent,
// a byte of a validated region that differs. The attempt then counts as a
// failure, and what was read of it is given back to largeLeft.
func (j *javaFS) hashLarge(entry string) bool {
	if j.largePending == "" || entry != j.largePending {
		return true
	}
	if j.afterEntries != nil {
		j.afterEntries()
	}
	j.largeLeft -= j.largeSize
	sum, ok := hashChecked(&timedReader{r: io.NewSectionReader(j.largeFile, 0, j.largeSize), deadline: j.deadline}, j.largeSize, j.largeRegions.all())
	if !ok {
		j.largeLeft += j.largeSize
		j.largeFailed++
		return false
	}
	j.digests[entry] = sum
	return true
}

// settleLarge ends the examination of a process that opened a large archive.
// The archive takes the slot of the scan only if the matcher proved it, the
// process runs the installation it identifies (entry) and its digest was taken;
// any other archive is forgotten: its entries are dropped and its handle closed.
// A proven and hashed archive whose process is then not reported (the limit of
// installations) keeps what it took off largeLeft and does not take the slot:
// nothing more can be reported after that limit, so nothing is lost by it.
func (j *javaFS) settleLarge(ok bool, entry string) {
	pending := j.largePending
	if pending == "" {
		return
	}
	j.largePending = ""
	j.largeFile.Close()
	j.largeFile, j.largeRegions = nil, nil
	if ok && entry == pending && j.digests[pending] != "" {
		j.largeDone = true
		return
	}
	if ar := j.archives[pending]; ar != nil {
		ar.entries = map[string]fileResult{}
		ar.zr = nil
	}
	delete(j.digests, pending)
}

// charge takes n bytes off the byte budget of the scan, and ends the reading
// when it is spent.
func (j *javaFS) charge(n int64) {
	if j.left -= n; j.left <= 0 {
		j.left = 0
		j.hit("bytes")
	}
}

// hashChecked reads size bytes from r and returns their sha256, and reports
// false if a read fails or if the bytes that overlap a region differ from it.
func hashChecked(r io.Reader, size int64, regions []mappedPart) (string, bool) {
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var pos int64
	for pos < size {
		n, err := io.ReadFull(r, buf[:min(int64(len(buf)), size-pos)])
		if n > 0 {
			h.Write(buf[:n])
			for _, rg := range regions {
				lo, hi := max(pos, rg.off), min(pos+int64(n), rg.off+int64(len(rg.data)))
				if lo < hi && !bytes.Equal(buf[lo-pos:hi-pos], rg.data[lo-rg.off:hi-rg.off]) {
					return "", false
				}
			}
			pos += int64(n)
		}
		if err != nil {
			break
		}
	}
	if pos != size {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// timedReader fails a read after the deadline of the scan, so that the one
// sequential read of a large archive cannot outlast it.
type timedReader struct {
	r        io.Reader
	deadline time.Time
}

func (t *timedReader) Read(p []byte) (int, error) {
	if time.Now().After(t.deadline) {
		return 0, errors.New("the time of the scan is up")
	}
	return t.r.Read(p)
}

// offsetKind says whether the file system reads at an offset, by its type,
// which decides how much of an archive may be asked for before it is opened.
func (j *javaFS) offsetKind() bool {
	return j.kind == fsLocal || j.kind == fsSFTP
}

// offsetHandle says whether an open file reads at an offset by its own type: a
// file of the local disk or of SFTP does, whatever the file system that opened
// it said.
func offsetHandle(f afero.File) bool {
	switch f.(type) {
	case *os.File, *sftp.File:
		return true
	}
	return false
}

// readZipEntries reads the first entry of each name and returns what it
// inflated, kept or not. A name is tried once, whether it succeeds or fails: an
// archive with 200 entries of one name that share one bad local header must not
// be opened 200 times. An entry whose compressed or uncompressed size is over
// maxJarEntry is skipped, and what an entry inflates to is cut at maxJarEntry.
func readZipEntries(zr *zip.Reader, names []string) (map[string][]byte, int64) {
	res := map[string][]byte{}
	tried := map[string]bool{}
	var inflated int64
	for _, e := range zr.File {
		if tried[e.Name] || !slices.Contains(names, e.Name) {
			continue
		}
		tried[e.Name] = true
		if e.UncompressedSize64 <= uint64(maxJarEntry) && e.CompressedSize64 <= uint64(maxJarEntry) {
			if rc, err := e.Open(); err == nil {
				b, err := io.ReadAll(io.LimitReader(rc, maxJarEntry+1))
				rc.Close()
				inflated += int64(len(b))
				if err == nil && int64(len(b)) <= maxJarEntry {
					if k, ok := entryKeep[e.Name]; ok && len(b) > k {
						b = slices.Clone(b[:k])
					}
					res[e.Name] = b
				}
			}
		}
		if len(tried) == len(names) {
			break
		}
	}
	return res, inflated
}

// jarManifest is the main section of a JAR's manifest, nil when it has none.
func (j *javaFS) jarManifest(jar string) map[string]string {
	b, ok := j.jarEntry(jar, "META-INF/MANIFEST.MF")
	if !ok {
		return nil
	}
	return parseManifest(b)
}

// parseManifest reads the main section of a manifest into a map with lower
// case keys, since header names are case insensitive. Lines end in CRLF or
// LF, and a line starting with one space continues the previous one (the
// format wraps at 72 bytes).
func parseManifest(b []byte) map[string]string {
	res := map[string]string{}
	var key string
	for line := range strings.Lines(string(b)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(res) > 0 || key != "" {
				break
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, " "); ok {
			if key != "" {
				res[key] += rest
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			key = ""
			continue
		}
		key = strings.ToLower(strings.TrimSpace(k))
		res[key] = strings.TrimSpace(v)
	}
	// continuation lines were appended unstripped
	for k, v := range res {
		res[k] = strings.TrimSpace(v)
	}
	return res
}

// parseProperties reads key=value lines of a Java properties file, skipping
// comments.
func parseProperties(b []byte) map[string]string {
	res := map[string]string{}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			res[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return res
}
