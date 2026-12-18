// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// ProcessDetail holds what a process listing does not: the parent, the
// effective user, the working directory, the start time and the resources the
// process uses. Each Has flag is false when the source did not report the
// value, which the process resource turns into a null.
type ProcessDetail struct {
	PPid    int64
	HasPPid bool
	Uid     int64
	HasUid  bool
	// ResidentBytes is the resident set size, in bytes.
	ResidentBytes int64
	HasResident   bool
	// CPUTime is the user and system CPU time the process used.
	CPUTime time.Duration
	HasCPU  bool
	// Start is the zero time when the start time is not known.
	Start  time.Time
	Cwd    string
	HasCwd bool
}

// ProcessDetailer is a process manager that reads process details. Details
// reads every running process once, keyed by pid.
type ProcessDetailer interface {
	Details() (map[int64]*ProcessDetail, error)
}

// procStat is what the detail fields need from /proc/<pid>/stat.
type procStat struct {
	ppid int64
	// cpuTicks is utime plus stime, in clock ticks
	cpuTicks int64
	// startTicks is the start time in clock ticks after boot
	startTicks int64
}

// parseProcStat parses /proc/<pid>/stat (proc_pid_stat(5)). The second field
// is the process name in parentheses, which can itself hold spaces and
// parentheses, so the fields are counted from the last closing parenthesis.
func parseProcStat(line string) (procStat, error) {
	i := strings.LastIndexByte(line, ')')
	if i < 0 {
		return procStat{}, errors.New("no process name in /proc stat")
	}
	// fields[0] is field 3 (state), so field n is fields[n-3]
	fields := strings.Fields(line[i+1:])
	if len(fields) < 20 {
		return procStat{}, fmt.Errorf("/proc stat has %d fields after the name, want at least 20", len(fields))
	}
	num := func(n int) (int64, error) {
		return strconv.ParseInt(fields[n-3], 10, 64)
	}
	var s procStat
	var err error
	if s.ppid, err = num(4); err != nil {
		return procStat{}, err
	}
	utime, err := num(14)
	if err != nil {
		return procStat{}, err
	}
	stime, err := num(15)
	if err != nil {
		return procStat{}, err
	}
	s.cpuTicks = utime + stime
	if s.startTicks, err = num(22); err != nil {
		return procStat{}, err
	}
	return s, nil
}

// procStatusDetail is what the detail fields need from /proc/<pid>/status.
type procStatusDetail struct {
	euid          int64
	hasUid        bool
	residentBytes int64
	hasResident   bool
}

// parseProcStatusDetail reads the effective uid from the Uid line (real,
// effective, saved, filesystem) and the resident set size from VmRSS, which
// kernel threads do not have.
func parseProcStatusDetail(r io.Reader) procStatusDetail {
	var d procStatusDetail
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		switch key {
		case "Uid":
			if len(fields) >= 2 {
				if uid, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					d.euid, d.hasUid = uid, true
				}
			}
		case "VmRSS":
			if len(fields) == 2 && fields[1] == "kB" {
				if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					d.residentBytes, d.hasResident = kb*1024, true
				}
			}
		}
	}
	return d
}

// defaultClockTicks is USER_HZ, the unit of the tick counts in /proc/<pid>/stat.
// The kernel reports them in USER_HZ on every architecture, and USER_HZ is 100
// on every architecture Linux supports; getconf CLK_TCK is asked first all
// the same.
const defaultClockTicks = 100

// linuxDetail combines what /proc reports for one process.
func linuxDetail(stat procStat, status procStatusDetail, cwd string, hasCwd bool, bootTime int64, ticks int64) *ProcessDetail {
	if ticks <= 0 {
		ticks = defaultClockTicks
	}
	d := &ProcessDetail{
		PPid:          stat.ppid,
		HasPPid:       true,
		Uid:           status.euid,
		HasUid:        status.hasUid,
		ResidentBytes: status.residentBytes,
		HasResident:   status.hasResident,
		CPUTime:       time.Duration(stat.cpuTicks) * time.Second / time.Duration(ticks),
		HasCPU:        true,
		Cwd:           cwd,
		HasCwd:        hasCwd,
	}
	if bootTime > 0 {
		start := time.Unix(bootTime, 0).Add(time.Duration(stat.startTicks) * time.Second / time.Duration(ticks))
		d.Start = start.UTC()
	}
	return d
}

// parseBootTime returns the btime line of /proc/stat, the boot time in
// seconds since the epoch.
func parseBootTime(r io.Reader) (int64, error) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if v, ok := strings.CutPrefix(scanner.Text(), "btime "); ok {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("no btime in /proc/stat")
}

// Details reads the details of every process from /proc. Locally the files
// are read one by one; on any other connection that runs commands, in one
// command.
func (lpm *LinuxProcManager) Details() (map[int64]*ProcessDetail, error) {
	if lpm.readsProcByCommand() {
		return readProcDetailsByCommand(lpm.conn)
	}
	return lpm.readProcDetailFiles()
}

func (lpm *LinuxProcManager) readProcDetailFiles() (map[int64]*ProcessDetail, error) {
	fs := lpm.conn.FileSystem()
	statf, err := readProcFile(fs, "/proc/stat")
	if err != nil {
		return nil, err
	}
	bootTime, err := parseBootTime(strings.NewReader(string(statf)))
	if err != nil {
		return nil, err
	}

	f, err := fs.Open("/proc")
	if err != nil {
		return nil, err
	}
	dirs, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return nil, err
	}

	type linkReader interface {
		ReadlinkIfPossible(string) (string, error)
	}
	links, canReadLinks := fs.(linkReader)

	res := make(map[int64]*ProcessDetail, len(dirs))
	for _, dir := range dirs {
		pid, err := strconv.ParseInt(dir, 10, 64)
		if err != nil {
			continue
		}
		base := filepath.Join("/proc", dir)
		statData, err := readProcFile(fs, filepath.Join(base, "stat"))
		if err != nil {
			// gone since the listing
			continue
		}
		stat, err := parseProcStat(string(statData))
		if err != nil {
			continue
		}
		var status procStatusDetail
		if data, err := readProcFile(fs, filepath.Join(base, "status")); err == nil {
			status = parseProcStatusDetail(strings.NewReader(string(data)))
		}
		var cwd string
		var hasCwd bool
		if canReadLinks {
			// another user's process needs root, or the same user
			if target, err := links.ReadlinkIfPossible(filepath.Join(base, "cwd")); err == nil {
				cwd, hasCwd = target, true
			}
		}
		res[pid] = linuxDetail(stat, status, cwd, hasCwd, bootTime, defaultClockTicks)
	}
	return res, nil
}

// procDetailCommand reads the details of every process in one command. It
// prints the boot time and the clock tick rate, then for each process
//
//	P<pid>\0<stat line>\0<the Uid and VmRSS lines of status>\0<cwd>\0
//
// where cwd is empty when it cannot be read and otherwise ends in the newline
// readlink prints. POSIX sh, sed, cat and readlink, so it runs on BusyBox as
// well; a BusyBox built without the readlink applet leaves every cwd empty,
// so workingDirectory is null and the other details still read. readlink
// runs without -f on purpose: the cwd link's own target is the working
// directory. The shell skips itself ($$).
const procDetailCommand = `cd /proc || exit 3; ` +
	`printf 'B%s\0' "$(sed -n 's/^btime //p' stat)"; ` +
	`printf 'H%s\0' "$(getconf CLK_TCK 2>/dev/null)"; ` +
	`for d in [0-9]*; do ` +
	`[ "$d" = "$$" ] && continue; ` +
	`s=$(cat "$d/stat" 2>/dev/null); [ -n "$s" ] || continue; ` +
	`printf 'P%s\0%s\0' "$d" "$s"; ` +
	`sed -n '/^Uid:/p;/^VmRSS:/p' "$d/status" 2>/dev/null; printf '\0'; ` +
	`readlink "$d/cwd" 2>/dev/null; printf '\0'; ` +
	`done`

// readProcDetailsByCommand runs procDetailCommand.
func readProcDetailsByCommand(conn shared.Connection) (map[int64]*ProcessDetail, error) {
	cmd, err := conn.RunCommand(procDetailCommand)
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("reading process details from /proc exited with %d", cmd.ExitStatus)
	}
	return parseProcDetailDump(cmd.Stdout)
}

// parseProcDetailDump reads the output of procDetailCommand.
func parseProcDetailDump(r io.Reader) (map[int64]*ProcessDetail, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(string(data), "\x00")
	if len(fields) < 3 || fields[len(fields)-1] != "" {
		return nil, errors.New("incomplete process detail dump")
	}
	fields = fields[:len(fields)-1]

	bootField, ok := strings.CutPrefix(fields[0], "B")
	if !ok {
		return nil, errors.New("process detail dump does not start with the boot time")
	}
	bootTime, err := strconv.ParseInt(strings.TrimSpace(bootField), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid boot time in process detail dump: %w", err)
	}
	ticksField, ok := strings.CutPrefix(fields[1], "H")
	if !ok {
		return nil, errors.New("process detail dump has no clock tick rate")
	}
	ticks, err := strconv.ParseInt(strings.TrimSpace(ticksField), 10, 64)
	if err != nil {
		// BusyBox may lack getconf
		ticks = defaultClockTicks
	}

	rest := fields[2:]
	if len(rest)%4 != 0 {
		return nil, errors.New("incomplete process detail dump")
	}
	res := make(map[int64]*ProcessDetail, len(rest)/4)
	for i := 0; i < len(rest); i += 4 {
		pidField, ok := strings.CutPrefix(rest[i], "P")
		if !ok {
			return nil, errors.New("malformed process detail dump")
		}
		pid, err := strconv.ParseInt(pidField, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed pid in process detail dump: %w", err)
		}
		stat, err := parseProcStat(rest[i+1])
		if err != nil {
			continue
		}
		status := parseProcStatusDetail(strings.NewReader(rest[i+2]))
		cwd := strings.TrimSuffix(rest[i+3], "\n")
		res[pid] = linuxDetail(stat, status, cwd, cwd != "", bootTime, ticks)
	}
	return res, nil
}

// parsePsDuration parses a time as ps prints the time and etime columns:
// [[dd-]hh:]mm:ss, with fractions of a second on macOS and the BSDs
// ("0:00.03").
func parsePsDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var days int64
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid ps duration %q", s)
		}
		days, s = n, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, fmt.Errorf("invalid ps duration %q", s)
	}
	secs, err := strconv.ParseFloat(parts[len(parts)-1], 64)
	if err != nil {
		return 0, fmt.Errorf("invalid ps duration %q", s)
	}
	mins, err := strconv.ParseInt(parts[len(parts)-2], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid ps duration %q", s)
	}
	var hours int64
	if len(parts) == 3 {
		if hours, err = strconv.ParseInt(parts[0], 10, 64); err != nil {
			return 0, fmt.Errorf("invalid ps duration %q", s)
		}
	}
	d := time.Duration(days)*24*time.Hour + time.Duration(hours)*time.Hour +
		time.Duration(mins)*time.Minute + time.Duration(secs*float64(time.Second))
	return d, nil
}

// parsePsDetail parses the lines of `ps -o pid= -o ppid= -o uid= -o rss=
// -o time= -o etime=`, rss in KiB. now is the target's clock, which the start
// time is counted back from. A line that does not parse is left out.
func parsePsDetail(r io.Reader, now time.Time) map[int64]*ProcessDetail {
	res := map[int64]*ProcessDetail{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 6 {
			continue
		}
		pid, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		d := &ProcessDetail{}
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			d.PPid, d.HasPPid = v, true
		}
		if v, err := strconv.ParseInt(fields[2], 10, 64); err == nil {
			d.Uid, d.HasUid = v, true
		}
		if v, err := strconv.ParseInt(fields[3], 10, 64); err == nil {
			d.ResidentBytes, d.HasResident = v*1024, true
		}
		if v, err := parsePsDuration(fields[4]); err == nil {
			d.CPUTime, d.HasCPU = v, true
		}
		if v, err := parsePsDuration(fields[5]); err == nil && !now.IsZero() {
			d.Start = now.Add(-v).Truncate(time.Second).UTC()
		}
		res[pid] = d
	}
	return res
}

// psDetailCommand prints the target's clock, then one line per process. -A
// and the -o keys are in POSIX except uid and rss, which procps, the BSDs,
// macOS and Solaris all have.
const psDetailCommand = `date +%s; ps -A -o pid= -o ppid= -o uid= -o rss= -o time= -o etime=`

// Details reads the details of every process. On Linux they come from /proc,
// which also has the working directory; elsewhere from ps, which does not.
func (upm *UnixProcessManager) Details() (map[int64]*ProcessDetail, error) {
	if upm.platform.IsFamily("linux") && upm.platform.Name != "solaris" {
		return readProcDetailsByCommand(upm.conn)
	}
	stdout, err := upm.runPs(psDetailCommand)
	if err != nil {
		return nil, err
	}
	return parsePsDetailWithClock(stdout)
}

// parsePsDetailWithClock reads the output of psDetailCommand.
func parsePsDetailWithClock(r io.Reader) (map[int64]*ProcessDetail, error) {
	br := bufio.NewReader(r)
	first, err := br.ReadString('\n')
	if err != nil && first == "" {
		return nil, errors.New("ps printed no process details")
	}
	secs, err := strconv.ParseInt(strings.TrimSpace(first), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("could not read the target's clock: %w", err)
	}
	return parsePsDetail(br, time.Unix(secs, 0)), nil
}
