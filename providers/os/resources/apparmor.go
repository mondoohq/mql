// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	processmgr "go.mondoo.com/mql/providers/os/resources/processes"
)

type mqlApparmorInternal struct {
	status  *apparmorStatus
	fetched bool
	lock    sync.Mutex
	// processesLock guards reading the confined processes from the kernel,
	// which only the processes field needs.
	processesLock sync.Mutex
}

const apparmorProfilesPath = "/sys/kernel/security/apparmor/profiles"

// errApparmorNotPresent reports that this host does not have AppArmor, as
// distinct from having it and refusing to describe it.
//
// The two must not collapse into one answer. A host without AppArmor confines
// nothing and can say so, which is what lets a policy ask about AppArmor on a
// fleet that also runs SELinux or neither. A profile list that exists and
// cannot be read is unknown, and reporting zero profiles for it would pass an
// audit for unconfined or complain-mode ones.
var errApparmorNotPresent = errors.New("AppArmor is not present on this system")

var apparmorJSONCommands = []string{
	"apparmor_status --json",
	"aa-status --json",
}

func (a *mqlApparmor) id() (string, error) {
	return "apparmor", nil
}

// apparmorStatus represents the JSON output of apparmor_status --json
type apparmorStatus struct {
	Version   string                        `json:"version"`
	Profiles  map[string]string             `json:"profiles"`
	Processes map[string][]apparmorProcInfo `json:"processes"`

	// versionKnown is false when the status was read from the kernel rather
	// than from aa-status, which is the only source of a status version.
	versionKnown bool
	// processesRead is false until Processes holds the confined processes.
	// aa-status reports them with the profiles; the kernel listing reads
	// them only when they are asked for.
	processesRead bool
}

type apparmorProcInfo struct {
	Profile string `json:"profile"`
	PID     string `json:"pid"`
	Status  string `json:"status"`
}

func (a *mqlApparmor) fetchStatus() (*apparmorStatus, error) {
	if a.fetched {
		return a.status, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.status, nil
	}

	status, err := a.fetchStatusFromJSON()
	if err != nil {
		status, kernelErr := a.fetchStatusFromKernel()
		if kernelErr != nil {
			// Neither the userspace tools nor the kernel interfaces answered,
			// and the kernel is what decides whether AppArmor is here at all.
			// Keep the sentinel rather than wrapping it into a generic
			// failure, so the accessors can report absence instead of it.
			if errors.Is(kernelErr, errApparmorNotPresent) {
				return nil, kernelErr
			}
			return nil, fmt.Errorf("could not retrieve apparmor status via json or kernel interfaces: %w; fallback failed: %v", err, kernelErr)
		}
		a.status = status
		a.fetched = true
		return a.status, nil
	}

	a.status = status
	a.fetched = true
	return a.status, nil
}

func (a *mqlApparmor) fetchStatusFromJSON() (*apparmorStatus, error) {
	var attempts []string

	for _, command := range apparmorJSONCommands {
		o, err := CreateResource(a.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(command),
		})
		if err != nil {
			attempts = append(attempts, command+": "+err.Error())
			continue
		}

		cmd := o.(*mqlCommand)
		exit := cmd.GetExitcode()
		if exit.Error != nil {
			attempts = append(attempts, command+": "+exit.Error.Error())
			continue
		}
		if exit.Data != 0 {
			msg := strings.TrimSpace(cmd.Stderr.Data)
			if msg == "" {
				msg = "exit code " + strconv.FormatInt(exit.Data, 10)
			}
			attempts = append(attempts, command+": "+msg)
			continue
		}

		status, err := parseApparmorStatusJSON(cmd.Stdout.Data)
		if err != nil {
			attempts = append(attempts, command+": "+err.Error())
			continue
		}

		if status.hasLegacyProcesses() {
			procs, err := a.listProcesses()
			if err != nil {
				return nil, err
			}
			status.resolveLegacyProcesses(procs)
		}

		return status, nil
	}

	if len(attempts) == 0 {
		return nil, errors.New("could not retrieve apparmor status")
	}
	return nil, errors.New(strings.Join(attempts, "; "))
}

// parseApparmorStatusJSON decodes the output of aa-status --json.
//
// AppArmor 3.0.8 (Debian 12) writes no comma between the process lists of two
// modes once confined processes exist in more than one of them, for example
// `...}]"/usr/local/bin/sweepc": [...`. That output is repaired rather than
// discarded: falling back to the kernel listing loses the status version.
func parseApparmorStatusJSON(data string) (*apparmorStatus, error) {
	var status apparmorStatus
	err := json.Unmarshal([]byte(data), &status)
	if err != nil {
		if repairErr := json.Unmarshal([]byte(repairApparmorStatusJSON(data)), &status); repairErr != nil {
			return nil, err
		}
	}
	status.versionKnown = true
	status.processesRead = true
	return &status, nil
}

// repairApparmorStatusJSON inserts the comma AppArmor 3.0.8 leaves out
// between a closing bracket or brace and the next object key. Text inside
// strings is left untouched.
func repairApparmorStatusJSON(data string) string {
	var b strings.Builder
	b.Grow(len(data) + 8)
	inString := false
	escaped := false
	// valueEnded is true when the last non-space character outside a string
	// closed an array or object.
	valueEnded := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			b.WriteByte(c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			if valueEnded {
				b.WriteByte(',')
			}
			inString = true
			valueEnded = false
		case ']', '}':
			valueEnded = true
		case ' ', '\t', '\n', '\r':
		default:
			valueEnded = false
		}
		b.WriteByte(c)
	}
	return b.String()
}

// hasLegacyProcesses reports whether the process list uses the shape of
// AppArmor 2.12 and older, which keys each list by profile name and does not
// name the profile in its entries. The status version does not tell the two
// shapes apart: AppArmor 2.13 reports version 1 with the newer shape.
func (s *apparmorStatus) hasLegacyProcesses() bool {
	for _, procs := range s.Processes {
		for _, p := range procs {
			if p.Profile == "" {
				return true
			}
		}
	}
	return false
}

// resolveLegacyProcesses rekeys a legacy process list by executable, taking
// the profile from the old key and the executable from the running process.
// A process that exited since aa-status ran is dropped.
func (s *apparmorStatus) resolveLegacyProcesses(procs []*processmgr.OSProcess) {
	byPid := make(map[string]*processmgr.OSProcess, len(procs))
	for _, proc := range procs {
		byPid[strconv.FormatInt(proc.Pid, 10)] = proc
	}

	resolved := map[string][]apparmorProcInfo{}
	for key, entries := range s.Processes {
		for _, p := range entries {
			if p.Profile != "" {
				resolved[key] = append(resolved[key], p)
				continue
			}
			proc, ok := byPid[p.PID]
			if !ok {
				continue
			}
			executable := apparmorProcessExecutable(proc)
			resolved[executable] = append(resolved[executable], apparmorProcInfo{
				Profile: key,
				PID:     p.PID,
				Status:  p.Status,
			})
		}
	}
	s.Processes = resolved
}

func (a *mqlApparmor) listProcesses() ([]*processmgr.OSProcess, error) {
	conn, ok := a.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("connection does not support process listing")
	}
	processManager, err := processmgr.ResolveManager(conn)
	if err != nil {
		return nil, err
	}
	return processManager.List()
}

func (a *mqlApparmor) fetchStatusFromKernel() (*apparmorStatus, error) {
	conn, ok := a.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("connection does not support filesystem access")
	}

	// securityfs is what decides whether this host has AppArmor, and it is
	// checked before anything else is read. Listing processes used to come
	// first, which meant a host where the process list could not be read --
	// and every host without a `ps`, including a scanned image -- failed the
	// whole resource with a message about processes, rather than reporting the
	// plain fact that there is no AppArmor here.
	//
	// A container is the one place this can understate: with securityfs
	// unmounted inside it, a host profile confining the container is not
	// visible and AppArmor reads as absent. selinux answers the same way
	// without /sys/fs/selinux.
	profilesAvailable, err := afero.Exists(conn.FileSystem(), apparmorProfilesPath)
	if err != nil {
		return nil, err
	}
	if !profilesAvailable {
		return nil, errApparmorNotPresent
	}

	// The list exists but we could not read it. securityfs enforces
	// CAP_MAC_ADMIN regardless of the mode bits, so an unprivileged scan gets
	// EACCES on a world-readable path. Reporting zero profiles there states as
	// fact something that was never read, and an audit for unconfined or
	// complain-mode profiles would pass on it.
	profiles, profilesErr := readApparmorProfilesFromFS(conn.FileSystem())
	if profilesErr != nil {
		return nil, fmt.Errorf("apparmor profiles at %s could not be read: %w", apparmorProfilesPath, profilesErr)
	}

	// The confined processes are read by confinedProcesses, only for the
	// processes field: over SSH that is a process listing plus the label of
	// every process, and installed and profiles need neither.
	return &apparmorStatus{Profiles: profiles}, nil
}

// confinedProcesses returns the confined processes of the status, reading
// them from the kernel the first time when aa-status did not report them.
// AppArmor is here, so a failure to enumerate them is a failure to report.
func (a *mqlApparmor) confinedProcesses(status *apparmorStatus) (map[string][]apparmorProcInfo, error) {
	a.processesLock.Lock()
	defer a.processesLock.Unlock()
	if status.processesRead {
		return status.Processes, nil
	}

	conn, ok := a.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("connection does not support filesystem access")
	}
	procs, err := a.listProcesses()
	if err != nil {
		return nil, err
	}

	var processes map[string][]apparmorProcInfo
	if labels, ok := a.readApparmorLabelsWithCommand(conn); ok {
		processes = apparmorProcessesFromLabels(procs, labels)
	} else {
		processes = readApparmorProcessesFromFS(conn.FileSystem(), procs)
	}
	status.Processes = processes
	status.processesRead = true
	return processes, nil
}

// apparmorLabelsScript prints "<pid>\t<attr/apparmor/current>\t<attr/current>"
// for every process, with shell builtins only, so a host with a thousand
// processes costs one command instead of several file reads per process.
const apparmorLabelsScript = `for p in /proc/[0-9]*; do a=; c=; read -r a < "$p/attr/apparmor/current"; read -r c < "$p/attr/current"; printf '%s\t%s\t%s\n' "${p#/proc/}" "$a" "$c"; done 2>/dev/null`

// apparmorLabel is a process's AppArmor label: its profile and mode.
type apparmorLabel struct {
	profile string
	status  string
}

// readApparmorLabelsWithCommand reads every process's label with one
// command. ok is false when the connection cannot run commands or the
// command fails, and the labels are then read file by file.
func (a *mqlApparmor) readApparmorLabelsWithCommand(conn shared.Connection) (map[int64]apparmorLabel, bool) {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, false
	}
	// Run through sh -c so that --sudo elevates the loop as one command.
	o, err := CreateResource(a.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("sh -c " + shellQuote(apparmorLabelsScript)),
	})
	if err != nil {
		return nil, false
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil || exit.Data != 0 {
		return nil, false
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return nil, false
	}
	return parseApparmorLabelListing(stdout.Data), true
}

// parseApparmorLabelListing reads the lines apparmorLabelsScript prints. The
// AppArmor-specific attr/apparmor/current is preferred over attr/current,
// which holds another LSM's label when several are stacked. A line without
// a label in either file (the process exited, or the file was not readable)
// is skipped.
func parseApparmorLabelListing(out string) map[int64]apparmorLabel {
	labels := map[int64]apparmorLabel{}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		for _, raw := range fields[1:] {
			if profile, status, ok := parseApparmorCurrentLabel(raw); ok {
				labels[pid] = apparmorLabel{profile: profile, status: status}
				break
			}
		}
	}
	return labels
}

// readApparmorProfilesFromFS reads the kernel's loaded-profile list. The error
// is returned rather than swallowed: on a host where the path exists but cannot
// be opened, an empty map is not the same answer as "no profiles are loaded".
func readApparmorProfilesFromFS(fs afero.Fs) (map[string]string, error) {
	f, err := fs.Open(apparmorProfilesPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	profiles := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		name, mode, ok := parseApparmorProfileLine(scanner.Text())
		if ok {
			profiles[name] = mode
		}
	}
	return profiles, nil
}

func readApparmorProcessesFromFS(fs afero.Fs, procs []*processmgr.OSProcess) map[string][]apparmorProcInfo {
	labels := make(map[int64]apparmorLabel, len(procs))
	for _, proc := range procs {
		if profile, status, ok := readApparmorCurrentForProcess(fs, proc.Pid); ok {
			labels[proc.Pid] = apparmorLabel{profile: profile, status: status}
		}
	}
	return apparmorProcessesFromLabels(procs, labels)
}

// apparmorProcessesFromLabels groups the confined processes by executable.
// A listed process without a label (it exited) is dropped, and so is a
// label whose process is not listed (it started after the listing).
func apparmorProcessesFromLabels(procs []*processmgr.OSProcess, labels map[int64]apparmorLabel) map[string][]apparmorProcInfo {
	processes := map[string][]apparmorProcInfo{}
	for _, proc := range procs {
		label, ok := labels[proc.Pid]
		profile, status := label.profile, label.status
		// A process without a profile is not confined, and aa-status does
		// not list it either. A process whose profile is in unconfined mode
		// carries a "<profile> (unconfined)" label and is kept.
		if !ok || (profile == "unconfined" && status == "unconfined") {
			continue
		}

		executable := apparmorProcessExecutable(proc)

		processes[executable] = append(processes[executable], apparmorProcInfo{
			Profile: profile,
			PID:     strconv.FormatInt(proc.Pid, 10),
			Status:  status,
		})
	}
	return processes
}

func readApparmorCurrentForProcess(fs afero.Fs, pid int64) (profile string, status string, ok bool) {
	pidStr := strconv.FormatInt(pid, 10)
	paths := []string{
		path.Join("/proc", pidStr, "attr/apparmor/current"),
		path.Join("/proc", pidStr, "attr/current"),
	}

	for _, path := range paths {
		data, err := afero.ReadFile(fs, path)
		if err != nil {
			continue
		}

		profile, status, ok = parseApparmorCurrentLabel(string(data))
		if ok {
			return profile, status, true
		}
	}

	return "", "", false
}

func apparmorProcessExecutable(proc *processmgr.OSProcess) string {
	if proc.Command != "" {
		fields := strings.Fields(proc.Command)
		if len(fields) > 0 && strings.Contains(fields[0], "/") {
			return fields[0]
		}
	}

	if proc.Executable != "" {
		return proc.Executable
	}
	if proc.Command != "" {
		return proc.Command
	}
	return strconv.FormatInt(proc.Pid, 10)
}

func parseApparmorProfileLine(line string) (name string, mode string, ok bool) {
	return parseApparmorModeLine(line)
}

func parseApparmorCurrentLabel(content string) (profile string, status string, ok bool) {
	line := strings.TrimSpace(strings.TrimRight(content, "\x00"))
	if line == "unconfined" {
		return "unconfined", "unconfined", true
	}
	return parseApparmorModeLine(line)
}

func parseApparmorModeLine(line string) (name string, mode string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || !strings.HasSuffix(line, ")") {
		return "", "", false
	}

	idx := strings.LastIndex(line, " (")
	if idx <= 0 {
		return "", "", false
	}

	name = strings.TrimSpace(line[:idx])
	mode = strings.TrimSpace(line[idx+2 : len(line)-1])
	if name == "" || mode == "" {
		return "", "", false
	}

	return name, mode, true
}

// installed reports whether this host has AppArmor, the way selinux.installed
// reports it for SELinux. It is the field a policy gates on: the ones below
// describe a host that has AppArmor, and answer for absence rather than
// failing so that gate can be evaluated at all.
func (a *mqlApparmor) installed() (bool, error) {
	if _, err := a.fetchStatus(); err != nil {
		if errors.Is(err, errApparmorNotPresent) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (a *mqlApparmor) version() (string, error) {
	status, err := a.fetchStatus()
	if err != nil {
		// A host without AppArmor has no version, which is not the same as an
		// empty one, so the field resolves to null.
		if errors.Is(err, errApparmorNotPresent) {
			a.Version.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", err
	}
	// The kernel listing has no status version.
	if !status.versionKnown {
		a.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return status.Version, nil
}

func (a *mqlApparmor) profiles() ([]any, error) {
	status, err := a.fetchStatus()
	if err != nil {
		// A host without AppArmor loads no profiles. That is a measured zero
		// rather than an unread list, so it is an empty list and not null.
		if errors.Is(err, errApparmorNotPresent) {
			return []any{}, nil
		}
		return nil, err
	}

	res := make([]any, 0, len(status.Profiles))
	for name, mode := range status.Profiles {
		r, err := CreateResource(a.MqlRuntime, "apparmor.profile", map[string]*llx.RawData{
			"name": llx.StringData(name),
			"mode": llx.StringData(mode),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlApparmor) processes() ([]any, error) {
	status, err := a.fetchStatus()
	if err != nil {
		// Likewise: a host without AppArmor confines no process.
		if errors.Is(err, errApparmorNotPresent) {
			return []any{}, nil
		}
		return nil, err
	}

	confined, err := a.confinedProcesses(status)
	if err != nil {
		return nil, err
	}

	var res []any
	for executable, procs := range confined {
		for _, p := range procs {
			pid, err := strconv.Atoi(p.PID)
			if err != nil {
				return nil, errors.New("invalid pid " + p.PID)
			}
			r, err := CreateResource(a.MqlRuntime, "apparmor.process", map[string]*llx.RawData{
				"executable": llx.StringData(executable),
				"profile":    llx.StringData(p.Profile),
				"pid":        llx.IntData(int64(pid)),
				"status":     llx.StringData(p.Status),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlApparmorProfile) id() (string, error) {
	return "apparmor.profile:" + a.Name.Data, nil
}

func (a *mqlApparmorProcess) id() (string, error) {
	return "apparmor.process:" + a.Executable.Data + ":" + strconv.FormatInt(a.Pid.Data, 10), nil
}
