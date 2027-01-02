// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
	"go.mondoo.com/mql/providers/os/resources/procfs"
)

// resolveProcessManager is processes.ResolveManager, a variable so that tests
// can count the lookups a query makes.
var resolveProcessManager = processes.ResolveManager

type mqlProcessInternal struct {
	processInfoError error
	lock             sync.Mutex
	// fromListing marks a process created from its pid alone as part of a
	// list (runningBinaries). Its details come from the processes listing,
	// one read for all of them, instead of one lookup per process.
	fromListing bool

	// mountNs is whether the process sees the scan's filesystem, see
	// sharesFilesystem.
	mountNsLock sync.Mutex
	mountNs     plugin.TValue[bool]

	// uid is the effective user ID the process manager read, nil when it
	// reads none
	uid *int64
	// argv is the kernel's argv when the process manager read it, nil when
	// it only has the space-joined command
	argv []string
}

// processesError attaches the refusal kind to a hidepid refusal when
// structured errors are on. Without them it stays a plain error: v13 returned
// the scanner's own processes as if they were the full list, which is the
// fail-open this error replaces.
func processesError(err error) error {
	var hidden *processes.HiddenProcessesError
	if errors.As(err, &hidden) && plugin.StructuredErrors() {
		return llx.Forbidden(err)
	}
	return err
}

func initProcess(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// do not try to resolve the process if we already go all parameters
	// NOTE: this happens for a call like processes.list
	if len(args) > 2 {
		return args, nil, nil
	}

	pidValue, ok := args["pid"]
	if ok {
		pid, ok := pidValue.Value.(int64)
		if !ok {
			return nil, nil, errors.New("pid has invalid type")
		}

		// lets do minimal IO in initialize
		conn := runtime.Connection.(shared.Connection)
		opm, err := resolveProcessManager(conn)
		if err != nil {
			return nil, nil, errors.New("cannot find process manager")
		}

		// check that the PID exists
		exists, err := opm.Exists(pid)
		var hidden *processes.HiddenProcessesError
		if errors.As(err, &hidden) {
			return nil, nil, processesError(err)
		}
		if err != nil || !exists {
			return nil, nil, errors.New("process " + strconv.FormatInt(pid, 10) + " does not exist")
		}
	}
	return args, nil, nil
}

func (p *mqlProcess) id() (string, error) {
	return strconv.FormatInt(p.Pid.Data, 10), nil
}

func (p *mqlProcess) state() (string, error) {
	return "", p.gatherProcessInfo()
}

func (p *mqlProcess) executable() (string, error) {
	return "", p.gatherProcessInfo()
}

func (p *mqlProcess) command() (string, error) {
	return "", p.gatherProcessInfo()
}

func (p *mqlProcess) flags() (map[string]any, error) {
	cmd := p.GetCommand()
	if cmd.Error != nil {
		return nil, cmd.Error
	}

	p.lock.Lock()
	argv := p.argv
	p.lock.Unlock()

	conn := p.MqlRuntime.Connection.(shared.Connection)
	if argv == nil && isLinuxAsset(conn) {
		argv = readProcArgv(conn, p.Pid.Data, cmd.Data)
	}

	fs := processes.FlagSet{}
	var err error
	if argv != nil {
		err = fs.ParseArgv(argv)
	} else if isWindowsAsset(conn) {
		// executable is only a hint for finding the end of an unquoted
		// program path, so a failure to read it is not a failure of flags
		exe := p.GetExecutable()
		if exe.Error != nil {
			log.Debug().Err(exe.Error).Msg("process executable unavailable, splitting argv[0] without it")
		}
		err = fs.ParseWindowsCommand(cmd.Data, exe.Data)
	} else {
		err = fs.ParseCommand(cmd.Data)
	}
	if err != nil {
		return nil, err
	}
	flags := fs.Map()

	res := map[string]any{}
	for k := range flags {
		res[k] = flags[k]
	}
	return res, nil
}

// readProcArgv reads a process's argv from /proc/<pid>/cmdline, for process
// managers that only have the space-joined command from ps (SSH). It runs cat
// rather than going through the file system, whose stat of a /proc file
// fails over SSH on some targets (RHEL 9). It returns nil when the file
// cannot be read. pid is numeric, which is what keeps the command line safe
// to build by concatenation.
func readProcArgv(conn shared.Connection, pid int64, command string) []string {
	c, err := conn.RunCommand("cat /proc/" + strconv.FormatInt(pid, 10) + "/cmdline")
	if err != nil || c == nil || c.ExitStatus != 0 {
		return nil
	}
	data, err := io.ReadAll(c.Stdout)
	if err != nil {
		return nil
	}
	return argvForCommand(data, command)
}

// argvForCommand splits a /proc/<pid>/cmdline into argv, or returns nil when
// it is empty or no longer belongs to the process whose command was listed
// (the pid was reused). ps writes each NUL as a space, so an empty argument
// shows up as a run of spaces; the two are compared with runs of whitespace
// collapsed.
func argvForCommand(data []byte, command string) []string {
	if len(data) == 0 {
		return nil
	}
	joined := strings.Fields(strings.ReplaceAll(string(data), "\x00", " "))
	if strings.Join(joined, " ") != strings.Join(strings.Fields(command), " ") {
		return nil
	}
	return procfs.ParseProcessArgv(data)
}

func isWindowsAsset(conn shared.Connection) bool {
	asset := conn.Asset()
	return asset != nil && asset.Platform != nil && asset.Platform.IsFamily("windows")
}

type ProcessCallbackTrigger func()

func (p *mqlProcess) gatherProcessInfo() error {
	p.lock.Lock()
	fromListing := p.fromListing
	p.lock.Unlock()
	if fromListing {
		// processes.list fills in this process if the pid is still running
		p.readListing()
	}

	p.lock.Lock()
	defer p.lock.Unlock()

	if p.processInfoError != nil {
		return p.processInfoError
	}
	if p.State.IsSet() && p.Executable.IsSet() && p.Command.IsSet() {
		return nil
	}

	conn := p.MqlRuntime.Connection.(shared.Connection)
	opm, err := resolveProcessManager(conn)
	if err != nil {
		p.processInfoError = fmt.Errorf("cannot find process manager: %w", err)
		return p.processInfoError
	}

	process, err := opm.Process(p.Pid.Data)
	if err != nil {
		p.processInfoError = processesError(fmt.Errorf("cannot gather process details: %w", err))
		return p.processInfoError
	}
	// A manager may report a pid it cannot find without an error. Guard the
	// dereference so an unresolvable process surfaces as an error rather than
	// taking down the provider.
	if process == nil {
		p.processInfoError = fmt.Errorf("cannot gather process details: process %d does not exist", p.Pid.Data)
		return p.processInfoError
	}

	p.State = plugin.TValue[string]{Data: process.State, State: plugin.StateIsSet}
	p.Executable = plugin.TValue[string]{Data: process.Executable, State: plugin.StateIsSet}
	p.Command = plugin.TValue[string]{Data: process.Command, State: plugin.StateIsSet}
	p.uid = process.Uid
	p.argv = process.Argv

	return nil
}

// user resolves the process's user ID in the list of users, which is read
// once for all processes.
func (p *mqlProcess) user() (*mqlUser, error) {
	if err := p.gatherProcessInfo(); err != nil {
		return nil, err
	}
	p.lock.Lock()
	uid := p.uid
	p.lock.Unlock()
	if uid != nil {
		users, err := indexedUsers(p.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if user := users.usersByID[*uid]; user != nil {
			return user, nil
		}
	}
	p.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// readListing reads the processes listing, which fills in every process
// created before it. A listing that fails leaves the process to be looked up
// on its own.
func (p *mqlProcess) readListing() {
	raw, err := CreateResource(p.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		log.Debug().Err(err).Msg("mql[processes]> could not create processes")
		return
	}
	if list := raw.(*mqlProcesses).GetList(); list.Error != nil {
		log.Debug().Err(list.Error).Msg("mql[processes]> could not list processes, looking up the process on its own")
	}
}

// setListed sets the fields the listing read, unless they are already set.
// A process created from its pid before the listing ran is the cached
// resource the listing gets back from CreateResource.
func (p *mqlProcess) setListed(proc *processes.OSProcess) {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.uid == nil {
		p.uid = proc.Uid
	}
	if p.argv == nil {
		p.argv = proc.Argv
	}
	if !p.State.IsSet() {
		p.State = plugin.TValue[string]{Data: proc.State, State: plugin.StateIsSet}
	}
	if !p.Executable.IsSet() {
		p.Executable = plugin.TValue[string]{Data: proc.Executable, State: plugin.StateIsSet}
	}
	if !p.Command.IsSet() {
		p.Command = plugin.TValue[string]{Data: proc.Command, State: plugin.StateIsSet}
	}
}

type mqlProcessesInternal struct {
	ByPID map[int64]*mqlProcess

	// bySocketID maps a socket inode to the process holding it, see bySocket.
	socketsLock sync.Mutex
	bySocketID  plugin.TValue[map[int64]*mqlProcess]

	// openFiles holds the open files of every process, see allOpenFiles.
	openFiles openFilesCache
}

func (p *mqlProcesses) list() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	if hasNoRunningSystem(conn) {
		return nil, llx.NotApplicable(errors.New("processes need a running system, and this asset is a filesystem without one"))
	}
	opm, err := resolveProcessManager(conn)
	if opm == nil || err != nil {
		log.Debug().Err(err).Msg("mql[processes]> could not retrieve process resolver")
		return nil, errors.New("cannot find process manager")
	}

	// retrieve all system processes
	procs, err := opm.List()
	if err != nil {
		log.Warn().Err(err).Msg("mql[processes]> could not retrieve process list")
		// A hidepid refusal is an error even without structured errors: v13
		// returned the scanner's own processes as the full list, and that
		// partial list is not kept behind the flag (see processesError).
		var hidden *processes.HiddenProcessesError
		if errors.As(err, &hidden) {
			return nil, processesError(err)
		}
		return nil, fmt.Errorf("could not retrieve process list")
	}
	log.Debug().Int("processes", len(procs)).Msg("mql[processes]> running processes")

	result := make([]any, len(procs))

	for i := range procs {
		proc := procs[i]

		o, err := CreateResource(p.MqlRuntime, "process", map[string]*llx.RawData{
			"pid":        llx.IntData(proc.Pid),
			"executable": llx.StringData(proc.Executable),
			"command":    llx.StringData(proc.Command),
			"state":      llx.StringData(proc.State),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlProcess).setListed(proc)

		result[i] = o
	}

	return result, p.refreshCache(result)
}

func (p *mqlProcesses) refreshCache(all []any) error {
	if all == nil {
		raw := p.GetList()
		if raw.Error != nil {
			return raw.Error
		}
		all = raw.Data
	}

	processesMap := make(map[int64]*mqlProcess, len(all))
	for i := range all {
		process := all[i].(*mqlProcess)
		processesMap[process.Pid.Data] = process
	}

	p.ByPID = processesMap
	return nil
}

// bySocket maps every socket inode to the process that holds it open.
//
// Finding the sockets means resolving every open file descriptor of every
// process, more work than the listing itself and over docker exec a command
// per descriptor. Only ports needs them, so they are read here, the first
// time ports asks, and not by list(): policies list processes by executable
// on every Linux asset (the Kubernetes filters do) and never use them.
func (p *mqlProcesses) bySocket() (map[int64]*mqlProcess, error) {
	p.socketsLock.Lock()
	defer p.socketsLock.Unlock()

	if p.bySocketID.State&plugin.StateIsSet != 0 {
		return p.bySocketID.Data, p.bySocketID.Error
	}
	res, err := p.readSockets()
	p.bySocketID = plugin.TValue[map[int64]*mqlProcess]{Data: res, Error: err, State: plugin.StateIsSet}
	return res, err
}

func (p *mqlProcesses) readSockets() (map[int64]*mqlProcess, error) {
	list := p.GetList()
	if list.Error != nil {
		return nil, list.Error
	}

	conn := p.MqlRuntime.Connection.(shared.Connection)
	opm, err := resolveProcessManager(conn)
	if opm == nil || err != nil {
		log.Debug().Err(err).Msg("mql[processes]> could not retrieve process resolver")
		return nil, errors.New("cannot find process manager")
	}
	inodesByPid, err := opm.ListSocketInodesByProcess()
	if err != nil {
		log.Warn().Err(err).Msg("mql[processes]> could not retrieve processes socket inodes")
		return nil, fmt.Errorf("could not retrieve processes socket inodes")
	}
	return indexSockets(list.Data, inodesByPid), nil
}

// indexSockets maps each socket inode in inodesByPid to the listed process
// with that pid. Inodes of a pid that is not in the list (a process started
// after the listing) have no process to point at and are left out.
func indexSockets(list []any, inodesByPid map[int64]plugin.TValue[[]int64]) map[int64]*mqlProcess {
	res := map[int64]*mqlProcess{}
	for i := range list {
		process := list[i].(*mqlProcess)
		for _, inode := range inodesByPid[process.Pid.Data].Data {
			res[inode] = process
		}
	}
	return res
}

// selinuxContext reads the security context of the process from
// /proc/<pid>/attr/current. The file also exists under AppArmor and other
// security modules, where it holds their label, so the context is read only
// while SELinux is enabled in the running kernel.
func (p *mqlProcess) selinuxContext() (*mqlSelinuxContext, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().GetPlatform()
	if pf == nil || !pf.IsFamily("linux") {
		p.SelinuxContext.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	raw, err := CreateResource(p.MqlRuntime, "selinux", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	enabled, err := raw.(*mqlSelinux).kernelEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		p.SelinuxContext.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	path := "/proc/" + strconv.FormatInt(p.Pid.Data, 10) + "/attr/current"
	data, err := afero.ReadFile(conn.FileSystem(), path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, llx.Forbidden(fmt.Errorf("cannot read the SELinux context of process %d: %w", p.Pid.Data, err))
		}
		return nil, fmt.Errorf("cannot read the SELinux context of process %d: %w", p.Pid.Data, err)
	}
	ctx, err := parseSelinuxContext(string(data))
	if err != nil {
		return nil, err
	}
	return newSelinuxContext(p.MqlRuntime, ctx)
}
