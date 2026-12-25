// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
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
	// uid is the effective user ID the process manager read, nil when it
	// reads none
	uid *int64
	// commandLine is the command line with its secrets, see rawCommand. It is
	// nil until the process has been read.
	commandLine *string
	// commandSecret is set when a secret was masked in the command line
	commandSecret bool

	environ maskedEnvironment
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

// possibleSecret reports whether a secret was masked in the command line.
func (p *mqlProcess) possibleSecret() (bool, error) {
	if cmd := p.GetCommand(); cmd.Error != nil {
		return false, cmd.Error
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	return p.commandSecret, nil
}

// rawCommand returns the command line without masking its secrets, for
// resources that read their settings from it or compare it with the live one.
// It must not end up in a field, an error or a log message.
func (p *mqlProcess) rawCommand() (string, error) {
	cmd := p.GetCommand()
	if cmd.Error != nil {
		return "", cmd.Error
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.commandLine == nil {
		return cmd.Data, nil
	}
	return *p.commandLine, nil
}

// setCommand sets the command line, with its secrets masked in the field. The
// caller holds the lock.
func (p *mqlProcess) setCommand(proc *processes.OSProcess) {
	masked, secret := redactProcessCommand(proc.Command, proc.Argv)
	p.commandLine = &proc.Command
	p.commandSecret = secret
	p.Command = plugin.TValue[string]{Data: masked, State: plugin.StateIsSet}
}

func (p *mqlProcess) flags() (map[string]any, error) {
	cmd := p.GetCommand()
	if cmd.Error != nil {
		return nil, cmd.Error
	}

	fs := processes.FlagSet{}
	var err error
	if isWindowsAsset(p.MqlRuntime.Connection.(shared.Connection)) {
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
		p.processInfoError = fmt.Errorf("cannot gather process details: %w", err)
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
	p.setCommand(process)
	p.uid = process.Uid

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
	if !p.State.IsSet() {
		p.State = plugin.TValue[string]{Data: proc.State, State: plugin.StateIsSet}
	}
	if !p.Executable.IsSet() {
		p.Executable = plugin.TValue[string]{Data: proc.Executable, State: plugin.StateIsSet}
	}
	if !p.Command.IsSet() {
		p.setCommand(proc)
	}
}

type mqlProcessesInternal struct {
	ByPID map[int64]*mqlProcess

	// bySocketID maps a socket inode to the process holding it, see bySocket.
	socketsLock sync.Mutex
	bySocketID  plugin.TValue[map[int64]*mqlProcess]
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
		return nil, fmt.Errorf("could not retrieve process list")
	}
	log.Debug().Int("processes", len(procs)).Msg("mql[processes]> running processes")

	result := make([]any, len(procs))

	for i := range procs {
		proc := procs[i]

		// setListed sets the command, which can hold secrets
		o, err := CreateResource(p.MqlRuntime, "process", map[string]*llx.RawData{
			"pid":        llx.IntData(proc.Pid),
			"executable": llx.StringData(proc.Executable),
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
