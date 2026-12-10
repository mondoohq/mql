// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
	"go.mondoo.com/mql/providers/os/resources/runningbinaries"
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
	p.Command = plugin.TValue[string]{Data: process.Command, State: plugin.StateIsSet}

	return nil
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
}

func (p *mqlProcesses) list() ([]any, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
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

// compute_package returns the installed package that owns the executable the
// process runs, through the connection's runningBinaries, whose owners are
// resolved once for every binary: a query over every process costs one
// package-manager query, not one per process.
//
// Null is kept for the processes known to run no file of an installed
// package. Whatever could not be read is an error, since null would say that
// no package owns an executable nobody looked at.
func (p *mqlProcess) compute_package() (*mqlPackage, error) {
	rb, err := sharedRunningBinaries(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pid := p.Pid.Data
	state, err := rb.processState(pid)
	if err != nil {
		return nil, err
	}
	switch state {
	case runningbinaries.StateKernel, runningbinaries.StateFileless, runningbinaries.StateForeignRoot:
		// no executable file, or one of another root file system, whose
		// own package database owns it
		p.Package.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	case runningbinaries.StateUnreadable:
		return nil, llx.Forbidden(fmt.Errorf("cannot read the executable of process %d", pid))
	case runningbinaries.StateReplaced:
		// The package that owns the path now owns the file that replaced
		// the running one, in another version or another package.
		return nil, llx.NotFound(fmt.Errorf("the executable of process %d was deleted or replaced since the process started, so the package it came from is not known", pid))
	}

	bin, ok, err := rb.binaryOfPid(pid)
	if err != nil {
		return nil, err
	}
	if !ok {
		conn := p.MqlRuntime.Connection.(shared.Connection)
		if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily("linux") {
			// every running process is in the listing or has a state
			return nil, llx.NotFound(fmt.Errorf("process %d was not running when the process executables were read", pid))
		}
		// macOS and Windows do not say whether the process exited, has no
		// executable, or refused it
		return nil, fmt.Errorf("the executable of process %d is not known", pid)
	}
	pkg := bin.GetPackage()
	if pkg.Error != nil {
		return nil, pkg.Error
	}
	if pkg.Data == nil {
		p.Package.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pkg.Data, nil
}
