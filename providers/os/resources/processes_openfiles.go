// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
)

// openFilesCache holds the open files of every process, read once for all of
// them: over a container or SSH connection that is one command instead of one
// per process.
type openFilesCache struct {
	lock sync.Mutex
	read bool
	data map[int64]plugin.TValue[[]processes.OpenFile]
	err  error
}

type mqlProcessOpenFileInternal struct {
	process *mqlProcess
}

type mqlProcessMemoryRegionInternal struct {
	process *mqlProcess
}

// fileReader returns the process manager when it can read open files and
// memory maps, and nil when it cannot (a system other than Linux).
func fileReader(runtime *plugin.Runtime) (processes.ProcessFileReader, error) {
	conn := runtime.Connection.(shared.Connection)
	opm, err := resolveProcessManager(conn)
	if err != nil {
		return nil, err
	}
	reader, _ := opm.(processes.ProcessFileReader)
	return reader, nil
}

// allOpenFiles reads the open files of every process, once per scan.
func (p *mqlProcesses) allOpenFiles(reader processes.ProcessFileReader) (map[int64]plugin.TValue[[]processes.OpenFile], error) {
	p.openFiles.lock.Lock()
	defer p.openFiles.lock.Unlock()
	if !p.openFiles.read {
		p.openFiles.data, p.openFiles.err = reader.OpenFiles()
		p.openFiles.read = true
	}
	return p.openFiles.data, p.openFiles.err
}

func (p *mqlProcess) openFiles() ([]any, error) {
	reader, err := fileReader(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if reader == nil {
		p.OpenFiles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(p.MqlRuntime, "processes", nil)
	if err != nil {
		return nil, err
	}
	all, err := obj.(*mqlProcesses).allOpenFiles(reader)
	if errors.Is(err, errors.ErrUnsupported) {
		p.OpenFiles.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	pid := p.Pid.Data
	entry, ok := all[pid]
	if !ok {
		// A process that exited after it was listed holds nothing open; over SSH
		// that is always so for the ps that made the list. One that started after
		// the open files were read was not looked at, which is an error.
		if _, err := reader.MemoryMap(pid); errors.Is(err, llx.ErrNotFound) {
			return []any{}, nil
		}
		return nil, llx.NotFound(fmt.Errorf("process %d was not running when the open files were read", pid))
	}
	if entry.Error != nil {
		return nil, entry.Error
	}

	res := make([]any, 0, len(entry.Data))
	for _, f := range entry.Data {
		path, kind, deleted := processes.ClassifyFDTarget(f.Target)
		o, err := CreateResource(p.MqlRuntime, "process.openFile", map[string]*llx.RawData{
			"__id":    llx.StringData(strconv.FormatInt(pid, 10) + "/" + strconv.FormatInt(f.FD, 10)),
			"fd":      llx.IntData(f.FD),
			"type":    llx.StringData(kind),
			"path":    llx.StringData(path),
			"deleted": llx.BoolData(deleted),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlProcessOpenFile).process = p
		res = append(res, o)
	}
	return res, nil
}

func (p *mqlProcess) memoryRegions() ([]any, error) {
	reader, err := fileReader(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if reader == nil {
		p.MemoryRegions.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	pid := p.Pid.Data
	regions, err := reader.MemoryMap(pid)
	if errors.Is(err, errors.ErrUnsupported) {
		p.MemoryRegions.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if errors.Is(err, llx.ErrNotFound) {
		// the process exited after it was listed, so it maps nothing
		return []any{}, nil
	}
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(regions))
	for _, r := range regions {
		path, kind, deleted := processes.ClassifyRegionPath(r.Path)
		o, err := CreateResource(p.MqlRuntime, "process.memoryRegion", map[string]*llx.RawData{
			"__id":        llx.StringData(strconv.FormatInt(pid, 10) + "/" + r.Address),
			"type":        llx.StringData(kind),
			"address":     llx.StringData(r.Address),
			"sizeBytes":   llx.IntData(r.Size),
			"permissions": llx.StringData(r.Permissions),
			"offset":      llx.IntData(r.Offset),
			"device":      llx.StringData(r.Device),
			"inode":       llx.IntData(r.Inode),
			"path":        llx.StringData(path),
			"deleted":     llx.BoolData(deleted),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlProcessMemoryRegion).process = p
		res = append(res, o)
	}
	return res, nil
}

// sharesFilesystem reports whether the paths a process sees are the scan's
// paths, read once per process.
func (p *mqlProcess) sharesFilesystem() (bool, error) {
	p.mountNsLock.Lock()
	defer p.mountNsLock.Unlock()
	if p.mountNs.State&plugin.StateIsSet == 0 {
		reader, err := fileReader(p.MqlRuntime)
		if err == nil && reader == nil {
			err = errors.ErrUnsupported
		}
		if err == nil {
			p.mountNs.Data, err = reader.SharesMountNamespace(p.Pid.Data)
		}
		p.mountNs.Error = err
		p.mountNs.State = plugin.StateIsSet
	}
	return p.mountNs.Data, p.mountNs.Error
}

// processFile is the file at path as the process sees it. It is null when
// there is no such file to point at: path is not a file, the file was
// removed, or the process sees another filesystem than the scan.
func processFile(runtime *plugin.Runtime, process *mqlProcess, path string, isFile bool, deleted bool, field *plugin.TValue[*mqlFile]) (*mqlFile, error) {
	if !isFile || deleted || process == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	shares, err := process.sharesFilesystem()
	if err != nil {
		return nil, err
	}
	if !shares {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := NewResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (f *mqlProcessOpenFile) file() (*mqlFile, error) {
	return processFile(f.MqlRuntime, f.process, f.Path.Data, f.Type.Data == processes.FDKindFile, f.Deleted.Data, &f.File)
}

func (r *mqlProcessMemoryRegion) file() (*mqlFile, error) {
	return processFile(r.MqlRuntime, r.process, r.Path.Data, r.Type.Data == processes.RegionKindFile, r.Deleted.Data, &r.File)
}
