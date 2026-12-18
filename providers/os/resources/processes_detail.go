// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
)

// processDetails reads the details of every process once, for all process
// resources of the asset. A nil map means the process manager does not read
// details (Windows), and every detail field is null.
func (p *mqlProcesses) processDetails() (map[int64]*processes.ProcessDetail, error) {
	p.detailsLock.Lock()
	defer p.detailsLock.Unlock()
	if p.details.State&plugin.StateIsSet != 0 {
		return p.details.Data, p.details.Error
	}

	var res map[int64]*processes.ProcessDetail
	conn := p.MqlRuntime.Connection.(shared.Connection)
	opm, err := resolveProcessManager(conn)
	if err == nil {
		if detailer, ok := opm.(processes.ProcessDetailer); ok {
			res, err = detailer.Details()
			if err != nil {
				log.Debug().Err(err).Msg("mql[processes]> could not read process details")
			}
		}
	}
	p.details = plugin.TValue[map[int64]*processes.ProcessDetail]{Data: res, Error: err, State: plugin.StateIsSet}
	return res, err
}

// detail returns this process's details, nil when they are not known: the
// manager reads none, or the process exited before they were read.
func (p *mqlProcess) detail() (*processes.ProcessDetail, error) {
	raw, err := CreateResource(p.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all, err := raw.(*mqlProcesses).processDetails()
	if err != nil || all == nil {
		return nil, err
	}
	return all[p.Pid.Data], nil
}

func (p *mqlProcess) parent() (*mqlProcess, error) {
	d, err := p.detail()
	if err != nil {
		return nil, err
	}
	if d == nil || !d.HasPPid || d.PPid <= 0 {
		p.Parent = plugin.TValue[*mqlProcess]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}

	raw, err := CreateResource(p.MqlRuntime, "processes", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := raw.(*mqlProcesses)
	if list := all.GetList(); list.Error != nil {
		return nil, list.Error
	}
	parent, ok := all.ByPID[d.PPid]
	if !ok {
		p.Parent = plugin.TValue[*mqlProcess]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return parent, nil
}

func (p *mqlProcess) user() (*mqlUser, error) {
	d, err := p.detail()
	if err != nil {
		return nil, err
	}
	if d == nil || !d.HasUid {
		p.User = plugin.TValue[*mqlUser]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	raw, err := CreateResource(p.MqlRuntime, "users", nil)
	if err != nil {
		return nil, err
	}
	user, err := raw.(*mqlUsers).findID(d.Uid)
	if err != nil {
		if _, ok := errors.AsType[resources.NotFoundError](err); ok {
			p.User = plugin.TValue[*mqlUser]{State: plugin.StateIsSet | plugin.StateIsNull}
			return nil, nil
		}
		return nil, err
	}
	return user, nil
}

func (p *mqlProcess) workingDirectory() (string, error) {
	d, err := p.detail()
	if err != nil {
		return "", err
	}
	if d == nil || !d.HasCwd {
		p.WorkingDirectory = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
		return "", nil
	}
	return d.Cwd, nil
}

func (p *mqlProcess) startTime() (*time.Time, error) {
	d, err := p.detail()
	if err != nil {
		return nil, err
	}
	if d == nil || d.Start.IsZero() {
		p.StartTime = plugin.TValue[*time.Time]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return &d.Start, nil
}

func (p *mqlProcess) residentMemory() (int64, error) {
	d, err := p.detail()
	if err != nil {
		return 0, err
	}
	if d == nil || !d.HasResident {
		p.ResidentMemory = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
		return 0, nil
	}
	return d.ResidentBytes, nil
}

func (p *mqlProcess) cpuTime() (*time.Time, error) {
	d, err := p.detail()
	if err != nil {
		return nil, err
	}
	if d == nil || !d.HasCPU {
		p.CpuTime = plugin.TValue[*time.Time]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return new(llx.DurationToTime(int64(d.CPUTime / time.Second))), nil
}
