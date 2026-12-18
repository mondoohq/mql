// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
)

// detailingProcessManager is countingProcessManager with details.
type detailingProcessManager struct {
	countingProcessManager
	details    map[int64]*processes.ProcessDetail
	detailErr  error
	detailRuns atomic.Int64
}

func (m *detailingProcessManager) Details() (map[int64]*processes.ProcessDetail, error) {
	m.detailRuns.Add(1)
	return m.details, m.detailErr
}

func newDetailRuntime(t *testing.T, pm processes.OSProcessManager) *plugin.Runtime {
	t.Helper()
	mfs := afero.NewMemMapFs()
	require.NoError(t, mfs.MkdirAll("/proc/self", 0o755))
	writeMemFSFile(t, mfs, "/etc/passwd", []byte("root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"))
	writeMemFSFile(t, mfs, "/etc/group", []byte("root:x:0:\nwww-data:x:33:\n"))
	rt := memFSRuntimeOn(t, mfs, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}})

	orig := resolveProcessManager
	resolveProcessManager = func(shared.Connection) (processes.OSProcessManager, error) { return pm, nil }
	t.Cleanup(func() { resolveProcessManager = orig })
	return rt
}

func detailProcess(t *testing.T, rt *plugin.Runtime, pid int64) *mqlProcess {
	t.Helper()
	raw, err := CreateResource(rt, "processes", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := raw.(*mqlProcesses).GetList()
	require.NoError(t, list.Error)
	for _, x := range list.Data {
		if p := x.(*mqlProcess); p.Pid.Data == pid {
			return p
		}
	}
	t.Fatalf("process %d not listed", pid)
	return nil
}

// Synthetic: a web server under init, an orphan whose parent is not listed,
// a process with an unknown uid, and a kernel thread; the parse of real /proc
// and ps output is tested in the processes package.
func TestProcessDetailFields(t *testing.T) {
	start := time.Unix(1797571507, 0).UTC()
	pm := &detailingProcessManager{
		countingProcessManager: countingProcessManager{procs: []*processes.OSProcess{
			{Pid: 1, Executable: "init"},
			{Pid: 100, Executable: "nginx"},
			{Pid: 200, Executable: "worker"},
			{Pid: 300, Executable: "app"},
			{Pid: 2, Executable: "kthreadd"},
		}},
		details: map[int64]*processes.ProcessDetail{
			1:   {PPid: 0, HasPPid: true, Uid: 0, HasUid: true},
			100: {PPid: 1, HasPPid: true, Uid: 33, HasUid: true, ResidentBytes: 4096, HasResident: true, CPUTime: 90 * time.Second, HasCPU: true, Start: start, Cwd: "/var/www", HasCwd: true},
			200: {PPid: 4242, HasPPid: true, Uid: 0, HasUid: true},
			300: {PPid: 1, HasPPid: true, Uid: 5000, HasUid: true},
			2:   {PPid: 0, HasPPid: true, Uid: 0, HasUid: true, HasCPU: true},
		},
	}
	rt := newDetailRuntime(t, pm)

	nginx := detailProcess(t, rt, 100)
	parent := nginx.GetParent()
	require.NoError(t, parent.Error)
	require.NotNil(t, parent.Data)
	assert.Equal(t, int64(1), parent.Data.Pid.Data)
	user := nginx.GetUser()
	require.NoError(t, user.Error)
	assert.Equal(t, "www-data", user.Data.GetName().Data)
	assert.Equal(t, "/var/www", nginx.GetWorkingDirectory().Data)
	assert.Equal(t, int64(4096), nginx.GetResidentMemory().Data)
	assert.Equal(t, start, *nginx.GetStartTime().Data)
	assert.Equal(t, llx.DurationToTime(90), *nginx.GetCpuTime().Data)

	assert.True(t, detailProcess(t, rt, 1).GetParent().IsNull(), "init has no parent")
	assert.True(t, detailProcess(t, rt, 200).GetParent().IsNull(), "a parent that is not listed")
	assert.True(t, detailProcess(t, rt, 300).GetUser().IsNull(), "a uid with no user")

	kthread := detailProcess(t, rt, 2)
	assert.True(t, kthread.GetResidentMemory().IsNull(), "a kernel thread has no resident memory")
	assert.True(t, kthread.GetWorkingDirectory().IsNull())
	assert.True(t, kthread.GetStartTime().IsNull())

	assert.Equal(t, int64(1), pm.detailRuns.Load(), "one read for every process")
}

// Synthetic: a manager without details (Windows) answers null, a failed read
// is an error on every field, and a process that exited before the details
// were read answers null.
func TestProcessDetailFieldsUnavailable(t *testing.T) {
	procs := []*processes.OSProcess{{Pid: 10, Executable: "svc"}}

	rt := newDetailRuntime(t, &countingProcessManager{procs: procs})
	p := detailProcess(t, rt, 10)
	assert.True(t, p.GetParent().IsNull())
	assert.True(t, p.GetUser().IsNull())
	assert.True(t, p.GetCpuTime().IsNull())
	assert.NoError(t, p.GetCpuTime().Error)

	failing := &detailingProcessManager{countingProcessManager: countingProcessManager{procs: procs}, detailErr: errors.New("permission denied")}
	rt = newDetailRuntime(t, failing)
	p = detailProcess(t, rt, 10)
	assert.Error(t, p.GetStartTime().Error)
	assert.Error(t, p.GetParent().Error)

	exited := &detailingProcessManager{countingProcessManager: countingProcessManager{procs: procs}, details: map[int64]*processes.ProcessDetail{}}
	rt = newDetailRuntime(t, exited)
	p = detailProcess(t, rt, 10)
	assert.True(t, p.GetResidentMemory().IsNull())
	assert.NoError(t, p.GetResidentMemory().Error)
}
