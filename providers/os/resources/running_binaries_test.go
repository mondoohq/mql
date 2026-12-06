// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
	"go.mondoo.com/mql/providers/os/resources/runningbinaries"
	"go.mondoo.com/mql/utils/syncx"
)

// countingProcessManager answers from a fixed list and counts the calls, so a
// test can tell one listing from one lookup per process.
type countingProcessManager struct {
	procs     []*processes.OSProcess
	listErr   error
	lists     atomic.Int64
	processes atomic.Int64
}

func (m *countingProcessManager) Name() string { return "counting" }

func (m *countingProcessManager) Exists(pid int64) (bool, error) {
	p, _ := m.Process(pid)
	return p != nil, nil
}

func (m *countingProcessManager) Process(pid int64) (*processes.OSProcess, error) {
	m.processes.Add(1)
	for _, p := range m.procs {
		if p.Pid == pid {
			return p, nil
		}
	}
	return nil, fmt.Errorf("process %d does not exist", pid)
}

func (m *countingProcessManager) List() ([]*processes.OSProcess, error) {
	m.lists.Add(1)
	return m.procs, m.listErr
}

func (m *countingProcessManager) ListSocketInodesByProcess() (map[int64]plugin.TValue[[]int64], error) {
	return nil, nil
}

// Measured: d11-26-en, Windows 11 Pro 26H2 build 26300.9974, 2026-12-05, rows
// of `processes.list` from a local scan (lsass and MsMpEng are protected, so
// Get-Process returns no path for them).
func measuredWindowsProcesses() []*processes.OSProcess {
	return []*processes.OSProcess{
		{Pid: 560, Executable: "svchost", Command: `C:\Windows\system32\svchost.exe`},
		{Pid: 888, Executable: "lsass", Command: ""},
		{Pid: 976, Executable: "svchost", Command: `C:\Windows\system32\svchost.exe`},
		{Pid: 1172, Executable: "svchost", Command: `C:\Windows\System32\svchost.exe`},
		{Pid: 2012, Executable: "MsMpEng", Command: ""},
		{Pid: 3972, Executable: "spoolsv", Command: `C:\Windows\System32\spoolsv.exe`},
	}
}

func newCountingProcessRuntime(t *testing.T, pm *countingProcessManager) *plugin.Runtime {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}},
	})
	require.NoError(t, err)

	orig := resolveProcessManager
	resolveProcessManager = func(shared.Connection) (processes.OSProcessManager, error) { return pm, nil }
	t.Cleanup(func() { resolveProcessManager = orig })

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func readProcessFields(t *testing.T, procs []any) map[int64][3]string {
	t.Helper()
	res := map[int64][3]string{}
	for _, x := range procs {
		p := x.(*mqlProcess)
		state, exe, cmd := p.GetState(), p.GetExecutable(), p.GetCommand()
		require.NoError(t, state.Error)
		require.NoError(t, exe.Error)
		require.NoError(t, cmd.Error)
		res[p.Pid.Data] = [3]string{state.Data, exe.Data, cmd.Data}
	}
	return res
}

// The processes of runningBinaries are read with one listing, not one lookup
// each: on Windows a lookup is a PowerShell start, and 30 binaries took 133 s
// against 7 s for the listing. Fails if gatherProcessInfo stops consulting the
// listing for them (6 lookups, 0 listings).
func TestListedProcessesReadOneListing(t *testing.T) {
	pm := &countingProcessManager{procs: measuredWindowsProcesses()}
	rt := newCountingProcessRuntime(t, pm)

	procs, err := listedProcesses(rt, []int64{560, 888, 976, 1172, 2012, 3972})
	require.NoError(t, err)

	got := readProcessFields(t, procs)
	assert.Equal(t, int64(0), pm.processes.Load(), "no process may be looked up on its own")
	assert.Equal(t, int64(1), pm.lists.Load())
	assert.Equal(t, [3]string{"", "svchost", `C:\Windows\System32\svchost.exe`}, got[1172])
	assert.Equal(t, [3]string{"", "lsass", ""}, got[888])
	assert.Equal(t, [3]string{"", "spoolsv", `C:\Windows\System32\spoolsv.exe`}, got[3972])

	// processes.list hands back the same resources, now with their fields
	raw, err := CreateResource(rt, "processes", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := raw.(*mqlProcesses).GetList()
	require.NoError(t, list.Error)
	assert.Len(t, list.Data, 6)
	assert.Same(t, procs[0], list.Data[0])
	assert.Equal(t, int64(1), pm.lists.Load())
}

// Synthetic: processes listed before runningBinaries; no target needed it.
// The cached resources already carry the fields, so nothing is read again.
func TestListedProcessesAfterProcessesList(t *testing.T) {
	pm := &countingProcessManager{procs: measuredWindowsProcesses()}
	rt := newCountingProcessRuntime(t, pm)

	raw, err := CreateResource(rt, "processes", map[string]*llx.RawData{})
	require.NoError(t, err)
	require.NoError(t, raw.(*mqlProcesses).GetList().Error)

	procs, err := listedProcesses(rt, []int64{560, 3972})
	require.NoError(t, err)
	got := readProcessFields(t, procs)
	assert.Equal(t, [3]string{"", "svchost", `C:\Windows\system32\svchost.exe`}, got[560])
	assert.Equal(t, int64(0), pm.processes.Load())
	assert.Equal(t, int64(1), pm.lists.Load())
}

// Synthetic: a pid the listing does not have (the process exited between the
// two reads, or started after the listing) is looked up on its own, and an
// exited process still reports that it does not exist.
func TestListedProcessesMissingFromListing(t *testing.T) {
	pm := &countingProcessManager{procs: measuredWindowsProcesses()}
	rt := newCountingProcessRuntime(t, pm)

	procs, err := listedProcesses(rt, []int64{560, 4242})
	require.NoError(t, err)

	p := procs[0].(*mqlProcess)
	require.NoError(t, p.GetCommand().Error)

	gone := procs[1].(*mqlProcess).GetExecutable()
	require.Error(t, gone.Error)
	assert.Contains(t, gone.Error.Error(), "process 4242 does not exist")
	assert.Equal(t, int64(1), pm.processes.Load())
	assert.Equal(t, int64(1), pm.lists.Load())
}

// Synthetic: a listing that fails leaves each process to its own lookup, as
// before, rather than failing the fields.
func TestListedProcessesListingFails(t *testing.T) {
	pm := &countingProcessManager{procs: measuredWindowsProcesses(), listErr: errors.New("denied")}
	rt := newCountingProcessRuntime(t, pm)

	procs, err := listedProcesses(rt, []int64{560, 3972})
	require.NoError(t, err)
	got := readProcessFields(t, procs)
	assert.Equal(t, [3]string{"", "spoolsv", `C:\Windows\System32\spoolsv.exe`}, got[3972])
	assert.Equal(t, int64(2), pm.processes.Load())
}

func TestSplitPartial(t *testing.T) {
	partial := llx.Partial(llx.Forbidden(errors.New("permission denied reading the executable of 43 processes")))

	t.Run("a refused process is reported with structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		gaps, err := splitPartial(partial)
		require.NoError(t, err)
		got, ok := llx.CoverageGapsOf(gaps)
		require.True(t, ok, "a partial result, got %v", gaps)
		require.Len(t, got, 1)
		assert.True(t, errors.Is(got[0], llx.ErrForbidden))
	})

	t.Run("without structured errors the list reads as complete", func(t *testing.T) {
		withStructuredErrors(t, false)
		gaps, err := splitPartial(partial)
		assert.NoError(t, err)
		assert.NoError(t, gaps)
	})

	t.Run("a failure stays a failure", func(t *testing.T) {
		withStructuredErrors(t, true)
		failed := errors.New("could not list process executables")
		gaps, err := splitPartial(failed)
		assert.Equal(t, failed, err)
		assert.NoError(t, gaps)
	})
}

func TestSplitPartialConnectionWithoutCommands(t *testing.T) {
	err := llx.NotApplicable(runningbinaries.ErrCannotRunCommands)

	t.Run("without structured errors the list stays empty", func(t *testing.T) {
		withStructuredErrors(t, false)
		gaps, failure := splitPartial(err)
		assert.NoError(t, gaps)
		assert.NoError(t, failure)
	})

	t.Run("with structured errors the listing is not applicable", func(t *testing.T) {
		withStructuredErrors(t, true)
		gaps, failure := splitPartial(err)
		assert.NoError(t, gaps)
		assert.ErrorIs(t, failure, llx.ErrNotApplicable)
	})

	t.Run("other not-applicable errors are not swallowed", func(t *testing.T) {
		withStructuredErrors(t, false)
		_, failure := splitPartial(llx.NotApplicable(errors.New("unsupported platform")))
		assert.ErrorIs(t, failure, llx.ErrNotApplicable)
	})
}

func TestBinaryProcessArgs(t *testing.T) {
	// Measured: Windows Server 2025 (fr-FR), 2026-12-05. runningBinaries
	// reported conhost.exe's processes as "failed to retrieve process 5228"
	// once the process had exited; the process resource's values for a
	// running conhost.exe are executable "conhost" and command the path.
	args := binaryProcessArgs(true, `C:\Windows\System32\conhost.exe`, 5228)
	assert.Equal(t, int64(5228), args["pid"].Value)
	assert.Equal(t, "conhost", args["executable"].Value)
	assert.Equal(t, `C:\Windows\System32\conhost.exe`, args["command"].Value)
	assert.Equal(t, "", args["state"].Value)
	// initProcess takes more than two arguments as complete and does not
	// look the pid up again.
	assert.Greater(t, len(args), 2)

	// Synthetic: elsewhere the command line is not known from the listing,
	// so the process resource reads it for the pid.
	args = binaryProcessArgs(false, "/usr/sbin/sshd", 812)
	assert.Equal(t, int64(812), args["pid"].Value)
	assert.Len(t, args, 1)
}
