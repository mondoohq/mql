// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/processes"
	"go.mondoo.com/mql/types"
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

// Measured: Ubuntu 24.04.5 container, 2026-12-08. procExeUbuntu2404 is a
// subset of the lines the process executable listing printed there, run with
// dash; dpkgListsUbuntu2404 is what `grep -H -x -F` printed over
// /var/lib/dpkg/info/*.list for those paths, and `dpkg -S` names the same
// packages (dash: /usr/bin/dash, bash: /usr/bin/bash, coreutils: /usr/bin/head,
// coreutils: /usr/bin/tail; no path found for /opt/env-runner/environment-manager).
// Pid 1, a sandbox init whose executable cannot be read, is in neither.
const procExeUbuntu2404 = "2\t\n3\t\n116\t\n" +
	"127\t/usr/bin/dash\n" +
	"130\t/opt/env-runner/environment-manager\n" +
	"16346\t/usr/bin/bash\n" +
	"16365\t/usr/bin/bash\n" +
	"16384\t/usr/bin/tail\n" +
	"16583\t/usr/bin/head\n" +
	"16739\t/usr/bin/head\n"

const dpkgListsUbuntu2404 = "/var/lib/dpkg/info/bash.list:/usr/bin/bash\n" +
	"/var/lib/dpkg/info/coreutils.list:/usr/bin/head\n" +
	"/var/lib/dpkg/info/coreutils.list:/usr/bin/tail\n" +
	"/var/lib/dpkg/info/dash.list:/usr/bin/dash\n"

// ownersConn is a Linux host that answers the process executable listing and
// the dpkg file-list search, and counts each.
type ownersConn struct {
	*mock.Connection
	procExe  string
	dpkg     string
	dpkgExit int

	listings atomic.Int64
	searches atomic.Int64
}

func (c *ownersConn) RunCommand(command string) (*shared.Command, error) {
	out, exit := "", 127
	switch {
	case strings.Contains(command, `readlink "$d/exe"`):
		c.listings.Add(1)
		out, exit = c.procExe, 0
	case strings.Contains(command, "grep -H -x -F"):
		c.searches.Add(1)
		out, exit = c.dpkg, c.dpkgExit
	}
	return &shared.Command{
		Command:    command,
		Stdout:     bytes.NewBufferString(out),
		Stderr:     bytes.NewBufferString("grep: /var/lib/dpkg/info/bash.list: Permission denied\n"),
		ExitStatus: exit,
	}, nil
}

// newOwnersRuntime is an Ubuntu 24.04 host whose package inventory holds the
// measured packages, so that only the owner lookup runs commands.
func newOwnersRuntime(t *testing.T, conn *ownersConn) *plugin.Runtime {
	t.Helper()
	base, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Version: "24.04", Family: []string{"debian", "linux", "unix", "os"}},
	})
	require.NoError(t, err)
	conn.Connection = base
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	var pkgs []any
	for _, p := range []packages.Package{
		{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64", Format: "deb"},
		{Name: "coreutils", Version: "9.4-3ubuntu6.3", Arch: "amd64", Format: "deb"},
		{Name: "dash", Version: "0.5.12-6ubuntu5", Arch: "amd64", Format: "deb"},
		{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.14", Arch: "amd64", Format: "deb"},
	} {
		pkgs = append(pkgs, createTestPackage(t, rt, map[string]*llx.RawData{}, &p))
	}
	_, err = CreateResource(rt, "packages", map[string]*llx.RawData{
		"list": llx.ArrayData(pkgs, types.Resource("package")),
	})
	require.NoError(t, err)
	return rt
}

// newProcess creates the process resource for pid, as processes.list does.
func newProcess(t *testing.T, rt *plugin.Runtime, pid int64) *mqlProcess {
	t.Helper()
	p, err := CreateResource(rt, "process", map[string]*llx.RawData{"pid": llx.IntData(pid)})
	require.NoError(t, err)
	return p.(*mqlProcess)
}

// installedPackage returns the package of the inventory named name.
func installedPackage(t *testing.T, rt *plugin.Runtime, name string) *mqlPackage {
	t.Helper()
	raw, err := CreateResource(rt, "packages", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := raw.(*mqlPackages).GetList()
	require.NoError(t, list.Error)
	for _, x := range list.Data {
		if pkg := x.(*mqlPackage); pkg.Name.Data == name {
			return pkg
		}
	}
	t.Fatalf("no package %s", name)
	return nil
}

// Measured (procExeUbuntu2404): every process of a binary is found under its
// pid, and a pid no binary runs is not. Fails if the index keeps only one
// process per binary.
func TestRunningBinariesBinaryOfPid(t *testing.T) {
	conn := &ownersConn{procExe: procExeUbuntu2404, dpkg: dpkgListsUbuntu2404}
	rt := newOwnersRuntime(t, conn)
	rb, err := sharedRunningBinaries(rt)
	require.NoError(t, err)

	for pid, path := range map[int64]string{16583: "/usr/bin/head", 16739: "/usr/bin/head", 127: "/usr/bin/dash"} {
		bin, ok, err := rb.binaryOfPid(pid)
		require.NoError(t, err)
		require.True(t, ok, pid)
		assert.Equal(t, path, bin.Path.Data)
	}
	for _, pid := range []int64{1, 2, 4242} {
		_, ok, err := rb.binaryOfPid(pid)
		require.NoError(t, err)
		assert.False(t, ok, pid)
	}

	again, err := sharedRunningBinaries(rt)
	require.NoError(t, err)
	assert.Same(t, rb, again, "one runningBinaries per connection")
	assert.Equal(t, int64(1), conn.listings.Load())
}
