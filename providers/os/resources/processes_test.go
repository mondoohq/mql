// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
)

func newMacosProcessRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "macos",
			Family: []string{"unix", "darwin"},
		},
	}, mock.WithPath("./processes/testdata/osx.toml"))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// TestProcessWithoutPidDoesNotPanic covers mondoohq/mql#10355: querying the
// bare `process` resource creates it without a pid, so gatherProcessInfo looks
// up pid 0. macOS `ps` starts at pid 1, so that lookup misses and the process
// manager used to hand back (nil, nil), which the accessors dereferenced.
func TestProcessWithoutPidDoesNotPanic(t *testing.T) {
	proc := &mqlProcess{MqlRuntime: newMacosProcessRuntime(t)}

	state := proc.GetState()
	require.Error(t, state.Error, "a process that cannot be resolved must report an error")
	assert.Empty(t, state.Data)

	executable := proc.GetExecutable()
	require.Error(t, executable.Error)
	assert.Empty(t, executable.Data)

	command := proc.GetCommand()
	require.Error(t, command.Error)
	assert.Empty(t, command.Data)

	// Every field failed for the same reason, so they must say the same thing.
	// The memoized error used to surface only from the second accessor onwards,
	// which reported one cause as two unrelated-looking errors.
	assert.Equal(t, state.Error.Error(), executable.Error.Error())
	assert.Equal(t, state.Error.Error(), command.Error.Error())
	assert.Contains(t, state.Error.Error(), "process 0 does not exist")
}

// TestProcessWithKnownPidResolves proves the not-found path did not cost us the
// happy path: a pid that is present in `ps` still populates every field.
func TestProcessWithKnownPidResolves(t *testing.T) {
	proc := &mqlProcess{MqlRuntime: newMacosProcessRuntime(t)}
	proc.Pid = plugin.TValue[int64]{Data: 1, State: plugin.StateIsSet}

	executable := proc.GetExecutable()
	require.NoError(t, executable.Error)
	assert.Equal(t, "launchd", executable.Data)

	command := proc.GetCommand()
	require.NoError(t, command.Error)
	assert.Equal(t, "/sbin/launchd", command.Data)

	state := proc.GetState()
	require.NoError(t, state.Error)
}

// procCmdConn is a Linux connection that reads /proc with commands, as a
// running docker container is. It wraps a mock connection in a type of its own,
// since the mock type itself is routed to ps, and answers the two dump
// commands from fixtures, recording every command it runs.
type procCmdConn struct {
	*mock.Connection
	procDump string
	sockDump string
	commands []string
}

func (c *procCmdConn) Type() shared.ConnectionType { return shared.Type_DockerContainer }
func (c *procCmdConn) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_RunCommand
}
func (c *procCmdConn) Asset() *inventory.Asset {
	return &inventory.Asset{Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}}
}

func (c *procCmdConn) RunCommand(command string) (*shared.Command, error) {
	c.commands = append(c.commands, command)
	out, exit := "", 127
	switch {
	case strings.Contains(command, "base64"):
		out, exit = c.procDump, 0
	case strings.Contains(command, "ls -l"):
		out, exit = c.sockDump, 0
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}, ExitStatus: exit}, nil
}

// Listing processes reads no socket: the Kubernetes policy filters list
// processes on every Linux asset and only ports needs them. The fixtures are
// the dumps of a php:8.3-apache container (Debian 13.7), see
// processes/linuxproc_dump_test.go.
func TestProcessesListLeavesSocketsToPorts(t *testing.T) {
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	procDump, err := os.ReadFile("./processes/testdata/procdump-php83-apache-debian13.bin")
	require.NoError(t, err)
	sockDump, err := os.ReadFile("./processes/testdata/sockdump-php83-apache-debian13.txt")
	require.NoError(t, err)
	conn := &procCmdConn{Connection: base, procDump: string(procDump), sockDump: string(sockDump)}
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	obj, err := CreateResource(runtime, ResourceProcesses, nil)
	require.NoError(t, err)
	procs := obj.(*mqlProcesses)

	list := procs.GetList()
	require.NoError(t, list.Error)
	assert.Len(t, list.Data, 6)
	require.Len(t, conn.commands, 1, "one command lists the processes")
	assert.Contains(t, conn.commands[0], "base64")

	bySocket, err := procs.bySocket()
	require.NoError(t, err)
	require.Len(t, bySocket, 1)
	assert.Equal(t, int64(1), bySocket[1424795].Pid.Data)
	require.Len(t, conn.commands, 2, "sockets are read when ports asks")
	assert.Contains(t, conn.commands[1], "ls -l")

	_, err = procs.bySocket()
	require.NoError(t, err)
	assert.Len(t, conn.commands, 2, "and only once")
}

// Synthetic: a socket held by a process that started after the listing has
// no listed process to point at.
func TestIndexSockets(t *testing.T) {
	p1 := &mqlProcess{Pid: plugin.TValue[int64]{Data: 1, State: plugin.StateIsSet}}
	p2 := &mqlProcess{Pid: plugin.TValue[int64]{Data: 2, State: plugin.StateIsSet}}
	res := indexSockets([]any{p1, p2}, map[int64]plugin.TValue[[]int64]{
		1: {Data: []int64{10, 11}},
		2: {Data: []int64{}},
		3: {Data: []int64{30}},
	})
	assert.Equal(t, map[int64]*mqlProcess{10: p1, 11: p1}, res)
}

// Measured (procExeUbuntu2404, dpkgListsUbuntu2404): each process reads the
// package that owns its executable, as `dpkg -S $(readlink /proc/<pid>/exe)`
// names it, and a binary unpacked into /opt reads null. However many
// processes ask, the executables are listed once and dpkg is searched once.
// Fails if the lookup goes by the process name rather than the binary, or if
// the owners are looked up per process.
func TestProcessPackage(t *testing.T) {
	conn := &ownersConn{procExe: procExeUbuntu2404, dpkg: dpkgListsUbuntu2404}
	rt := newOwnersRuntime(t, conn)

	for pid, want := range map[int64]string{127: "dash", 16346: "bash", 16365: "bash", 16384: "coreutils", 16583: "coreutils"} {
		pkg := newProcess(t, rt, pid).GetPackage()
		require.NoError(t, pkg.Error, pid)
		require.NotNil(t, pkg.Data, pid)
		assert.Equal(t, want, pkg.Data.Name.Data, pid)
		assert.Same(t, installedPackage(t, rt, want), pkg.Data, "the inventory's own package")
	}

	unowned := newProcess(t, rt, 130)
	pkg := unowned.GetPackage()
	require.NoError(t, pkg.Error)
	assert.Nil(t, pkg.Data)
	assert.True(t, unowned.Package.IsNull(), "no package owns /opt/env-runner/environment-manager")

	assert.Equal(t, int64(1), conn.listings.Load())
	assert.Equal(t, int64(1), conn.searches.Load())
}

// Measured (procExeUbuntu2404): a kernel thread runs no executable, so no
// package owns it: null, with the field marked resolved. Fails if a kernel
// thread reads as an error, or the null state is not set.
func TestProcessPackageKernelThread(t *testing.T) {
	conn := &ownersConn{procExe: procExeUbuntu2404, dpkg: dpkgListsUbuntu2404}
	rt := newOwnersRuntime(t, conn)

	for _, pid := range []int64{2, 116} {
		p := newProcess(t, rt, pid)
		pkg := p.GetPackage()
		require.NoError(t, pkg.Error, pid)
		assert.Nil(t, pkg.Data)
		assert.True(t, p.Package.IsSet(), pid)
		assert.True(t, p.Package.IsNull(), pid)
	}
}

// procExeStates is a listing with a process in each state the listing tells
// apart, in the line shapes measured for runningbinaries.TestParseProcStates.
// The pids and paths are synthetic, chosen so that dpkgListsUbuntu2404 owns
// the files: 500 still runs a dash that was replaced on disk, which 127 runs
// as it is now.
const procExeStates = "2\t\n" +
	"1\t\tunreadable\n" +
	"1006\t\tforeign\n" +
	"123\t/memfd:collector (deleted)\n" +
	"127\t/usr/bin/dash\n" +
	"500\t/usr/bin/dash (deleted)\n"

// Synthetic (procExeStates): null only where no installed package can own
// the executable, and an error with its kind where the owner is not known.
// Fails if a container or memfd process reads as an error, if an unreadable
// executable or a replaced one reads as null, or if a process running a
// replaced file reads the package that owns the file now on disk.
func TestProcessPackageStates(t *testing.T) {
	conn := &ownersConn{procExe: procExeStates, dpkg: dpkgListsUbuntu2404}
	rt := newOwnersRuntime(t, conn)

	for pid, why := range map[int64]string{2: "kernel thread", 1006: "container", 123: "memfd"} {
		p := newProcess(t, rt, pid)
		pkg := p.GetPackage()
		require.NoError(t, pkg.Error, why)
		assert.Nil(t, pkg.Data, why)
		assert.True(t, p.Package.IsNull(), why)
	}

	for pid, kind := range map[int64]llx.ErrorKind{
		// the scanning user may not read the executable
		1: llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		// replaced on disk since it started
		500: llx.ErrorKind_ERROR_KIND_NOT_FOUND,
		// in no listing: exited
		4242: llx.ErrorKind_ERROR_KIND_NOT_FOUND,
	} {
		pkg := newProcess(t, rt, pid).GetPackage()
		require.Error(t, pkg.Error, pid)
		assert.Equal(t, kind, llx.KindOf(pkg.Error), pkg.Error.Error())
		assert.Nil(t, pkg.Data, pid)
	}

	// the process running the file as it is on disk is not affected
	pkg := newProcess(t, rt, 127).GetPackage()
	require.NoError(t, pkg.Error)
	require.NotNil(t, pkg.Data)
	assert.Equal(t, "dash", pkg.Data.Name.Data)
}

// Synthetic: dpkg's file lists cannot be read. The error reaches the
// process, rather than every process reading as unowned. Fails if an
// unreadable package database turns into null.
func TestProcessPackageDatabaseUnreadable(t *testing.T) {
	conn := &ownersConn{procExe: procExeUbuntu2404, dpkgExit: 2}
	rt := newOwnersRuntime(t, conn)

	pkg := newProcess(t, rt, 127).GetPackage()
	require.Error(t, pkg.Error)
	assert.Contains(t, pkg.Error.Error(), "could not read the dpkg file lists")
}
