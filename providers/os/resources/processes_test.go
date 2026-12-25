// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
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

// Synthetic: a container image has no processes. Without the check the Linux
// process manager failed on the missing /proc and the scan logged it as a
// warning for every image.
func TestProcessesListWithoutRunningSystem(t *testing.T) {
	pf := &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix", "os"}}
	procs := &mqlProcesses{MqlRuntime: memFSRuntimeOn(t, afero.NewMemMapFs(), pf)}

	_, err := procs.list()
	assert.ErrorIs(t, err, llx.ErrNotApplicable)
}

func TestProcessSelinuxContext(t *testing.T) {
	rocky := &inventory.Asset{
		Platform: &inventory.Platform{Name: "rocky", Version: "9.5", Family: []string{"redhat", "linux", "unix"}},
	}
	newProcess := func(t *testing.T, files map[string]*mock.MockFileData) *mqlProcess {
		conn, err := mock.New(0, rocky, mock.WithData(&mock.TomlData{Files: files}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		res, err := CreateResource(rt, "process", map[string]*llx.RawData{
			"pid":        llx.IntData(812),
			"state":      llx.StringData("sleeping"),
			"executable": llx.StringData("sshd"),
			"command":    llx.StringData("/usr/sbin/sshd -D"),
		})
		require.NoError(t, err)
		return res.(*mqlProcess)
	}

	// Measured: Rocky Linux 9.9 (enforcing), sshd's context, 2026-12-15.
	p := newProcess(t, map[string]*mock.MockFileData{
		"/sys/fs/selinux/enforce": {Content: "1"},
		"/proc/812/attr/current":  {Content: "system_u:system_r:sshd_t:s0-s0:c0.c1023\x00"},
	})
	ctx := p.GetSelinuxContext()
	require.NoError(t, ctx.Error)
	require.NotNil(t, ctx.Data)
	assert.Equal(t, "sshd_t", ctx.Data.Type.Data)
	assert.Equal(t, "s0-s0:c0.c1023", ctx.Data.Level.Data)

	// Synthetic: an AppArmor host has the same file with AppArmor's label, and no selinuxfs.
	// (Measured on Amazon Linux 2, which has no LSM: no selinuxfs, and the file reads EINVAL.)
	p = newProcess(t, map[string]*mock.MockFileData{
		"/proc/812/attr/current": {Content: "unconfined\n"},
	})
	ctx = p.GetSelinuxContext()
	require.NoError(t, ctx.Error)
	assert.Nil(t, ctx.Data)
	assert.True(t, p.SelinuxContext.IsNull())
}

// Synthetic: accounts for the user IDs in the macOS ps fixture, which has
// root processes. The users are looked up in the cached list.
func TestProcessUser(t *testing.T) {
	rt := newMacosProcessRuntime(t)
	root := &mqlUser{
		Name: plugin.TValue[string]{Data: "root", State: plugin.StateIsSet},
		Uid:  plugin.TValue[int64]{Data: 0, State: plugin.StateIsSet},
	}
	seedUsersCache(t, rt, root)

	proc := &mqlProcess{MqlRuntime: rt}
	proc.Pid = plugin.TValue[int64]{Data: 1, State: plugin.StateIsSet}
	user := proc.GetUser()
	require.NoError(t, user.Error)
	assert.Same(t, root, user.Data)

	set := plugin.TValue[string]{Data: "x", State: plugin.StateIsSet}
	for name, uid := range map[string]*int64{"no user ID": nil, "no such account": new(int64(4242))} {
		t.Run(name, func(t *testing.T) {
			proc := &mqlProcess{MqlRuntime: rt, State: set, Executable: set, Command: set}
			proc.uid = uid
			user := proc.GetUser()
			require.NoError(t, user.Error)
			assert.True(t, user.IsNull())
		})
	}
}

// Synthetic: a process with a password in its arguments; the dump has the form
// of the measured ones in processes/testdata.
func TestProcessCommandMasksSecrets(t *testing.T) {
	argv := []string{"mysql", "--password", "Fixture one", "--port", "3306", "-p" + "Fixture2"}
	raw := strings.Join(argv, "\x00") + "\x00"
	entry := func(pid, cmdline string) string {
		return "P" + pid + "\x00" + base64.StdEncoding.EncodeToString([]byte(cmdline)) + "\x00\x00Name:\tmysql\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n\x00"
	}
	base, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	conn := &procCmdConn{Connection: base, procDump: entry("7", raw) + entry("8", "sleep\x00100\x00")}

	check := func(t *testing.T, secret, plain *mqlProcess) {
		masked := "mysql --password " + redactedValue + " --port 3306 -p" + redactedValue
		assert.Equal(t, masked, secret.GetCommand().Data)
		assert.True(t, secret.GetPossibleSecret().Data)
		assert.Equal(t, map[string]any{"password": redactedValue, "port": "3306", "p" + redactedValue: ""}, secret.GetFlags().Data)
		command, err := secret.rawCommand()
		require.NoError(t, err)
		assert.Equal(t, strings.Join(argv, " "), command)

		assert.Equal(t, "sleep 100", plain.GetCommand().Data)
		possible := plain.GetPossibleSecret()
		require.NoError(t, possible.Error)
		assert.False(t, possible.Data)
	}

	t.Run("listed", func(t *testing.T) {
		runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		obj, err := CreateResource(runtime, ResourceProcesses, nil)
		require.NoError(t, err)
		list := obj.(*mqlProcesses).GetList()
		require.NoError(t, list.Error)
		require.Len(t, list.Data, 2)
		check(t, list.Data[0].(*mqlProcess), list.Data[1].(*mqlProcess))
	})

	// a process that a query looks up by its pid
	t.Run("single", func(t *testing.T) {
		original := resolveProcessManager
		t.Cleanup(func() { resolveProcessManager = original })
		resolveProcessManager = func(shared.Connection) (processes.OSProcessManager, error) {
			return singleProcessManager{
				7: {Pid: 7, Command: strings.Join(argv, " "), Argv: argv},
				8: {Pid: 8, Command: "sleep 100"},
			}, nil
		}
		runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		var procs []*mqlProcess
		for _, pid := range []int64{7, 8} {
			obj, err := CreateResource(runtime, "process", map[string]*llx.RawData{"pid": llx.IntData(pid)})
			require.NoError(t, err)
			procs = append(procs, obj.(*mqlProcess))
		}
		check(t, procs[0], procs[1])
	})
}

type singleProcessManager map[int64]*processes.OSProcess

func (m singleProcessManager) Name() string                                    { return "test" }
func (m singleProcessManager) Exists(pid int64) (bool, error)                  { return m[pid] != nil, nil }
func (m singleProcessManager) Process(pid int64) (*processes.OSProcess, error) { return m[pid], nil }
func (m singleProcessManager) List() ([]*processes.OSProcess, error) {
	return nil, errors.New("unused")
}
func (m singleProcessManager) ListSocketInodesByProcess() (map[int64]plugin.TValue[[]int64], error) {
	return nil, errors.New("unused")
}
