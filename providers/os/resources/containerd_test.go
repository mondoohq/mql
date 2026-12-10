// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseTaskList(t *testing.T) {
	taskOutput := `TASK                                                                PID        STATUS
a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919    3440258    RUNNING
98deb1bb7adca2cce91ae97270238814436c4de3b8b15da64922bea1948f8671    3440318    RUNNING`

	taskInfo := parseTaskList(taskOutput)

	require.Len(t, taskInfo, 2)

	// Check first task
	task1, exists := taskInfo["a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919"]
	require.True(t, exists)
	assert.Equal(t, int64(3440258), task1.pid)
	assert.Equal(t, "RUNNING", task1.status)

	// Check second task
	task2, exists := taskInfo["98deb1bb7adca2cce91ae97270238814436c4de3b8b15da64922bea1948f8671"]
	require.True(t, exists)
	assert.Equal(t, int64(3440318), task2.pid)
	assert.Equal(t, "RUNNING", task2.status)
}

func TestParseTaskListEmpty(t *testing.T) {
	// Only header, no tasks
	taskOutput := `TASK    PID    STATUS`
	taskInfo := parseTaskList(taskOutput)
	assert.Empty(t, taskInfo)
}

func TestParseTaskListMalformed(t *testing.T) {
	// Lines with insufficient fields should be skipped
	taskOutput := `TASK                                                                PID        STATUS
container1    12345    RUNNING
container2    incomplete`

	taskInfo := parseTaskList(taskOutput)

	require.Len(t, taskInfo, 1)

	// Only first task should be parsed
	task1, exists := taskInfo["container1"]
	require.True(t, exists)
	assert.Equal(t, int64(12345), task1.pid)
	assert.Equal(t, "RUNNING", task1.status)

	// Second task should not exist
	_, exists = taskInfo["container2"]
	assert.False(t, exists)
}

func TestParseTaskListWithPausedStatus(t *testing.T) {
	taskOutput := `TASK          PID     STATUS
container1    12345   RUNNING
container2    67890   PAUSED
container3    11111   STOPPED`

	taskInfo := parseTaskList(taskOutput)

	require.Len(t, taskInfo, 3)

	assert.Equal(t, "RUNNING", taskInfo["container1"].status)
	assert.Equal(t, "PAUSED", taskInfo["container2"].status)
	assert.Equal(t, "STOPPED", taskInfo["container3"].status)
}

func TestParseContainerInfo(t *testing.T) {
	// Actual output from ctr -n moby containers info
	jsonOutput := `{
    "ID": "a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919",
    "Labels": {
        "com.docker/engine.bundle.path": "/var/run/docker/containerd/a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919"
    },
    "Image": "",
    "Runtime": {
        "Name": "io.containerd.runc.v2",
        "Options": {
            "type_url": "containerd.runc.v1.Options",
            "value": "MgRydW5jOhwvdmFyL3J1bi9kb2NrZXIvcnVudGltZS1ydW5jSAE="
        }
    },
    "SnapshotKey": "",
    "Snapshotter": "",
    "CreatedAt": "2026-01-16T18:04:53.753134751Z",
    "UpdatedAt": "2026-01-16T18:04:53.753134751Z"
}`

	info, err := parseContainerInfo([]byte(jsonOutput))
	require.NoError(t, err)

	assert.Equal(t, "a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919", info.ID)
	assert.Equal(t, "", info.Image)
	assert.Equal(t, "io.containerd.runc.v2", info.Runtime.Name)
	assert.Equal(t, "", info.Snapshotter)

	require.NotNil(t, info.Labels)
	assert.Equal(t, "/var/run/docker/containerd/a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919",
		info.Labels["com.docker/engine.bundle.path"])
}

func TestParseContainerInfoWithSnapshotter(t *testing.T) {
	// Container with image and snapshotter info
	jsonOutput := `{
    "ID": "test-container",
    "Labels": {
        "app": "web",
        "env": "prod"
    },
    "Image": "docker.io/library/nginx:latest",
    "Runtime": {
        "Name": "io.containerd.runc.v2"
    },
    "Snapshotter": "overlayfs"
}`

	info, err := parseContainerInfo([]byte(jsonOutput))
	require.NoError(t, err)

	assert.Equal(t, "test-container", info.ID)
	assert.Equal(t, "docker.io/library/nginx:latest", info.Image)
	assert.Equal(t, "io.containerd.runc.v2", info.Runtime.Name)
	assert.Equal(t, "overlayfs", info.Snapshotter)
	assert.Len(t, info.Labels, 2)
	assert.Equal(t, "web", info.Labels["app"])
	assert.Equal(t, "prod", info.Labels["env"])
}

func TestParseContainerInfoInvalidJSON(t *testing.T) {
	jsonOutput := `{invalid json}`

	_, err := parseContainerInfo([]byte(jsonOutput))
	assert.Error(t, err)
}

func TestParseNamespaceList(t *testing.T) {
	output := "moby\nk8s.io\ndefault"
	namespaces := parseNamespaceList(output)

	assert.Equal(t, []string{"moby", "k8s.io", "default"}, namespaces)
}

func TestParseNamespaceListSingle(t *testing.T) {
	output := "moby"
	namespaces := parseNamespaceList(output)

	assert.Equal(t, []string{"moby"}, namespaces)
}

func TestParseNamespaceListWithEmptyLines(t *testing.T) {
	output := "moby\n\nk8s.io\n"
	namespaces := parseNamespaceList(output)

	// Empty lines should be filtered out
	assert.Equal(t, []string{"moby", "k8s.io"}, namespaces)
}

func TestParseContainerIDList(t *testing.T) {
	output := `98deb1bb7adca2cce91ae97270238814436c4de3b8b15da64922bea1948f8671
a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919`

	containerIDs := parseContainerIDList(output)

	assert.Equal(t, []string{
		"98deb1bb7adca2cce91ae97270238814436c4de3b8b15da64922bea1948f8671",
		"a5e26880c8937d5d0ee37ffc9c3e3605448ff11a6eab018162beac0be6e66919",
	}, containerIDs)
}

func TestParseContainerIDListSingle(t *testing.T) {
	output := "container1"
	containerIDs := parseContainerIDList(output)

	assert.Equal(t, []string{"container1"}, containerIDs)
}

func TestParseContainerIDListWithEmptyLines(t *testing.T) {
	output := "container1\n\ncontainer2\n"
	containerIDs := parseContainerIDList(output)

	// Empty lines should be filtered out
	assert.Equal(t, []string{"container1", "container2"}, containerIDs)
}

func TestCtrCommand(t *testing.T) {
	clis := ctrCLIs(nil)
	assert.Equal(t, "ctr -n g08ns tasks list", ctrCommand(clis[0], "-n", "g08ns", "tasks", "list"))
	// SUSE's containerd-ctr package, on root's PATH and off a non-root one
	assert.Equal(t, []string{"containerd-ctr"}, clis[1])
	assert.Equal(t, []string{"/usr/sbin/containerd-ctr"}, clis[2])

	// Debian 10's docker.io 18.09 bundles containerd as docker-containerd, which
	// does not listen on the containerd default socket
	clis = ctrCLIs([]string{"--address", dockerContainerdSocket})
	assert.Equal(t,
		"docker-containerd-ctr --address /run/docker/containerd/containerd.sock -n g08ns containers info c-run",
		ctrCommand(clis[3], "-n", "g08ns", "containers", "info", "c-run"))
	// building a command line leaves the CLI untouched for the next call
	assert.Equal(t, []string{"docker-containerd-ctr", "--address", "/run/docker/containerd/containerd.sock"}, clis[3])

	// RKE2's ctr is on no PATH and its containerd listens under /run/k3s
	clis = ctrCLIs([]string{"--address", rke2ContainerdSocket})
	assert.Equal(t,
		"/var/lib/rancher/rke2/bin/ctr --address /run/k3s/containerd/containerd.sock namespaces list -q",
		ctrCommand(clis[4], "namespaces", "list", "-q"))

	// Canonical Kubernetes's ctr is in its snap; its containerd serves the
	// default socket
	clis = ctrCLIs(nil)
	assert.Equal(t, "/snap/k8s/current/bin/ctr namespaces list -q", ctrCommand(clis[5], "namespaces", "list", "-q"))

	// MicroK8s's ctr is in its snap, its socket in the snap's data
	clis = ctrCLIs([]string{"--address", microk8sContainerdSocket})
	assert.Equal(t,
		"/snap/microk8s/current/bin/ctr --address /var/snap/microk8s/common/run/containerd.sock namespaces list -q",
		ctrCommand(clis[6], "namespaces", "list", "-q"))

	// k0s has ctr only as a subcommand
	clis = ctrCLIs([]string{"--address", k0sContainerdSocket})
	assert.Equal(t, "k0s ctr --address /run/k0s/containerd.sock namespaces list -q",
		ctrCommand(clis[7], "namespaces", "list", "-q"))
	// building a command line leaves the multi-word CLI untouched
	assert.Equal(t, []string{"k0s", "ctr", "--address", "/run/k0s/containerd.sock"}, clis[7])
	assert.Equal(t, []string{"k0s", "ctr"}, ctrBinaries[7], "the shared CLI list is not modified")
}

func TestContainerdAddressArgs(t *testing.T) {
	statFrom := func(results map[string]error) func(string) error {
		return func(path string) error {
			if err, ok := results[path]; ok {
				return err
			}
			return fs.ErrNotExist
		}
	}
	dockerAddress := []string{"--address", "/run/docker/containerd/containerd.sock"}

	// Ubuntu/Debian/RHEL: a standalone containerd serves the default socket,
	// whether or not dockerd also runs (it then uses that containerd)
	assert.Nil(t, containerdAddressArgs(statFrom(map[string]error{
		containerdSocket: nil,
	})))
	assert.Nil(t, containerdAddressArgs(statFrom(map[string]error{
		containerdSocket:       nil,
		dockerContainerdSocket: nil,
	})))
	// the default socket exists but its directory refuses this user: ctr
	// reports that refusal
	assert.Nil(t, containerdAddressArgs(statFrom(map[string]error{
		containerdSocket: fs.ErrPermission,
	})))

	// SLES and Leap with docker: containerd.service conflicts with
	// docker.service, so dockerd runs its own containerd
	assert.Equal(t, dockerAddress, containerdAddressArgs(statFrom(map[string]error{
		dockerContainerdSocket: nil,
	})))
	// the same host as ec2-user: /run/containerd is 0711 so the missing default
	// socket shows, while /run/docker is 0700 and refuses the stat
	assert.Equal(t, dockerAddress, containerdAddressArgs(statFrom(map[string]error{
		dockerContainerdSocket: fs.ErrPermission,
	})))

	// RKE2 (a Harvester v1.8.2 node): only RKE2's containerd runs, under
	// /run/k3s, and /run/containerd does not exist
	assert.Equal(t, []string{"--address", "/run/k3s/containerd/containerd.sock"},
		containerdAddressArgs(statFrom(map[string]error{
			containerdSocket:       fs.ErrNotExist,
			dockerContainerdSocket: fs.ErrNotExist,
			rke2ContainerdSocket:   nil,
		})))
	// MicroK8s: /run/containerd holds runc state but no socket
	assert.Equal(t, []string{"--address", "/var/snap/microk8s/common/run/containerd.sock"},
		containerdAddressArgs(statFrom(map[string]error{
			containerdSocket:         fs.ErrNotExist,
			microk8sContainerdSocket: nil,
		})))
	// k0s
	assert.Equal(t, []string{"--address", "/run/k0s/containerd.sock"},
		containerdAddressArgs(statFrom(map[string]error{
			containerdSocket:    fs.ErrNotExist,
			k0sContainerdSocket: nil,
		})))
	// a standalone containerd next to RKE2 keeps the default socket
	assert.Nil(t, containerdAddressArgs(statFrom(map[string]error{
		containerdSocket:     nil,
		rke2ContainerdSocket: nil,
	})))

	// no containerd runs at all: ctr reports the default socket
	assert.Nil(t, containerdAddressArgs(statFrom(nil)))
}

func TestContainerdTaskState(t *testing.T) {
	// captured from "docker-containerd-ctr -n g08ns tasks list" on Debian 10
	// (docker.io 18.09), before and after "ctr tasks pause c-run"
	running := parseTaskList("TASK         PID      STATUS    \n" +
		"c-run        12308    RUNNING\n" +
		"c-stopped    12374    STOPPED\n")
	paused := parseTaskList("TASK         PID      STATUS    \n" +
		"c-run        12308    PAUSED\n" +
		"c-stopped    12374    STOPPED\n")

	task, ok := running["c-run"]
	status, pid := containerdTaskState(task, ok)
	assert.Equal(t, "running", status)
	assert.Equal(t, int64(12308), pid)

	task, ok = running["c-stopped"]
	status, pid = containerdTaskState(task, ok)
	assert.Equal(t, "stopped", status)
	assert.Equal(t, int64(0), pid, "a stopped task's process has exited")

	task, ok = paused["c-run"]
	status, pid = containerdTaskState(task, ok)
	assert.Equal(t, "paused", status)
	assert.Equal(t, int64(12308), pid, "a paused task's process still exists")

	// c-created has a container but no task
	task, ok = running["c-created"]
	status, pid = containerdTaskState(task, ok)
	assert.Equal(t, "created", status)
	assert.Equal(t, int64(0), pid)
}

func TestIsCtrNotInstalled(t *testing.T) {
	// "ctr namespaces list -q" on Debian 10 (docker.io 18.09 only), locally and
	// over SSH with sudo
	assert.True(t, isCtrNotInstalled("ctr", 127, "sh: 1: ctr: not found\n"))
	assert.True(t, isCtrNotInstalled("ctr", 1, "sudo: ctr: command not found\n"))
	// SLES 16 and Leap 16 without ctr, and the absolute containerd-ctr path on a
	// SLES 15 host without the containerd-ctr package, locally and with sudo
	assert.True(t, isCtrNotInstalled("ctr", 127, "sh: line 1: ctr: command not found\n"))
	assert.True(t, isCtrNotInstalled("/usr/sbin/containerd-ctr", 127, "sh: /usr/sbin/containerd-ctr: No such file or directory\n"))
	assert.True(t, isCtrNotInstalled("/usr/sbin/containerd-ctr", 1, "sudo: /usr/sbin/containerd-ctr: command not found\n"))

	// containerd is installed but refuses a non-root user (Debian 12)
	assert.False(t, isCtrNotInstalled("ctr", 1, `ctr: failed to dial "/run/containerd/containerd.sock": connection error: desc = "transport: error while dialing: dial unix /run/containerd/containerd.sock: connect: permission denied"`+"\n"))
	// the bundled containerd refuses a non-root user (Debian 10)
	assert.False(t, isCtrNotInstalled("docker-containerd-ctr", 1, `ctr: failed to dial "/run/docker/containerd/containerd.sock": context deadline exceeded`+"\n"))

	// sudo's "not found" in the remote's language (de_DE.UTF-8, RHEL 9)
	assert.True(t, isCtrNotInstalled("docker-containerd-ctr", 1, "sudo: docker-containerd-ctr: Befehl nicht gefunden\n"))
	assert.True(t, isCtrNotInstalled("containerd-ctr", 1, "sudo: containerd-ctr: commande introuvable\n"))
	// sudo has no separate message for a binary it may not execute: with mode
	// 0644 it says the same "command not found" (sudo 1.8.27 on Debian 10 and
	// 1.9.5 on RHEL 9), which the English check already treated as missing
	assert.True(t, isCtrNotInstalled("/usr/local/bin/ctr", 1, "sudo: /usr/local/bin/ctr: command not found\n"))
	// sudo refusing to run anything is not a missing binary
	assert.False(t, isCtrNotInstalled("ctr", 1, "sudo: sorry, you must have a tty to run sudo\n"))
	assert.False(t, isCtrNotInstalled("ctr", 1, "sudo: a password is required\n"))
}

// A tarball or static-bundle containerd puts ctr in /usr/local/bin, which
// RHEL's sudo secure_path leaves off root's PATH.
func TestCtrCLIsIncludeUsrLocalBin(t *testing.T) {
	var bins []string
	for _, cli := range ctrCLIs(nil) {
		bins = append(bins, cli[0])
	}
	assert.Contains(t, bins, "/usr/local/bin/ctr")
	assert.Equal(t, "ctr", bins[0], "the PATH lookup stays first")
}

// newContainerdLookupRuntime answers the ctr commands with what containerd
// 2.3.4 printed, see the fixture's header.
func newContainerdLookupRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/containerd-container/lookup-kicbase-2.3.4.toml"))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// Measured: containerd 2.3.4 in gcr.io/k8s-minikube/kicbase:v0.0.51,
// 2026-12-04. "d" is the start of two moby ids and of db; "web" is used in
// two namespaces.
func TestInitContainerdContainer(t *testing.T) {
	cases := []struct {
		name      string
		id        string
		namespace string
		wantNS    string
		wantID    string
		wantPid   int64
		err       string
		notFound  bool
	}{
		{name: "exact", id: "web-2", wantNS: "default", wantID: "web-2", wantPid: 905},
		{name: "prefix", id: "web-", wantNS: "default", wantID: "web-2", wantPid: 905},
		{name: "never started", id: "db", wantNS: "default", wantID: "db", wantPid: 0},
		{name: "short docker id", id: "d86274fd122d", wantNS: "moby", wantID: "d86274fd122d4381306670956abbc32be4435ee0583aa0b622e191862e9c096a", wantPid: 750},
		{name: "ambiguous prefix", id: "d", err: `containerd.container id "d" is ambiguous, 3 ids start with it`},
		{name: "ambiguous prefix within namespace", id: "we", err: `containerd.container id "we" is ambiguous, 2 ids start with it`},
		{name: "id in two namespaces", id: "web", err: `containerd.container id "web" is ambiguous, it is used in namespaces default, k8s.io; select one with namespace`},
		{name: "id in a namespace", id: "web", namespace: "k8s.io", wantNS: "k8s.io", wantID: "web", wantPid: 972},
		{name: "prefix in a namespace", id: "we", namespace: "k8s.io", wantNS: "k8s.io", wantID: "web", wantPid: 972},
		{name: "not in the namespace", id: "web-2", namespace: "k8s.io", err: `containerd.container in namespace k8s.io with id "web-2" not found`, notFound: true},
		{name: "no match", id: "nope", err: `containerd.container with id "nope" not found`, notFound: true},
	}
	for _, kase := range cases {
		t.Run(kase.name, func(t *testing.T) {
			args := map[string]*llx.RawData{"id": llx.StringData(kase.id)}
			if kase.namespace != "" {
				args["namespace"] = llx.StringData(kase.namespace)
			}
			res, err := NewResource(newContainerdLookupRuntime(t), "containerd.container", args)
			if kase.err != "" {
				require.EqualError(t, err, kase.err)
				assert.Equal(t, kase.notFound, errors.Is(err, llx.ErrNotFound), "not found kind")
				return
			}
			require.NoError(t, err)
			c := res.(*mqlContainerdContainer)
			assert.Equal(t, kase.wantID, c.Id.Data)
			assert.Equal(t, kase.wantNS, c.Namespace.Data)
			assert.Equal(t, kase.wantPid, c.Pid.Data)
		})
	}
}

// A lookup returns the container containerd.containers listed, so both share
// one cache entry.
func TestInitContainerdContainerSharesTheListedResource(t *testing.T) {
	// Measured: containerd 2.3.4 in gcr.io/k8s-minikube/kicbase:v0.0.51, 2026-12-04.
	runtime := newContainerdLookupRuntime(t)

	short, err := NewResource(runtime, "containerd.container", map[string]*llx.RawData{"id": llx.StringData("d86274fd")})
	require.NoError(t, err)
	full, err := NewResource(runtime, "containerd.container", map[string]*llx.RawData{"id": llx.StringData("d86274fd122d4381306670956abbc32be4435ee0583aa0b622e191862e9c096a")})
	require.NoError(t, err)
	assert.Same(t, short, full)

	containerd, err := CreateResource(runtime, "containerd", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := containerd.(*mqlContainerd).GetContainers()
	require.NoError(t, list.Error)
	assert.Len(t, list.Data, 10)
	assert.Contains(t, list.Data, short)
}

func TestContainerdSocket(t *testing.T) {
	linux := &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix"}}
	containerdWith := func(t *testing.T, mfs afero.Fs, platform *inventory.Platform, addr plugin.TValue[string]) *mqlContainerd {
		c := &mqlContainerd{MqlRuntime: memFSRuntimeOn(t, mfs, platform)}
		c.GrpcAddress = addr
		return c
	}
	set := func(s string) plugin.TValue[string] { return plugin.TValue[string]{Data: s, State: plugin.StateIsSet} }

	t.Run("socket at grpcAddress", func(t *testing.T) {
		// Synthetic layout of a measured address: the containerd dockerd
		// starts (docker-ce 29.9.3, Ubuntu 24.04.5, 2026-12-08) listened on
		// /var/run/docker/containerd/containerd.sock
		fsys := socketTestFs(t, nil, "/var/run/docker/containerd/containerd.sock")
		c := containerdWith(t, fsys, linux, set("/var/run/docker/containerd/containerd.sock"))
		f, err := c.socket()
		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, "/var/run/docker/containerd/containerd.sock", f.Path.Data)
	})

	t.Run("symlinks resolved", func(t *testing.T) {
		// Synthetic: /var/run links to /run
		fsys := socketTestFs(t, nil, "/run/docker/containerd/containerd.sock")
		fsys.links = map[string]string{"/var/run": "/run"}
		f, err := containerdWith(t, fsys, linux, set("/var/run/docker/containerd/containerd.sock")).socket()
		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, "/run/docker/containerd/containerd.sock", f.Path.Data)
	})

	t.Run("unix:// address", func(t *testing.T) {
		// Synthetic
		f, err := containerdWith(t, socketTestFs(t, nil, containerdSocket), linux, set("unix://"+containerdSocket)).socket()
		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, containerdSocket, f.Path.Data)
	})

	t.Run("socket does not exist", func(t *testing.T) {
		// Synthetic: containerd installed but not running
		c := containerdWith(t, afero.NewMemMapFs(), linux, set(containerdSocket))
		f, err := c.socket()
		require.NoError(t, err)
		assert.Nil(t, f)
		assert.True(t, c.Socket.IsNull())
	})

	t.Run("a regular file is no socket", func(t *testing.T) {
		// Synthetic: a file left at the socket's path
		c := containerdWith(t, socketTestFs(t, map[string]string{containerdSocket: ""}), linux, set(containerdSocket))
		f, err := c.socket()
		require.NoError(t, err)
		assert.Nil(t, f)
		assert.True(t, c.Socket.IsNull())
	})

	t.Run("containerd absent", func(t *testing.T) {
		// Synthetic: grpcAddress is null when containerd is not on the target
		for _, platform := range []*inventory.Platform{linux, {Name: "windows", Family: []string{"windows"}}} {
			c := containerdWith(t, afero.NewMemMapFs(), platform, plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull})
			f, err := c.socket()
			require.NoError(t, err)
			assert.Nil(t, f)
			assert.True(t, c.Socket.IsNull())
		}
	})

	t.Run("socket cannot be checked", func(t *testing.T) {
		// Synthetic
		c := containerdWith(t, &denyFs{Fs: afero.NewMemMapFs(), deny: "/run/containerd"}, linux, set(containerdSocket))
		_, err := c.socket()
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})

	t.Run("windows", func(t *testing.T) {
		// Synthetic: the named pipe containerd listens on is not a file
		c := containerdWith(t, afero.NewMemMapFs(), &inventory.Platform{Name: "windows", Family: []string{"windows"}}, set(`\\.\pipe\containerd-containerd`))
		f, err := c.socket()
		require.NoError(t, err)
		assert.Nil(t, f)
		assert.True(t, c.Socket.IsNull())
	})
}
