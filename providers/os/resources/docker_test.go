// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type typedConnection struct {
	shared.Connection
	connType shared.ConnectionType
	caps     shared.Capabilities
}

func (c *typedConnection) Type() shared.ConnectionType       { return c.connType }
func (c *typedConnection) Capabilities() shared.Capabilities { return c.caps }

// streamingConnection is a remote connection that can stream commands, as SSH
// does.
type streamingConnection struct {
	typedConnection
}

func (c *streamingConnection) StreamCommand(context.Context, string) (shared.CommandStream, error) {
	return nil, errors.New("not used")
}

// The provider process's own daemon serves only local and docker-backed
// connections. A remote target that streams commands is reached through its
// own docker CLI; any other transport has no daemon to reach.
func TestDockerDaemonReach(t *testing.T) {
	local := []shared.ConnectionType{
		shared.Type_Local,
		shared.Type_DockerContainer,
		shared.Type_DockerImage,
		shared.Type_DockerSnapshot,
		shared.Type_DockerFile,
		shared.Type_DockerRegistry,
		shared.Type_ContainerRegistry,
		shared.Type_RegistryImage,
		"mock",
	}
	for _, ct := range local {
		t.Run("local daemon for "+ct.String(), func(t *testing.T) {
			runtime := &plugin.Runtime{Connection: &typedConnection{connType: ct}}
			streamer, err := dockerDaemonReach(runtime)
			require.NoError(t, err)
			assert.Nil(t, streamer)
		})
	}

	for _, ct := range []shared.ConnectionType{shared.Type_SSH, shared.Type_Vagrant} {
		t.Run("target's daemon for "+ct.String(), func(t *testing.T) {
			conn := &streamingConnection{typedConnection{connType: ct, caps: shared.Capability_RunCommand | shared.Capability_File}}
			streamer, err := dockerDaemonReach(&plugin.Runtime{Connection: conn})
			require.NoError(t, err)
			assert.Same(t, conn, streamer)
		})
	}

	t.Run("refuses a streaming connection that cannot run commands", func(t *testing.T) {
		conn := &streamingConnection{typedConnection{connType: shared.Type_SSH, caps: shared.Capability_File}}
		_, err := dockerDaemonReach(&plugin.Runtime{Connection: conn})
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable))
	})

	refused := []shared.ConnectionType{
		shared.Type_Winrm,
		shared.Type_FileSystem,
		shared.Type_Tar,
		shared.Type_Device,
	}
	for _, ct := range refused {
		t.Run("refuses "+ct.String(), func(t *testing.T) {
			runtime := &plugin.Runtime{Connection: &typedConnection{connType: ct, caps: shared.Capability_RunCommand}}
			_, err := dockerDaemonReach(runtime)
			require.Error(t, err, "%s must not be served by the scanner's daemon", ct)
			assert.Contains(t, err.Error(), ct.String())
			assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		})
	}
}

func TestIsDialStdioPermissionDenied(t *testing.T) {
	// Measured: docker:dind (Alpine, Docker 29.10.2) over SSH, login user
	// outside the docker group, 2026-12-15.
	denied := errors.New("Error response from daemon: docker system dial-stdio: failed to open the raw stream connection: dial unix /var/run/docker.sock: connect: permission denied")
	assert.True(t, isDialStdioPermissionDenied(denied))
	assert.True(t, errors.Is(classifyDockerError(denied), llx.ErrForbidden))

	// Synthetic: the docker CLI is not installed on the target.
	missing := errors.New("docker system dial-stdio: sh: 1: docker: not found")
	assert.False(t, isDialStdioPermissionDenied(missing))
	assert.False(t, errors.Is(classifyDockerError(missing), llx.ErrForbidden))

	// Synthetic: a permission error that did not come from the relay.
	assert.False(t, isDialStdioPermissionDenied(errors.New("open /etc/shadow: permission denied")))
}

type fakeContainerLister struct {
	running []container.Summary
	stopped []container.Summary
}

// ContainerList mimics the daemon: without All it answers only the running
// (and paused) containers, like `docker ps`.
func (f *fakeContainerLister) ContainerList(_ context.Context, opts client.ContainerListOptions) (client.ContainerListResult, error) {
	items := append([]container.Summary{}, f.running...)
	if opts.All {
		items = append(items, f.stopped...)
	}
	return client.ContainerListResult{Items: items}, nil
}

func TestListAllDockerContainersIncludesStopped(t *testing.T) {
	lister := &fakeContainerLister{
		running: []container.Summary{{ID: "web", State: container.StateRunning}},
		stopped: []container.Summary{
			{ID: "exited", State: container.StateExited},
			{ID: "created", State: container.StateCreated},
		},
	}
	got, err := listAllDockerContainers(context.Background(), lister)
	require.NoError(t, err)
	ids := []string{}
	for _, c := range got {
		ids = append(ids, c.ID)
	}
	assert.ElementsMatch(t, []string{"web", "exited", "created"}, ids)
}

type failingContainerLister struct{}

func (failingContainerLister) ContainerList(context.Context, client.ContainerListOptions) (client.ContainerListResult, error) {
	return client.ContainerListResult{}, errors.New("permission denied while trying to connect to the Docker daemon socket")
}

func TestListAllDockerContainersPropagatesError(t *testing.T) {
	_, err := listAllDockerContainers(context.Background(), failingContainerLister{})
	require.Error(t, err)
}

// A dangling image on docker.io 1.13 / 18.09 (Ubuntu 16.04, 18.04), as
// GET /images/json returned it.
func TestDockerImageRefsDropsNonePlaceholders(t *testing.T) {
	assert.Empty(t, dockerImageRefs([]string{"<none>:<none>"}, dockerNoneTag))
	assert.Empty(t, dockerImageRefs([]string{"<none>@<none>"}, dockerNoneDigest))
	assert.Empty(t, dockerImageRefs(nil, dockerNoneTag))
	assert.Equal(t,
		[]any{"alpine:3.20", "alpine:latest"},
		dockerImageRefs([]string{"alpine:3.20", "alpine:latest"}, dockerNoneTag))
	assert.Equal(t,
		[]any{"alpine@sha256:0a4eaa0eecf5f8c050e5bba433f58c052be7587ee8af3e8b3910ef9ab5fbe9f5"},
		dockerImageRefs([]string{"alpine@sha256:0a4eaa0eecf5f8c050e5bba433f58c052be7587ee8af3e8b3910ef9ab5fbe9f5"}, dockerNoneDigest))
}

func testDockerContainer(id string, names ...string) *mqlDockerContainer {
	ns := make([]any, len(names))
	for i, n := range names {
		ns[i] = n
	}
	return &mqlDockerContainer{
		Id:    plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		Names: plugin.TValue[[]any]{Data: ns, State: plugin.StateIsSet},
	}
}

func TestMatchDockerContainer(t *testing.T) {
	web := testDockerContainer("93a5a846c3e5f1d2", "web")
	db := testDockerContainer("93b7c0ffee000000", "db")
	// A name that looks like an ID prefix of no container.
	cache := testDockerContainer("1c2d3e4f5a6b7c8d", "cafe")
	all := []*mqlDockerContainer{web, db, cache}

	c, err := matchDockerContainer(all, "93a5a846c3e5f1d2")
	require.NoError(t, err)
	assert.Same(t, web, c)

	c, err = matchDockerContainer(all, "93a5")
	require.NoError(t, err)
	assert.Same(t, web, c)

	c, err = matchDockerContainer(all, "db")
	require.NoError(t, err)
	assert.Same(t, db, c)

	c, err = matchDockerContainer(all, "cafe")
	require.NoError(t, err)
	assert.Same(t, cache, c)

	_, err = matchDockerContainer(all, "93")
	assert.EqualError(t, err, `docker.container id "93" is ambiguous, 2 ids start with it`)

	_, err = matchDockerContainer(all, "missing")
	assert.EqualError(t, err, `docker.container with id "missing" not found`)
	assert.ErrorIs(t, err, llx.ErrNotFound)

	// A name wins over an ID prefix, as the daemon checks names first.
	named := testDockerContainer("5e6f000000000000", "93b7")
	c, err = matchDockerContainer(append(all, named), "93b7")
	require.NoError(t, err)
	assert.Same(t, named, c)
}

func testDockerImage(id string) *mqlDockerImage {
	return &mqlDockerImage{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
}

func TestMatchDockerImage(t *testing.T) {
	// Measured: image ids GET /images/json returned on Docker Desktop (Docker
	// 29.10.1), 2026-12-04: alpine:3.22, quay.io/frrouting/frr:10.4.1 and
	// postgres:17, whose ids both start with 97.
	alpine := testDockerImage("sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f")
	frr := testDockerImage("sha256:97a281a1473cae1f762ceab87cbcc53a2e102053877421e8b4606422aae45442")
	postgres := testDockerImage("sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9")
	all := []*mqlDockerImage{alpine, frr, postgres}

	for _, want := range []string{
		"sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"49340b346798",
		"sha256:49340b346798",
	} {
		img, err := matchDockerImage(all, want)
		require.NoError(t, err, want)
		assert.Same(t, alpine, img, want)
	}

	img, err := matchDockerImage(all, "97a")
	require.NoError(t, err)
	assert.Same(t, frr, img)

	_, err = matchDockerImage(all, "97")
	assert.EqualError(t, err, `docker.image id "97" is ambiguous, 2 ids start with it`)

	_, err = matchDockerImage(all, "sha256:ffff")
	assert.EqualError(t, err, `docker.image with id "sha256:ffff" not found`)
	assert.ErrorIs(t, err, llx.ErrNotFound)
}

func TestDockerEngineName(t *testing.T) {
	// The component names Docker Engine and Podman's
	// Docker-compatible API report.
	assert.Equal(t, "Docker", dockerEngineName([]string{"Engine", "containerd", "runc", "docker-init"}))
	assert.Equal(t, "Podman", dockerEngineName([]string{"Podman Engine", "Conmon", "OCI Runtime (crun)"}))
	assert.Equal(t, "Docker", dockerEngineName(nil))
}

func TestDockerSwarmArgs(t *testing.T) {
	decode := func(t *testing.T, raw string) swarm.Info {
		t.Helper()
		var s swarm.Info
		require.NoError(t, json.Unmarshal([]byte(raw), &s))
		return s
	}

	t.Run("manager", func(t *testing.T) {
		// Measured: `docker info --format '{{json .Swarm}}'` on the manager of a
		// two-node swarm, docker:dind (Docker 29.10.2), 2026-12-15. TLSInfo
		// trimmed.
		args := dockerSwarmArgs(decode(t, `{"NodeID":"tkv7mlzjysezu3mmellov9rgp","NodeAddr":"172.17.0.5","LocalNodeState":"active","ControlAvailable":true,"Error":"","RemoteManagers":[{"NodeID":"tkv7mlzjysezu3mmellov9rgp","Addr":"172.17.0.5:2377"}],"Nodes":2,"Managers":1,"Cluster":{"ID":"y4snmm6z42pccwbs4dm2s3nct","Version":{"Index":10},"CreatedAt":"2026-12-15T18:48:30.055325592Z","UpdatedAt":"2026-12-15T18:48:30.576498342Z","Spec":{"Name":"default","Labels":{},"Orchestration":{"TaskHistoryRetentionLimit":5},"Raft":{"SnapshotInterval":10000,"KeepOldSnapshots":0,"LogEntriesForSlowFollowers":500,"ElectionTick":10,"HeartbeatTick":1},"Dispatcher":{"HeartbeatPeriod":5000000000},"CAConfig":{"NodeCertExpiry":7776000000000000},"TaskDefaults":{},"EncryptionConfig":{"AutoLockManagers":false}},"RootRotationInProgress":false,"DefaultAddrPool":null,"SubnetSize":24,"DataPathPort":4789}}`))
		assert.Equal(t, "active", args["localNodeState"].Value)
		assert.Equal(t, "tkv7mlzjysezu3mmellov9rgp", args["nodeId"].Value)
		assert.Equal(t, "172.17.0.5", args["nodeAddr"].Value)
		assert.Equal(t, true, args["manager"].Value)
		assert.Equal(t, []any{"172.17.0.5:2377"}, args["managerAddresses"].Value)
		assert.Equal(t, "y4snmm6z42pccwbs4dm2s3nct", args["clusterId"].Value)
		assert.Equal(t, false, args["autoLockManagers"].Value)
		assert.Equal(t, int64(7776000), args["nodeCertExpirySeconds"].Value)
		assert.Equal(t, int64(5), args["heartbeatPeriodSeconds"].Value)
	})

	t.Run("manager with autolock", func(t *testing.T) {
		// Measured: the same manager after `docker swarm update --autolock=true`,
		// reduced to the encryption setting.
		args := dockerSwarmArgs(decode(t, `{"LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"y4snmm6z42pccwbs4dm2s3nct","Spec":{"EncryptionConfig":{"AutoLockManagers":true}}}}`))
		assert.Equal(t, true, args["autoLockManagers"].Value)
	})

	t.Run("worker", func(t *testing.T) {
		// Measured: the worker of the same swarm, 2026-12-15.
		args := dockerSwarmArgs(decode(t, `{"NodeID":"ukqfzo0ixzmj0r8f2bf83z37p","NodeAddr":"172.17.0.9","LocalNodeState":"active","ControlAvailable":false,"Error":"","RemoteManagers":[{"NodeID":"tkv7mlzjysezu3mmellov9rgp","Addr":"172.17.0.5:2377"}]}`))
		assert.Equal(t, "active", args["localNodeState"].Value)
		assert.Equal(t, false, args["manager"].Value)
		assert.Equal(t, []any{"172.17.0.5:2377"}, args["managerAddresses"].Value)
		// A worker cannot read the cluster settings: null, not false or 0.
		assert.Nil(t, args["autoLockManagers"].Value)
		assert.Nil(t, args["nodeCertExpirySeconds"].Value)
		assert.Nil(t, args["heartbeatPeriodSeconds"].Value)
		assert.Nil(t, args["clusterId"].Value)
	})

	t.Run("inactive", func(t *testing.T) {
		// Measured: a fresh docker:dind (Docker 29.10.2) outside any swarm,
		// 2026-12-15.
		args := dockerSwarmArgs(decode(t, `{"NodeID":"","NodeAddr":"","LocalNodeState":"inactive","ControlAvailable":false,"Error":"","RemoteManagers":null}`))
		assert.Equal(t, "inactive", args["localNodeState"].Value)
		assert.Equal(t, false, args["manager"].Value)
		assert.Equal(t, []any{}, args["managerAddresses"].Value)
		assert.Nil(t, args["autoLockManagers"].Value)
	})
}
