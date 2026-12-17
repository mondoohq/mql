// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pp "go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeDiagPlugin is a provider handle that answers Diagnostics like an SDK
// provider would, recording what it was asked.
type fakeDiagPlugin struct {
	pp.ProviderPlugin
	mu            sync.Mutex
	pid           int64
	unimplemented bool
	starts        []*pp.DiagnosticsReq
	stops         int
}

func (f *fakeDiagPlugin) Diagnostics(req *pp.DiagnosticsReq) (*pp.DiagnosticsRes, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unimplemented {
		return nil, status.Error(codes.Unimplemented, "method Diagnostics not implemented")
	}
	switch req.Action {
	case pp.DiagnosticsReq_ACTION_START:
		f.starts = append(f.starts, req)
	case pp.DiagnosticsReq_ACTION_STOP:
		f.stops++
	}
	return &pp.DiagnosticsRes{
		Pid:      f.pid,
		Counters: []*pp.DiagnosticsCounter{{Name: "command/powershell", Count: 3}},
	}, nil
}

func (f *fakeDiagPlugin) Shutdown(*pp.ShutdownReq) (*pp.ShutdownRes, error) {
	return &pp.ShutdownRes{}, nil
}

func runningWithPid(name string, pid int, plugin pp.ProviderPlugin) *RunningProvider {
	tr := &processTracker{}
	tr.track(nil, &exec.Cmd{Process: &os.Process{Pid: pid}})
	return &RunningProvider{Name: name, ID: "id/" + name, Version: "1.0.0", Plugin: plugin, proc: tr}
}

func withCoordinator(t *testing.T, running ...*RunningProvider) *coordinator {
	t.Helper()
	c := newCoordinator()
	for _, r := range running {
		c.runningByID[r.ID] = r
	}
	prev := Coordinator
	Coordinator = c
	t.Cleanup(func() {
		Coordinator = prev
		StopProviderDiagnostics()
	})
	return c
}

func TestRunningProviderProcessesSkipsBuiltins(t *testing.T) {
	builtin := &RunningProvider{Name: "core", ID: "id/core"}
	withCoordinator(t, runningWithPid("os", 4242, &fakeDiagPlugin{}), builtin)

	got := RunningProviderProcesses()
	require.Len(t, got, 1)
	assert.Equal(t, ProviderProcess{Name: "os", ID: "id/os", Version: "1.0.0", Pid: 4242}, got[0])
}

func TestProviderDiagnosticsStartAndStop(t *testing.T) {
	osPlugin := &fakeDiagPlugin{pid: 4242}
	withCoordinator(t, runningWithPid("os", 4242, osPlugin))

	StartProviderDiagnostics(DiagnosticsOptions{ProfileDir: "/tmp/profiles", LogLevel: "debug"})
	require.Len(t, osPlugin.starts, 1)
	assert.Equal(t, "/tmp/profiles", osPlugin.starts[0].ProfileDir)
	assert.Equal(t, "debug", osPlugin.starts[0].LogLevel)
	assert.Equal(t, "os", osPlugin.starts[0].Name)

	got := StopProviderDiagnostics()
	require.Len(t, got, 1)
	assert.Equal(t, 4242, got[0].Pid)
	assert.Empty(t, got[0].Err)
	require.Len(t, got[0].Counters, 1)
	assert.Equal(t, int64(3), got[0].Counters[0].Count)

	// Stopping again reports nothing and asks nothing.
	assert.Nil(t, StopProviderDiagnostics())
	assert.Equal(t, 1, osPlugin.stops)
}

func TestProviderStartedLaterJoinsDiagnostics(t *testing.T) {
	withCoordinator(t)
	late := &fakeDiagPlugin{}

	startDiagnosticsOnNewProcess(late, "aws")
	assert.Empty(t, late.starts, "nothing is started while diagnostics are off")

	StartProviderDiagnostics(DiagnosticsOptions{})
	startDiagnosticsOnNewProcess(late, "aws")
	require.Len(t, late.starts, 1)
	assert.Equal(t, "aws", late.starts[0].Name)
}

func TestProviderShutDownMidScanKeepsItsDiagnostics(t *testing.T) {
	plugin := &fakeDiagPlugin{pid: 7}
	p := runningWithPid("os", 7, plugin)
	withCoordinator(t, p)

	StartProviderDiagnostics(DiagnosticsOptions{})
	require.NoError(t, p.Shutdown())
	assert.Equal(t, 1, plugin.stops)

	got := StopProviderDiagnostics()
	require.Len(t, got, 1, "the shut-down provider's report is kept")
	assert.Equal(t, 7, got[0].Pid)
	// The provider is still listed as running in this fake coordinator, but
	// it is shut down, so it is not asked a second time.
	assert.Equal(t, 1, plugin.stops)
}

func TestOldProviderIsReportedNotFailed(t *testing.T) {
	withCoordinator(t, runningWithPid("os", 9, &fakeDiagPlugin{unimplemented: true}))
	StartProviderDiagnostics(DiagnosticsOptions{})
	got := StopProviderDiagnostics()
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Err, "built without diagnostics support")
}
