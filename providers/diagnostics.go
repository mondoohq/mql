// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"errors"
	"sort"
	"sync"

	"github.com/rs/zerolog/log"
	pp "go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errNoDiagnostics = errors.New("provider handle does not support diagnostics")

// ProviderProcess identifies the subprocess of a running provider.
type ProviderProcess struct {
	Name    string
	ID      string
	Version string
	Pid     int
}

// RunningProviderProcesses lists the subprocesses of the providers running
// now. Builtin providers run inside this process and are not listed.
func RunningProviderProcesses() []ProviderProcess {
	var out []ProviderProcess
	for _, p := range runningProviders() {
		pid, ok := p.Pid()
		if !ok {
			continue
		}
		out = append(out, ProviderProcess{Name: p.Name, ID: p.ID, Version: p.Version, Pid: pid})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// runningProviders snapshots the coordinator's running providers. The
// snapshot is taken under the coordinator's lock and used outside it, so no
// RPC to a provider is ever made while holding that lock from here.
func runningProviders() []*RunningProvider {
	c, ok := Coordinator.(*coordinator)
	if !ok || c == nil {
		return nil
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	out := make([]*RunningProvider, 0, len(c.runningByID))
	for _, p := range c.runningByID {
		out = append(out, p)
	}
	return out
}

// DiagnosticsOptions configures StartProviderDiagnostics.
type DiagnosticsOptions struct {
	// ProfileDir, when set, makes every provider subprocess write CPU and
	// heap profiles into it.
	ProfileDir string
	// LogLevel, when set, is the level providers log at while diagnostics
	// are on, if they log less than that. The provider for the connection is
	// started before a caller such as a support bundle raises the host's
	// level, so without this it keeps logging at the level it started with.
	LogLevel string
}

// ProviderDiagnostics is what one provider subprocess reported.
type ProviderDiagnostics struct {
	Name    string
	ID      string
	Version string
	// Pid is the subprocess the numbers come from. A provider that restarted
	// reports once per subprocess it ran as.
	Pid      int
	Counters []*pp.DiagnosticsCounter
	Profiles []string
	Warnings []string
	// Err says why nothing was collected, such as a provider built before
	// diagnostics existed.
	Err string
}

var diag struct {
	mu     sync.Mutex
	active bool
	opts   DiagnosticsOptions
	// done holds what providers reported when they were shut down while
	// diagnostics were on.
	done []ProviderDiagnostics
}

// StartProviderDiagnostics turns diagnostics on in every running provider
// subprocess and in every one started or restarted afterwards, until
// StopProviderDiagnostics. It only counts and, with a ProfileDir, profiles; it
// changes nothing about how providers run.
func StartProviderDiagnostics(opts DiagnosticsOptions) {
	diag.mu.Lock()
	diag.active = true
	diag.opts = opts
	diag.done = nil
	diag.mu.Unlock()

	for _, p := range runningProviders() {
		if _, ok := p.Pid(); !ok || p.isCloseOrShutdown() {
			continue
		}
		startDiagnostics(p.Plugin, p.Name, opts)
	}
}

// StopProviderDiagnostics turns diagnostics off and returns what every
// provider subprocess reported: those still running, and those shut down
// while diagnostics were on.
func StopProviderDiagnostics() []ProviderDiagnostics {
	diag.mu.Lock()
	if !diag.active {
		diag.mu.Unlock()
		return nil
	}
	diag.active = false
	out := diag.done
	diag.done = nil
	diag.mu.Unlock()

	for _, p := range runningProviders() {
		pid, ok := p.Pid()
		// A provider shut down while diagnostics were on already reported
		// in done; a crashed one has nothing left to ask.
		if !ok || p.isCloseOrShutdown() {
			continue
		}
		out = append(out, stopDiagnostics(p, pid))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Pid < out[j].Pid
	})
	return out
}

func diagnosticsOptions() (DiagnosticsOptions, bool) {
	diag.mu.Lock()
	defer diag.mu.Unlock()
	return diag.opts, diag.active
}

// startDiagnosticsOnNewProcess is called for every new provider subprocess,
// right after its handshake.
func startDiagnosticsOnNewProcess(plugin pp.ProviderPlugin, name string) {
	opts, active := diagnosticsOptions()
	if !active {
		return
	}
	startDiagnostics(plugin, name, opts)
}

func startDiagnostics(plugin pp.ProviderPlugin, name string, opts DiagnosticsOptions) {
	dc, ok := plugin.(pp.DiagnosticsClient)
	if !ok {
		return
	}
	res, err := dc.Diagnostics(&pp.DiagnosticsReq{
		Action:     pp.DiagnosticsReq_ACTION_START,
		ProfileDir: opts.ProfileDir,
		LogLevel:   opts.LogLevel,
		Name:       name,
	})
	if err != nil {
		// Old providers answer Unimplemented; StopProviderDiagnostics
		// reports that per provider, so this is only a debug note.
		log.Debug().Err(err).Str("provider", name).Msg("could not start provider diagnostics")
		return
	}
	for _, w := range res.GetWarnings() {
		log.Debug().Str("provider", name).Str("warning", w).Msg("provider diagnostics")
	}
}

func stopDiagnostics(p *RunningProvider, pid int) ProviderDiagnostics {
	out := ProviderDiagnostics{Name: p.Name, ID: p.ID, Version: p.Version, Pid: pid}
	dc, ok := p.Plugin.(pp.DiagnosticsClient)
	if !ok {
		out.Err = errNoDiagnostics.Error()
		return out
	}
	res, err := dc.Diagnostics(&pp.DiagnosticsReq{Action: pp.DiagnosticsReq_ACTION_STOP})
	if err != nil {
		if status.Code(err) == codes.Unimplemented {
			out.Err = "provider " + p.Name + " " + p.Version + " was built without diagnostics support"
		} else {
			out.Err = err.Error()
		}
		return out
	}
	if res.GetPid() != 0 {
		out.Pid = int(res.GetPid())
	}
	out.Counters = res.GetCounters()
	out.Profiles = res.GetProfiles()
	out.Warnings = res.GetWarnings()
	return out
}

// collectDiagnosticsBeforeShutdown keeps the diagnostics of a provider that is
// shut down while they are on. Called with the provider's lock held, before
// its Shutdown RPC.
func collectDiagnosticsBeforeShutdown(p *RunningProvider) {
	if _, active := diagnosticsOptions(); !active {
		return
	}
	pid, ok := p.Pid()
	if !ok {
		return
	}
	res := stopDiagnostics(p, pid)
	diag.mu.Lock()
	if diag.active {
		diag.done = append(diag.done, res)
	}
	diag.mu.Unlock()
}
