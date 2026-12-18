// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package diagnostics records, for one process, the work it hands to the
// operating system — native API calls, fallbacks from them, spawned
// commands — and optionally writes Go CPU and heap profiles of the process.
//
// It exists so a support bundle can say where the CPU of a scan went. A
// provider process does most of the work of a scan, and much of that work
// lands outside it: in commands it spawns, and in system services that answer
// its native calls. Counting those calls from inside the provider is the only
// way to tie that load back to the resource that caused it.
//
// Collection is off by default and every recording function returns after a
// single atomic load while it is off, so instrumented call sites cost nothing
// in a normal scan.
//
// State is process-wide: a provider process serves many connections, and the
// operating system attributes its cost to the process, not to a connection.
package diagnostics

import (
	"context"
	"os"
	"runtime/pprof"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// Counter is the tally for one named kind of work.
type Counter struct {
	Name   string
	Count  int64
	Errors int64
	Total  time.Duration
	Max    time.Duration
}

// Options configures Start.
type Options struct {
	// ProfileDir turns on CPU and heap profiling when set; profiles are
	// written into it.
	ProfileDir string
	// Name prefixes the profile file names, so several processes can share
	// one directory.
	Name string
	// LogLevel, when set, is a zerolog level the process lowers its global
	// log level to while collection is on, if it logs less than that. Stop
	// restores the previous level.
	LogLevel string
}

// Result is what a Start, Stop or Snapshot reports.
type Result struct {
	Pid      int
	Counters []Counter
	// Profiles are the profile files written so far, as absolute paths.
	Profiles []string
	// Warnings are problems that did not stop collection, such as a profile
	// that could not be started.
	Warnings []string
}

var (
	enabled atomic.Bool
	// profiling is true while this process writes a CPU profile; counted
	// work then labels its goroutine (see Time).
	profiling atomic.Bool

	mu       sync.Mutex
	counters = map[string]*Counter{}
	prof     *profiler
	// profiles are kept after the profiler stops, so Stop can report them.
	profiles []string
	warnings []string
	// prevLevel is the log level to restore at Stop, when Start changed it.
	prevLevel    zerolog.Level
	levelChanged bool
)

// Enabled reports whether collection is on.
func Enabled() bool { return enabled.Load() }

// Record adds one observation to the named counter. It does nothing while
// collection is off.
func Record(name string, d time.Duration, err error) {
	if !enabled.Load() {
		return
	}
	mu.Lock()
	c := counters[name]
	if c == nil {
		c = &Counter{Name: name}
		counters[name] = c
	}
	c.Count++
	if err != nil {
		c.Errors++
	}
	c.Total += d
	if d > c.Max {
		c.Max = d
	}
	mu.Unlock()
}

func noop(error) {}

// WorkLabel is the pprof label key under which a CPU profile records the
// counted work a sample was taken in; its values are counter names, such as
// command/powershell/get-hotfix or native/secpol.
const WorkLabel = "mql.work"

// Time starts timing one observation of name. Call the returned function
// with the outcome when the work is done. While collection is off it returns
// a no-op without reading the clock.
//
// While the process is profiling, the calling goroutine is also labeled
// WorkLabel=name until the work is done, and goroutines it starts meanwhile
// inherit the label. Every CPU profile sample taken in the work then names
// it. That matters most on Windows, where the Go profiler samples threads
// blocked in system calls as well as running ones: the samples of a provider
// waiting for a PowerShell process all sit in runtime.cgocall, and the
// label is what says which command it was waiting for.
//
// Labels do not nest: the label is cleared when the work is done, so work
// counted inside other counted work leaves the outer work unlabeled for the
// rest of it. Counted work does not nest in practice: a native read that
// fails ends before its PowerShell fallback starts.
func Time(name string) func(err error) {
	if !enabled.Load() {
		return noop
	}
	start := time.Now()
	labeled := profiling.Load()
	if labeled {
		pprof.SetGoroutineLabels(pprof.WithLabels(context.Background(), pprof.Labels(WorkLabel, name)))
	}
	return func(err error) {
		if labeled {
			pprof.SetGoroutineLabels(context.Background())
		}
		Record(name, time.Since(start), err)
	}
}

// Start turns collection on. With opts.ProfileDir set it also starts CPU and
// heap profiling, unless profiling is already running. Calling Start while
// collection is on keeps the counters gathered so far: two callers can race
// to start the same process (a provider that starts while the caller is
// turning collection on everywhere), and the second must not erase the first.
func Start(opts Options) Result {
	mu.Lock()
	defer mu.Unlock()
	enabled.Store(true)
	if opts.ProfileDir != "" && prof == nil {
		p, warns := startProfiler(opts.ProfileDir, opts.Name)
		warnings = append(warnings, warns...)
		if p != nil {
			prof = p
			profiling.Store(p.cpuFile != nil)
		}
	}
	if opts.LogLevel != "" {
		if lvl, err := zerolog.ParseLevel(opts.LogLevel); err != nil {
			warnings = append(warnings, "unknown log level "+opts.LogLevel)
		} else if cur := zerolog.GlobalLevel(); lvl < cur {
			if !levelChanged {
				prevLevel, levelChanged = cur, true
			}
			zerolog.SetGlobalLevel(lvl)
		}
	}
	return snapshotLocked()
}

// Stop turns collection off, stops profiling (flushing the profiles to disk)
// and returns everything collected. The counters are reset, so a later Start
// begins from zero.
func Stop() Result {
	enabled.Store(false)
	profiling.Store(false)
	mu.Lock()
	p := prof
	prof = nil
	if levelChanged {
		zerolog.SetGlobalLevel(prevLevel)
		levelChanged = false
	}
	mu.Unlock()

	// Stop the profiler outside the lock: flushing the CPU profile and
	// writing the final heap profile does file I/O, and Record must not block
	// behind it.
	var files, warns []string
	if p != nil {
		files, warns = p.stop()
	}

	mu.Lock()
	defer mu.Unlock()
	profiles = append(profiles, files...)
	warnings = append(warnings, warns...)
	res := snapshotLocked()
	counters = map[string]*Counter{}
	profiles = nil
	warnings = nil
	return res
}

// Snapshot returns what has been collected so far without changing anything.
func Snapshot() Result {
	mu.Lock()
	defer mu.Unlock()
	return snapshotLocked()
}

func snapshotLocked() Result {
	res := Result{Pid: os.Getpid()}
	for _, c := range counters {
		res.Counters = append(res.Counters, *c)
	}
	sort.Slice(res.Counters, func(i, j int) bool { return res.Counters[i].Name < res.Counters[j].Name })
	res.Profiles = append(res.Profiles, profiles...)
	if prof != nil {
		res.Profiles = append(res.Profiles, prof.written()...)
	}
	res.Warnings = append(res.Warnings, warnings...)
	return res
}
