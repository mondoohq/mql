// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package diagnostics

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/metrics"
	"runtime/pprof"
	"strings"
	"sync"
	"time"
)

// These are variables so tests can shorten them.
var (
	// heapCheckInterval is how often the profiler looks at the footprint.
	// Reading it costs one runtime/metrics read, which does not stop the
	// world.
	heapCheckInterval = 10 * time.Second
	// heapGrowth is how far the footprint has to rise above the last written
	// heap profile before another is written. Profiles at each new high are
	// what show which allocations grew, and a fixed ratio keeps their number
	// logarithmic in the peak: from 50 MB to 4 GB is about 20 steps.
	heapGrowth = 1.25
	// heapMinGap bounds how often a heap profile is written, however fast
	// memory rises.
	heapMinGap = time.Minute
	// maxPeakHeapProfiles bounds the heap profiles written during a run, not
	// counting the final one, so a runaway process cannot fill the disk.
	maxPeakHeapProfiles = 10
)

// profiler owns the CPU profile of this process and the heap watcher.
type profiler struct {
	prefix  string
	cpuFile *os.File

	mu    sync.Mutex
	files []string
	warns []string

	// Heap watcher settings, copied from the package defaults at start so a
	// running watcher never reads a variable a test is changing.
	interval time.Duration
	growth   float64
	minGap   time.Duration
	maxPeaks int

	stopCh chan struct{}
	wg     sync.WaitGroup

	// footprint reads the process's memory footprint; replaced in tests.
	footprint func() uint64
}

// startProfiler starts CPU profiling into dir and the heap watcher. It
// returns a nil profiler when nothing could be started.
func startProfiler(dir, name string) (*profiler, []string) {
	var warns []string
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, []string{"cannot create profile directory: " + err.Error()}
	}
	abs, err := filepath.Abs(dir)
	if err == nil {
		dir = abs
	}
	p := &profiler{
		prefix:    filepath.Join(dir, fmt.Sprintf("%s-%d", sanitize(name), os.Getpid())),
		stopCh:    make(chan struct{}),
		footprint: footprint,
		interval:  heapCheckInterval,
		growth:    heapGrowth,
		minGap:    heapMinGap,
		maxPeaks:  maxPeakHeapProfiles,
	}

	cpuPath := p.prefix + "-cpu.pprof"
	f, err := createProfile(cpuPath)
	if err != nil {
		warns = append(warns, "cannot create CPU profile: "+err.Error())
	} else if err := pprof.StartCPUProfile(f); err != nil {
		// Only one CPU profile can run per process. A provider built into
		// the caller's own process is covered by the caller's profile.
		warns = append(warns, "cannot start CPU profile: "+err.Error())
		f.Close()
		os.Remove(cpuPath)
	} else {
		p.cpuFile = f
	}

	// The baseline is read here, not in the goroutine, so it is the
	// footprint at the moment profiling started.
	p.wg.Add(1)
	go p.watchHeap(p.footprint())
	return p, warns
}

// watchHeap writes a heap profile each time the footprint rises heapGrowth
// above the last one written, at most once per heapMinGap and at most
// maxPeakHeapProfiles times.
func (p *profiler) watchHeap(last uint64) {
	defer p.wg.Done()
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	var lastAt time.Time
	written := 0
	for {
		select {
		case <-p.stopCh:
			return
		case now := <-ticker.C:
			if written >= p.maxPeaks {
				continue
			}
			cur := p.footprint()
			if float64(cur) < float64(last)*p.growth || now.Sub(lastAt) < p.minGap {
				continue
			}
			written++
			if err := p.writeHeap(fmt.Sprintf("heap-peak%02d", written)); err != nil {
				p.mu.Lock()
				p.warns = append(p.warns, "cannot write heap profile: "+err.Error())
				p.mu.Unlock()
			}
			last = cur
			lastAt = now
		}
	}
}

// createProfile creates a new file at path that only its owner can access. A
// file or link that is already there, for example from an earlier process with
// the same PID, is removed first and never written to.
func createProfile(path string) (*os.File, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func (p *profiler) writeHeap(suffix string) error {
	path := p.prefix + "-" + suffix + ".pprof"
	f, err := createProfile(path)
	if err != nil {
		return err
	}
	// WriteHeapProfile reports allocations as of the last GC and does not
	// force one, so writing it does not perturb the process much.
	if err := pprof.WriteHeapProfile(f); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	p.mu.Lock()
	p.files = append(p.files, path)
	p.mu.Unlock()
	return nil
}

func (p *profiler) written() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.files))
	copy(out, p.files)
	if p.cpuFile != nil {
		// The CPU profile is listed while it is being written, so a process
		// that dies before Stop still points at the file it left behind.
		out = append([]string{p.cpuFile.Name()}, out...)
	}
	return out
}

// stop flushes the CPU profile, writes a final heap profile, and returns the
// files written and any problems.
func (p *profiler) stop() ([]string, []string) {
	close(p.stopCh)
	p.wg.Wait()

	var warns []string
	var files []string
	if p.cpuFile != nil {
		pprof.StopCPUProfile()
		if err := p.cpuFile.Close(); err != nil {
			warns = append(warns, "cannot close CPU profile: "+err.Error())
		}
		files = append(files, p.cpuFile.Name())
		p.cpuFile = nil
	}
	if err := p.writeHeap("heap-final"); err != nil {
		warns = append(warns, "cannot write heap profile: "+err.Error())
	}
	p.mu.Lock()
	files = append(files, p.files...)
	warns = append(warns, p.warns...)
	p.mu.Unlock()
	return files, warns
}

// footprint is the Go runtime's memory footprint: the quantity it accounts
// against GOMEMLIMIT, and the one closest to what the operating system sees.
func footprint() uint64 {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	total, released := s[0].Value.Uint64(), s[1].Value.Uint64()
	if total < released {
		return 0
	}
	return total - released
}

// sanitize keeps a name safe to use in a file name.
func sanitize(name string) string {
	if name == "" {
		return "process"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		default:
			return '_'
		}
	}, name)
}
