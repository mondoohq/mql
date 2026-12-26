// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package diagnostics

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reset(t *testing.T) {
	t.Helper()
	Stop()
	t.Cleanup(func() { Stop() })
}

func counter(res Result, name string) (Counter, bool) {
	for _, c := range res.Counters {
		if c.Name == name {
			return c, true
		}
	}
	return Counter{}, false
}

func TestRecordIsANoOpWhileOff(t *testing.T) {
	reset(t)
	Record("command/ls", time.Second, nil)
	Time("native/secpol")(nil)
	assert.Empty(t, Snapshot().Counters)
	assert.False(t, Enabled())
}

func TestStartRecordStop(t *testing.T) {
	reset(t)
	res := Start(Options{})
	assert.Equal(t, os.Getpid(), res.Pid)
	assert.True(t, Enabled())

	Record("command/powershell", 2*time.Second, nil)
	Record("command/powershell", 5*time.Second, errors.New("exit status 1"))
	Record("native/secpol", 10*time.Millisecond, nil)

	got := Stop()
	assert.False(t, Enabled())
	ps, ok := counter(got, "command/powershell")
	require.True(t, ok)
	assert.Equal(t, int64(2), ps.Count)
	assert.Equal(t, int64(1), ps.Errors)
	assert.Equal(t, 7*time.Second, ps.Total)
	assert.Equal(t, 5*time.Second, ps.Max)
	// Sorted by name, so two snapshots of the same state compare equal.
	require.Len(t, got.Counters, 2)
	assert.Equal(t, "command/powershell", got.Counters[0].Name)

	// Stop resets: the next run starts from zero.
	Start(Options{})
	assert.Empty(t, Snapshot().Counters)
}

func TestStartTwiceKeepsCounters(t *testing.T) {
	// A provider that starts while the caller turns collection on everywhere
	// can be started twice; the second call must not erase the first's data.
	reset(t)
	Start(Options{})
	Record("native/wmi", time.Millisecond, nil)
	Start(Options{})
	_, ok := counter(Snapshot(), "native/wmi")
	assert.True(t, ok)
}

func TestTimeMeasures(t *testing.T) {
	reset(t)
	Start(Options{})
	done := Time("command/sleep")
	time.Sleep(5 * time.Millisecond)
	done(nil)
	c, ok := counter(Snapshot(), "command/sleep")
	require.True(t, ok)
	assert.GreaterOrEqual(t, c.Total, 5*time.Millisecond)
}

func TestProfilingWritesCPUAndFinalHeapProfiles(t *testing.T) {
	reset(t)
	dir := t.TempDir()
	res := Start(Options{ProfileDir: dir, Name: "os provider"})
	require.Empty(t, res.Warnings)
	// The CPU profile is listed while it is being written.
	require.Len(t, res.Profiles, 1)
	assert.True(t, strings.HasSuffix(res.Profiles[0], "-cpu.pprof"))
	// The name is made safe for a file name.
	assert.Contains(t, filepath.Base(res.Profiles[0]), "os_provider-")

	got := Stop()
	require.Len(t, got.Profiles, 2)
	for _, p := range got.Profiles {
		st, err := os.Stat(p)
		require.NoError(t, err)
		assert.Positive(t, st.Size(), p)
	}
	assert.True(t, strings.HasSuffix(got.Profiles[1], "-heap-final.pprof"))
}

// The name the host sends ends up in the profile file names; whatever it
// holds, the files stay directly inside ProfileDir.
func TestProfileNamesStayInsideTheProfileDir(t *testing.T) {
	reset(t)
	dir := t.TempDir()
	abs, err := filepath.Abs(dir)
	require.NoError(t, err)

	for _, name := range []string{"../../escape", `..\..\escape`, "/etc/passwd", "a/../../b", ".."} {
		Start(Options{ProfileDir: dir, Name: name})
		got := Stop()
		require.NotEmpty(t, got.Profiles, name)
		for _, p := range got.Profiles {
			assert.Equal(t, abs, filepath.Dir(p), "name %q wrote %s", name, p)
		}
	}
}

func TestSecondCPUProfileInOneProcessIsAWarning(t *testing.T) {
	reset(t)
	Start(Options{ProfileDir: t.TempDir(), Name: "cnspec"})
	// A builtin provider shares the caller's process; its own profiler can
	// run the heap watcher but not a second CPU profile.
	p, warns := startProfiler(t.TempDir(), "core")
	require.NotNil(t, p)
	require.Len(t, warns, 1)
	assert.Contains(t, warns[0], "cannot start CPU profile")
	files, _ := p.stop()
	require.Len(t, files, 1)
	assert.True(t, strings.HasSuffix(files[0], "-heap-final.pprof"))
}

func TestHeapProfilesFollowNewPeaks(t *testing.T) {
	var fp atomic.Uint64
	fp.Store(100)
	p := &profiler{
		prefix:    filepath.Join(t.TempDir(), "x-1"),
		stopCh:    make(chan struct{}),
		footprint: func() uint64 { return fp.Load() },
		interval:  time.Millisecond,
		growth:    heapGrowth,
		maxPeaks:  2,
	}
	t.Cleanup(func() {
		select {
		case <-p.stopCh:
		default:
			close(p.stopCh)
		}
		p.wg.Wait()
	})
	p.wg.Add(1)
	go p.watchHeap(fp.Load())

	waitFiles := func(n int) {
		t.Helper()
		require.Eventually(t, func() bool { return len(p.written()) == n }, 2*time.Second, time.Millisecond)
	}

	// Below the growth ratio: nothing.
	fp.Store(110)
	time.Sleep(20 * time.Millisecond)
	assert.Empty(t, p.written())

	fp.Store(130)
	waitFiles(1)
	fp.Store(200)
	waitFiles(2)
	// The cap holds however much more memory grows.
	fp.Store(10_000)
	time.Sleep(20 * time.Millisecond)
	assert.Len(t, p.written(), 2)

	files, warns := p.stop()
	assert.Empty(t, warns)
	assert.Len(t, files, 3) // two peaks and the final one
}

func goroutineLabels(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 1))
	return buf.String()
}

func TestTimeLabelsTheGoroutineWhileProfiling(t *testing.T) {
	t.Cleanup(func() { Stop() })
	Start(Options{ProfileDir: t.TempDir(), Name: "test"})
	require.True(t, profiling.Load())

	done := Time("command/powershell/get-hotfix")
	assert.Contains(t, goroutineLabels(t), `"mql.work":"command/powershell/get-hotfix"`)
	done(nil)
	assert.NotContains(t, goroutineLabels(t), `"mql.work"`)

	Stop()
	assert.False(t, profiling.Load())
}

func TestTimeDoesNotLabelWithoutProfiling(t *testing.T) {
	t.Cleanup(func() { Stop() })
	Start(Options{})
	done := Time("native/secpol")
	assert.NotContains(t, goroutineLabels(t), `"mql.work"`)
	done(nil)
}

func TestStartLowersTheLogLevelAndStopRestoresIt(t *testing.T) {
	prev := zerolog.GlobalLevel()
	t.Cleanup(func() {
		Stop()
		zerolog.SetGlobalLevel(prev)
	})

	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	Start(Options{LogLevel: "debug"})
	assert.Equal(t, zerolog.DebugLevel, zerolog.GlobalLevel())
	// A second Start must not record debug as the level to go back to.
	Start(Options{LogLevel: "debug"})
	Stop()
	assert.Equal(t, zerolog.InfoLevel, zerolog.GlobalLevel())

	// A process that already logs more is left alone.
	zerolog.SetGlobalLevel(zerolog.TraceLevel)
	Start(Options{LogLevel: "debug"})
	assert.Equal(t, zerolog.TraceLevel, zerolog.GlobalLevel())
	Stop()
	assert.Equal(t, zerolog.TraceLevel, zerolog.GlobalLevel())

	res := Start(Options{LogLevel: "loud"})
	assert.Contains(t, res.Warnings, "unknown log level loud")
}

// A profile replaces what is at its path. It does not write to a file a link
// points to, and does not keep the mode of an earlier file.
func TestCreateProfileReplacesWhatIsThere(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "os-1-cpu.pprof")
	require.NoError(t, os.WriteFile(path, []byte("earlier"), 0o644))
	write := func() {
		f, err := createProfile(path)
		require.NoError(t, err)
		_, err = f.WriteString("new")
		require.NoError(t, err)
		require.NoError(t, f.Close())
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())
		if runtime.GOOS != "windows" {
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
	}
	write()

	other := filepath.Join(dir, "other")
	require.NoError(t, os.WriteFile(other, []byte("other"), 0o600))
	require.NoError(t, os.Remove(path))
	err := os.Symlink(other, path)
	if err != nil && runtime.GOOS == "windows" {
		t.Skip("this account cannot create a symlink: ", err)
	}
	require.NoError(t, err)
	write()
	got, err := os.ReadFile(other)
	require.NoError(t, err)
	assert.Equal(t, "other", string(got))
}
