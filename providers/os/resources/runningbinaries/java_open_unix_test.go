// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// within fails the test when f does not return in time: a FIFO opened for
// reading waits for a writer for ever.
func within[T any](t *testing.T, f func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- f() }()
	select {
	case v := <-done:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("blocked")
		var zero T
		return zero
	}
}

// TestASpecialFileIsNeverOpened proves that no open reaches what is not a
// regular file: the driver's open of a device and the open of a FIFO are effects
// of their own (a watchdog arms, a writer is released), so checking the handle
// after the open is too late. A writer that waits in open(2) on the FIFO is
// released by any open of it for reading, even a non-blocking one that is
// closed again; it must still be waiting after every way the detector can reach
// the path.
func TestASpecialFileIsNeverOpened(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "catalina.jar")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	fifoLink := filepath.Join(dir, "fifolink.jar")
	require.NoError(t, os.Symlink(fifo, fifoLink))
	fifoDir := filepath.Join(dir, "lib")
	require.NoError(t, syscall.Mkfifo(fifoDir, 0o644))
	devLink := filepath.Join(dir, "devlink.jar")
	require.NoError(t, os.Symlink("/dev/zero", devLink))

	released := make(chan error, 3)
	for _, p := range []string{fifo, fifoDir} {
		go func() {
			w, err := os.OpenFile(p, os.O_WRONLY, 0) // waits for a reader
			if err == nil {
				w.Close()
			}
			released <- err
		}()
	}
	time.Sleep(200 * time.Millisecond) // both writers wait in open(2)

	for _, p := range []string{fifo, fifoLink, devLink, "/dev/zero", "/dev/null"} {
		t.Run(filepath.Base(p), func(t *testing.T) {
			_, err := openLocal(p)
			assert.Error(t, err)
			r := within(t, func() fileResult { b, ok := newJavaFS(afero.NewOsFs()).readFile(p); return fileResult{b, ok} })
			assert.False(t, r.ok)
			entries := within(t, func() map[string][]byte {
				return newJavaFS(afero.NewOsFs()).jarEntries(p, "META-INF/MANIFEST.MF")
			})
			assert.Empty(t, entries)
		})
	}
	assert.Empty(t, within(t, func() []string { return newJavaFS(afero.NewOsFs()).readDir(fifoDir) }))
	assert.Empty(t, within(t, func() []string { return listLocalDir(fifo) }))

	// the whole match, as a path swapped for a FIFO would meet it
	home := filepath.Join(dir, "apache-tomcat-9.0.125")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "lib"), 0o755))
	home2 := filepath.Join(dir, "apache-tomcat-9.0.126")
	require.NoError(t, os.MkdirAll(filepath.Join(home2, "lib"), 0o755))
	require.NoError(t, os.Symlink(fifo, filepath.Join(home2, "lib", "catalina.jar")))
	for _, h := range []string{home, home2} {
		if h == home {
			require.NoError(t, syscall.Mkfifo(filepath.Join(h, "lib", "catalina.jar"), 0o644))
		}
		args := slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", h)
		got := within(t, func() []Binary {
			return hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{{Pid: 1, Cwd: h, Args: args}})
		})
		assert.Empty(t, got)
	}

	// no writer was released by any of it
	select {
	case err := <-released:
		t.Fatalf("a FIFO was opened: its writer was released (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	// release them now: a reader that opens without waiting
	for _, p := range []string{fifo, fifoDir} {
		r, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		require.NoError(t, err)
		defer r.Close()
	}
	for range 2 {
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("writer not released")
		}
	}
}

func TestLocalFileSystemReadsARegularFileThroughOneHandle(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "apache-tomcat-9.0.125")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "lib"), 0o755))
	jar := manifestJar(t, tomcatCatalinaManifest)
	require.NoError(t, os.WriteFile(filepath.Join(home, "lib", "catalina.jar"), jar, 0o644))
	// a link to the file is the file
	require.NoError(t, os.Symlink(filepath.Join(home, "lib", "catalina.jar"), filepath.Join(home, "lib", "linked.jar")))

	args := slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", home)
	got := hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{{Pid: 1, Cwd: home, Args: args}})
	require.Len(t, got, 1)
	assert.Equal(t, filepath.Join(home, "lib", "catalina.jar"), got[0].Path)
	assert.Equal(t, sha(jar), got[0].Digest)
	assert.Equal(t, "9.0.125", got[0].Hosted.Version)

	assert.Equal(t, []string{"catalina.jar", "linked.jar"}, func() []string {
		n := newJavaFS(afero.NewOsFs()).readDir(filepath.Join(home, "lib"))
		if len(n) == 2 && n[0] > n[1] {
			n[0], n[1] = n[1], n[0]
		}
		return n
	}())
}

// shell runs a command on this machine, as the connection of a sudo scan does
// on the asset.
type shell struct{}

func (shell) RunCommand(command string) (*shared.Command, error) {
	cmd := exec.Command("sh", "-c", command)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	status := 0
	if ee, ok := err.(*exec.ExitError); ok {
		status = ee.ExitCode()
	} else if err != nil {
		return nil, err
	}
	return &shared.Command{Command: command, Stdout: &stdout, Stderr: &stderr, ExitStatus: status}, nil
}

func TestCatFileSystemReadsAtMostTheLimit(t *testing.T) {
	if _, err := exec.LookPath("head"); err != nil {
		t.Skip("no head")
	}
	dir := t.TempDir()
	big := filepath.Join(dir, "big.jar")
	require.NoError(t, os.WriteFile(big, bytes.Repeat([]byte{'a'}, 5000), 0o644))
	small := filepath.Join(dir, "small.jar")
	require.NoError(t, os.WriteFile(small, []byte("small"), 0o644))
	fifo := filepath.Join(dir, "fifo.jar")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))

	old := maxJarEntry
	maxJarEntry = 100
	defer func() { maxJarEntry = old }()

	j := newJavaFS(cat.New(shell{}))
	require.Equal(t, fsCat, j.kind)
	got := within(t, func() fileResult { b, ok := j.readFile(small); return fileResult{b, ok} })
	assert.True(t, got.ok)
	assert.Equal(t, "small", string(got.data))
	assert.Equal(t, sha([]byte("small")), j.digests[small], "the bytes that were read are the bytes that are hashed")

	// a file over the limit is not read whole: head stops at limit+1
	r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(big); return fileResult{b, ok} })
	assert.False(t, r.ok)
	for _, p := range []string{fifo, "/dev/zero", filepath.Join(dir, "missing")} {
		r := within(t, func() fileResult { b, ok := newJavaFS(cat.New(shell{})).readFile(p); return fileResult{b, ok} })
		assert.False(t, r.ok, p)
	}
}
