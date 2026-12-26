// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package piped

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cases below are synthetic. They use real pipes and files of the platform
// the test runs on, in place of the standard input of the process.

func setStdin(t *testing.T, f *os.File) {
	t.Helper()
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old })
}

func stdinPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = w.Close()
		_ = r.Close()
	})
	setStdin(t, r)
	return w
}

func stdinFile(t *testing.T, content string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdin")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	setStdin(t, f)
	return f
}

func TestLoadDataFromPipe(t *testing.T) {
	t.Run("reads until the writer closes the pipe", func(t *testing.T) {
		w := stdinPipe(t)
		go func() {
			_, _ = w.WriteString("spec:\n")
			time.Sleep(20 * time.Millisecond)
			_, _ = w.WriteString("  assets: []\n")
			_ = w.Close()
		}()

		data, ok := LoadDataFromPipe()
		assert.True(t, ok)
		assert.Equal(t, "spec:\n  assets: []\n", string(data))
	})

	t.Run("reads a redirected file", func(t *testing.T) {
		stdinFile(t, "spec: {}\n")

		data, ok := LoadDataFromPipe()
		assert.True(t, ok)
		assert.Equal(t, "spec: {}\n", string(data))
	})

	t.Run("an empty redirected file is no input", func(t *testing.T) {
		stdinFile(t, "")

		data, ok := LoadDataFromPipe()
		assert.False(t, ok)
		assert.Nil(t, data)
	})

	t.Run("the null device is no input", func(t *testing.T) {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		setStdin(t, f)

		data, ok := LoadDataFromPipe()
		assert.False(t, ok)
		assert.Nil(t, data)
	})

	t.Run("a closed standard input is no input", func(t *testing.T) {
		require.NoError(t, stdinFile(t, "spec: {}\n").Close())

		data, ok := LoadDataFromPipe()
		assert.False(t, ok)
		assert.Nil(t, data)
	})

	// os.Stdin is nil on Windows if the process has no valid handle for it
	t.Run("a missing standard input is no input", func(t *testing.T) {
		setStdin(t, nil)

		data, ok := LoadDataFromPipe()
		assert.False(t, ok)
		assert.Nil(t, data)
	})
}

func TestIsPipe(t *testing.T) {
	t.Run("does not wait for an open pipe without data", func(t *testing.T) {
		stdinPipe(t)

		done := make(chan bool, 1)
		go func() { done <- IsPipe() }()
		select {
		case got := <-done:
			assert.True(t, got)
		case <-time.After(5 * time.Second):
			t.Fatal("IsPipe waited for data")
		}
	})
}
