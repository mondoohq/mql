// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package cat

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// blockedRunner answers a stat as the real one does and blocks the read until
// it is released.
type blockedRunner struct {
	shellRunner
	release chan struct{}
}

func (b *blockedRunner) RunCommand(command string) (*shared.Command, error) {
	if strings.Contains(command, "head -c") {
		<-b.release
	}
	return b.shellRunner.RunCommand(command)
}

func TestOpenLimitedReadGivesUpAfterItsTimeout(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	runner := &blockedRunner{release: make(chan struct{})}
	defer close(runner.release)
	old := LimitedReadTimeout
	LimitedReadTimeout = 150 * time.Millisecond
	defer func() { LimitedReadTimeout = old }()

	f, err := New(runner).OpenLimited(file, 100)
	require.NoError(t, err)
	start := time.Now()
	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "the caller can tell a timeout from a file that cannot be read")
	assert.Less(t, time.Since(start), 5*time.Second, "the read did not wait for the command")
}
