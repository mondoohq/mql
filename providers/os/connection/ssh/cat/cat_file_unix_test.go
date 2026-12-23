// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package cat

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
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

// ctxRunner blocks the read until its context is done, as a command on a
// connection that cancels its command does, and records that it was.
type ctxRunner struct {
	shellRunner
	started   chan struct{}
	cancelled chan struct{}
	finished  chan struct{}
}

func (c *ctxRunner) RunCommandContext(ctx context.Context, command string) (*shared.Command, error) {
	if !strings.Contains(command, "head -c") {
		return c.shellRunner.RunCommand(command)
	}
	defer close(c.finished)
	close(c.started)
	<-ctx.Done()
	close(c.cancelled)
	return nil, ctx.Err()
}

func TestOpenLimitedTimeoutCancelsTheCommand(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	runner := &ctxRunner{started: make(chan struct{}), cancelled: make(chan struct{}), finished: make(chan struct{})}
	old := LimitedReadTimeout
	LimitedReadTimeout = 100 * time.Millisecond
	defer func() { LimitedReadTimeout = old }()

	f, err := New(runner).OpenLimited(file, 100)
	require.NoError(t, err)
	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "a runner that answers with the context error still reads as a timeout")

	for name, ch := range map[string]chan struct{}{"started": runner.started, "cancelled": runner.cancelled, "finished": runner.finished} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("the read's command never %s: its context was not cancelled or the goroutine leaked", name)
		}
	}
}

func TestOpenLimitedWrapsTheReadInTheTargetsTimeout(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	old := LimitedReadTimeout
	LimitedReadTimeout = 7 * time.Second
	defer func() { LimitedReadTimeout = old }()

	for name, tc := range map[string]struct {
		probeStatus int
		base64      bool
		want        string
	}{
		"timeout, plain":     {0, false, "&& exec timeout 8 head -c 101 "},
		"timeout, base64":    {0, true, "&& timeout 8 head -c 101 "},
		"no timeout, plain":  {127, false, "&& exec head -c 101 "},
		"no timeout, base64": {127, true, "&& head -c 101 "},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &probeRunner{status: tc.probeStatus, noBase64: !tc.base64}
			f, err := New(runner).OpenLimited(file, 100)
			require.NoError(t, err)
			got, err := io.ReadAll(f)
			require.NoError(t, err)
			assert.Equal(t, "data", string(got))
			read := runner.readCommand()
			assert.Contains(t, read, tc.want, "the wrap lasts one second longer than the deadline here")
			assert.Equal(t, tc.base64, strings.HasSuffix(read, "| base64"))
			assert.Equal(t, tc.probeStatus == 0, strings.Contains(read, "timeout"))
		})
	}
}

func TestOpenLimitedProbesForTimeoutOnlyOnADefiniteAnswer(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	runner := &probeRunner{probeErr: errors.New("transport down")}
	fs := New(runner)

	for range 2 {
		_, err := fs.OpenLimited(file, 100)
		require.NoError(t, err)
	}
	assert.Equal(t, 2, runner.probes, "a failed probe decides nothing and is asked again")

	runner.probeErr = nil
	for range 3 {
		_, err := fs.OpenLimited(file, 100)
		require.NoError(t, err)
	}
	assert.Equal(t, 3, runner.probes, "one more probe, then the answer is kept")
}

func TestOpenLimitedReadsEndedByTimeoutAreTimeouts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, []byte("data"), 0o644))
	runner := &probeRunner{readStatus: 124, noBase64: true}
	f, err := New(runner).OpenLimited(file, 100)
	require.NoError(t, err)
	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

var timeoutPrefix = regexp.MustCompile(`timeout \d+ `)

// probeRunner answers the probe for the target's timeout command with a fixed
// status and runs everything else, without the timeout, on this machine.
type probeRunner struct {
	shellRunner
	status     int
	probeErr   error
	probes     int
	readStatus int
	noBase64   bool
}

func (p *probeRunner) RunCommand(command string) (*shared.Command, error) {
	if command == "timeout 1 true" {
		p.probes++
		if p.probeErr != nil {
			return nil, p.probeErr
		}
		return &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ExitStatus: p.status}, nil
	}
	if p.noBase64 && command == "command -v base64" {
		return &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ExitStatus: 1}, nil
	}
	p.commands = append(p.commands, command)
	if p.readStatus != 0 && strings.Contains(command, "head -c") {
		return &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ExitStatus: p.readStatus}, nil
	}
	// this machine may lack timeout (macOS): run the read without it
	return p.shellRunner.RunCommand(timeoutPrefix.ReplaceAllString(command, ""))
}

func (p *probeRunner) readCommand() string {
	for _, c := range p.commands {
		if strings.Contains(c, "head -c") {
			return c
		}
	}
	return ""
}
