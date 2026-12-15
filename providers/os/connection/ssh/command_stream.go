// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"golang.org/x/crypto/ssh"
)

var _ shared.ConnectionWithCommandStream = (*Connection)(nil)

// maxStreamStderr bounds what a stream keeps of the command's standard error.
// It is only read to explain why the command ended.
const maxStreamStderr = 16 * 1024

// streamExitGrace is how long a read that hit the end of the command's output
// waits for the command to exit, so its standard error can explain the end.
const streamExitGrace = 2 * time.Second

// StreamCommand starts the command in its own SSH session and connects its
// standard input and output to the returned stream. It runs through the
// connection's sudo or doas settings, like RunCommand. The session ends when
// the stream is closed or the command exits.
func (c *Connection) StreamCommand(ctx context.Context, command string) (shared.CommandStream, error) {
	if c.Sudo != nil && c.Sudo.Active {
		command = shared.BuildSudoCommand(c.Sudo, command)
	}
	log.Debug().Str("command", command).Str("provider", "ssh").Msg("stream command")

	session, err := c.newSessionContext(ctx)
	if err != nil {
		return nil, err
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		c.closeSession(session)
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		c.closeSession(session)
		return nil, err
	}
	s := &commandStream{
		command: command,
		stdin:   stdin,
		stdout:  stdout,
		stderr:  &boundedBuffer{max: maxStreamStderr},
		done:    make(chan struct{}),
		close:   func() { c.closeSession(session) },
	}
	session.Stderr = s.stderr
	if err := session.Start(command); err != nil {
		c.closeSession(session)
		return nil, err
	}
	go func() {
		s.exitErr = session.Wait()
		close(s.done)
	}()
	return s, nil
}

// commandStream is one command running in an SSH session.
type commandStream struct {
	command string
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  *boundedBuffer
	// done is closed once the command has exited; exitErr is set before.
	done    chan struct{}
	exitErr error
	close   func()

	closeOnce sync.Once
}

func (s *commandStream) Read(p []byte) (int, error) {
	n, err := s.stdout.Read(p)
	if err == io.EOF {
		return n, s.endError()
	}
	return n, err
}

func (s *commandStream) Write(p []byte) (int, error) {
	n, err := s.stdin.Write(p)
	if err != nil {
		if endErr := s.endError(); endErr != io.EOF {
			return n, endErr
		}
	}
	return n, err
}

// endError explains the end of the command's output: io.EOF when it ended
// cleanly, else an error that carries what the command wrote to standard error.
func (s *commandStream) endError() error {
	select {
	case <-s.done:
	case <-time.After(streamExitGrace):
	}
	return streamEndError(s.command, s.exitStatus(), s.stderr.String())
}

// exitStatus is the command's exit status, or -1 while it runs or when the
// session ended without one.
func (s *commandStream) exitStatus() int {
	select {
	case <-s.done:
	default:
		return -1
	}
	if s.exitErr == nil {
		return 0
	}
	if e, ok := s.exitErr.(*ssh.ExitError); ok {
		return e.ExitStatus()
	}
	return -1
}

// streamEndError is io.EOF for a command that ended without complaint, and an
// error naming the command and its standard error otherwise.
func streamEndError(command string, exitStatus int, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" && exitStatus <= 0 {
		return io.EOF
	}
	if stderr == "" {
		return fmt.Errorf("%s exited with status %d", command, exitStatus)
	}
	return fmt.Errorf("%s: %s", command, stderr)
}

func (s *commandStream) Stderr() string {
	return s.stderr.String()
}

func (s *commandStream) Close() error {
	s.closeOnce.Do(func() {
		_ = s.stdin.Close()
		s.close()
	})
	return nil
}

// boundedBuffer keeps the first max bytes written to it. The SSH session
// writes to it while the stream reads it.
type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - len(b.buf); room > 0 {
		if len(p) > room {
			b.buf = append(b.buf, p[:room]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
