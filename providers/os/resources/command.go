// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

type mqlCommandInternal struct {
	lock             sync.Mutex
	commandIsRunning bool
	// exitLock is held by waitExitcode
	exitLock sync.Mutex
}

// waitExitcode returns the exit code, waiting for a caller that is already
// running the command through waitExitcode. Fields are computed concurrently,
// and a plain GetExitcode answers the second caller with plugin.NotReady.
func (c *mqlCommand) waitExitcode() *plugin.TValue[int64] {
	c.exitLock.Lock()
	defer c.exitLock.Unlock()
	return c.GetExitcode()
}

func (c *mqlCommand) id() (string, error) {
	return c.Command.Data, c.Command.Error
}

func (c *mqlCommand) execute(cmd string) error {
	c.lock.Lock()
	if c.commandIsRunning {
		c.lock.Unlock()
		return plugin.NotReady
	}
	c.commandIsRunning = true
	c.lock.Unlock()

	x, err := c.MqlRuntime.Connection.(shared.Connection).RunCommand(cmd)
	if err != nil {
		c.Exitcode = plugin.TValue[int64]{Error: err, State: plugin.StateIsSet}
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
		c.Stderr = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
		return err
	}

	c.Exitcode = plugin.TValue[int64]{Data: int64(x.ExitStatus), State: plugin.StateIsSet}

	decode := c.outputDecoder()
	if stdout, err := io.ReadAll(x.Stdout); err != nil {
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		c.Stdout = plugin.TValue[string]{Data: decode(stdout), State: plugin.StateIsSet}
	}

	if stderr, err := io.ReadAll(x.Stderr); err != nil {
		c.Stderr = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		c.Stderr = plugin.TValue[string]{Data: decode(stderr), State: plugin.StateIsSet}
	}

	c.lock.Lock()
	c.commandIsRunning = false
	c.lock.Unlock()

	return nil
}

// outputDecoder returns the function that turns this command's output into
// text. On Windows, console tools such as net, sc, ipconfig, w32tm and auditpol
// write in the system's OEM code page (850 on a French or German system, 932 on
// a Japanese one) rather than UTF-8, so output that is not valid UTF-8 is
// decoded from that code page. Everywhere else the bytes are taken as they are.
func (c *mqlCommand) outputDecoder() func(out []byte) string {
	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	isWindows := ok && conn.Asset() != nil && conn.Asset().Platform != nil && conn.Asset().Platform.IsFamily("windows")
	// The wrapper holds no state: oemCodePage reads the code page through a
	// powershell resource, which the runtime caches once per connection.
	ps := &mqlPowershell{MqlRuntime: c.MqlRuntime}
	return func(out []byte) string {
		return decodeCommandOutput(out, isWindows, ps.oemCodePage)
	}
}

func decodeCommandOutput(out []byte, isWindows bool, oemCodePage func() int) string {
	if !isWindows || utf8.Valid(out) {
		return string(out)
	}
	return powershell.DecodeLegacyOutput(out, oemCodePage())
}

func (c *mqlCommand) stdout(cmd string) (string, error) {
	// note: we ignore the return value because everything is set in execute
	return "", c.execute(cmd)
}

func (c *mqlCommand) stderr(cmd string) (string, error) {
	// note: we ignore the return value because everything is set in execute
	return "", c.execute(cmd)
}

func (c *mqlCommand) exitcode(cmd string) (int64, error) {
	// note: we ignore the return value because everything is set in execute
	return 0, c.execute(cmd)
}

// commandRun is the settled result of a `command` resource: the exit code and
// both output streams, read only once every underlying TValue is known to be
// error free.
type commandRun struct {
	exitcode int64
	stdout   string
	stderr   string
}

// commandResult reads an already-created `command` resource and reports an
// error whenever the command could not run at all.
//
// This check is not optional. A connection without command execution answers
// every field of the resource with an error and leaves Data at its zero value,
// so `exitcode` reads as 0 and stdout reads as "". Code that trusts Data
// without consulting Error therefore sees a command that succeeded and printed
// nothing, and goes on to report the parse of an empty string as a measured
// fact. On a container image scan that is how `macos.filevault.enabled` came
// back as a confident `false`.
//
// A non-zero exit code is deliberately not an error here: callers that branch
// on a specific code (lvm's 127 for "not installed", softwareupdate's exit 1
// for "no updates available") need to see it. Callers that only want stdout
// from a command that must succeed should use commandOutput instead.
func commandResult(cmd *mqlCommand) (commandRun, error) {
	// Two resources can share one command: wait for the one that runs it
	// instead of failing with plugin.NotReady.
	exit := cmd.waitExitcode()
	if exit.Error != nil {
		return commandRun{}, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return commandRun{}, stdout.Error
	}
	// Copy exitcode and stdout before reading stderr: on a resource created with
	// only some of its fields, reading stderr runs the command and replaces the
	// others in place, and Go does not order a field read against a call in one
	// composite literal.
	run := commandRun{exitcode: exit.Data, stdout: stdout.Data}
	// A stderr error is not returned. On a resource created with only exitcode
	// and stdout, reading stderr runs the command, which fails on a connection
	// that cannot run it; the exitcode and stdout already read are still the
	// measured result.
	run.stderr = cmd.GetStderr().Data
	return run, nil
}

// commandOutput returns the stdout of an already-created `command` resource,
// or an error if the command could not run or exited non-zero. `what` names
// the command in the error message.
func commandOutput(cmd *mqlCommand, what string) (string, error) {
	run, err := commandResult(cmd)
	if err != nil {
		return "", err
	}
	if run.exitcode != 0 {
		// Some tools print their diagnostic on stdout and leave stderr empty.
		msg := strings.TrimSpace(run.stderr)
		if msg == "" {
			msg = strings.TrimSpace(run.stdout)
		}
		return "", errors.New(what + " failed: " + msg)
	}
	return run.stdout, nil
}

// commandRefused reports whether a command's output names a refused open, the
// way a tool run without root says it could not read what it was asked for.
// It matches only EACCES's "permission denied". Other wordings ("Operation not
// permitted", "Access denied") also appear for failures that are not a missing
// grant, so they stay unclassified until a caller knows its tool's meaning.
func commandRefused(output string) bool {
	return strings.Contains(strings.ToLower(output), "permission denied")
}
