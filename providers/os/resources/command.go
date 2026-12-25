// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io"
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

	if stdout, err := io.ReadAll(x.Stdout); err != nil {
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		c.Stdout = plugin.TValue[string]{Data: c.decodeOutput(stdout), State: plugin.StateIsSet}
	}

	if stderr, err := io.ReadAll(x.Stderr); err != nil {
		c.Stderr = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		c.Stderr = plugin.TValue[string]{Data: c.decodeOutput(stderr), State: plugin.StateIsSet}
	}

	c.lock.Lock()
	c.commandIsRunning = false
	c.lock.Unlock()

	return nil
}

// decodeOutput turns a command's output into text. On Windows, console tools
// such as net, sc, ipconfig, w32tm and auditpol write in the system's OEM code
// page (850 on a French or German system, 932 on a Japanese one) rather than
// UTF-8, so output that is not valid UTF-8 is decoded from that code page.
// Everywhere else the bytes are taken as they are.
func (c *mqlCommand) decodeOutput(out []byte) string {
	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	isWindows := ok && conn.Asset() != nil && conn.Asset().Platform != nil && conn.Asset().Platform.IsFamily("windows")
	// The OEM code page lookup is the powershell resource's, cached once per
	// connection.
	// The wrapper holds no state: oemCodePage reads the code page through a
	// powershell resource, which the runtime caches once per connection.
	ps := &mqlPowershell{MqlRuntime: c.MqlRuntime}
	return decodeCommandOutput(out, isWindows, ps.oemCodePage)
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
