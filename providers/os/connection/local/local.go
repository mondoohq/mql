// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package local

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/diagnostics"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

type LocalConnection struct {
	plugin.Connection
	shell []string
	fs    afero.Fs
	Sudo  *inventory.Sudo
	asset *inventory.Asset

	// registryHandler lazily loads per-user registry hives (NTUSER.DAT) on
	// Windows so resources can read another user's HKCU without an active
	// session. Loaded hives are unloaded in Close().
	registryHandler     *registry.RegistryHandler
	registryHandlerLock sync.Mutex
}

// UserHiveRegistryHandler returns the connection-scoped RegistryHandler used to
// load and read per-user registry hives, creating it on first use. Hives loaded
// through it stay loaded for the lifetime of the connection (so repeated reads
// across many checks share a single `reg load`) and are unloaded in Close().
func (p *LocalConnection) UserHiveRegistryHandler() *registry.RegistryHandler {
	p.registryHandlerLock.Lock()
	defer p.registryHandlerLock.Unlock()
	if p.registryHandler == nil {
		p.registryHandler = registry.NewRegistryHandler()
	}
	return p.registryHandler
}

// Close unloads any per-user registry hives loaded during the scan. It satisfies
// the plugin.Closer interface and is invoked when the provider shuts down the
// connection.
func (p *LocalConnection) Close() {
	p.registryHandlerLock.Lock()
	defer p.registryHandlerLock.Unlock()
	if p.registryHandler != nil {
		if err := p.registryHandler.UnloadSubkeys(); err != nil {
			log.Debug().Err(err).Msg("could not unload user registry hives")
		}
		p.registryHandler = nil
	}
}

func NewConnection(id uint32, conf *inventory.Config, asset *inventory.Asset) *LocalConnection {
	// expect unix shell by default
	res := LocalConnection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
	}
	if conf != nil {
		res.Sudo = conf.Sudo
	}

	if runtime.GOOS == "windows" {
		// It does not make any sense to use cmd as default shell
		// shell = []string{"cmd", "/C"}
		res.shell = []string{"powershell", "-c"}
	} else {
		res.shell = []string{"sh", "-c"}
		err := res.resolveElevation(func(cmd string) (*shared.Command, error) {
			return (&CommandRunner{Shell: res.shell}).Exec(cmd, []string{})
		})
		if err != nil {
			log.Warn().Err(err).Msg("privilege elevation probe failed; commands fall back to sudo")
		}
	}

	return &res
}

// resolveElevation picks sudo or doas when elevation is requested without a
// configured executable. NewConnection cannot fail, so when neither is
// installed the error is logged and the executable stays empty, which
// BuildSudoCommand treats as sudo.
func (p *LocalConnection) resolveElevation(run func(string) (*shared.Command, error)) error {
	if p.Sudo == nil || !p.Sudo.Active {
		return nil
	}
	if err := shared.ResolveElevation(p.Sudo, run); err != nil {
		return err
	}
	log.Debug().Str("executable", p.Sudo.Executable).Msg("activated privilege elevation for local connection")
	return nil
}

func (p *LocalConnection) Name() string {
	return "local"
}

func (p *LocalConnection) Type() shared.ConnectionType {
	return shared.Type_Local
}

func (p *LocalConnection) Asset() *inventory.Asset {
	return p.asset
}

func (p *LocalConnection) UpdateAsset(asset *inventory.Asset) {
	p.asset = asset
}

func (p *LocalConnection) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_RunCommand
}

func (p *LocalConnection) RunCommand(command string) (*shared.Command, error) {
	return p.RunCommandContext(context.Background(), command)
}

func (p *LocalConnection) RunCommandContext(ctx context.Context, command string) (*shared.Command, error) {
	if p.Sudo != nil {
		command = shared.BuildSudoCommand(p.Sudo, command)
	}
	log.Debug().Msgf("local> run command %s", command)
	c := &CommandRunner{Shell: p.shell}
	args := []string{}

	res, err := c.ExecContext(ctx, command, args)
	if err == nil {
		decodeLegacyStderr(res, oemCodePage())
		powershell.DecodeStderr(res)
	}
	return res, err
}

// decodeLegacyStderr turns stderr that is not valid UTF-8 into UTF-8, from the
// system's OEM code page. PowerShell writes its error records (CLIXML) through
// a writer of its own in the console's code page, which powershell.UTF8Stream
// does not replace, and a command's console starts in the OEM code page.
// codePage is 0 where there is no such code page (outside Windows).
func decodeLegacyStderr(cmd *shared.Command, codePage int) {
	if cmd == nil || codePage == 0 {
		return
	}
	buf, ok := cmd.Stderr.(interface{ Bytes() []byte })
	if !ok || utf8.Valid(buf.Bytes()) {
		return
	}
	cmd.Stderr = bytes.NewBufferString(powershell.DecodeLegacyOutput(buf.Bytes(), codePage))
}

func (p *LocalConnection) FileSystem() afero.Fs {
	if p.fs != nil {
		return p.fs
	}

	if p.Sudo != nil && p.Sudo.Active {
		p.fs = cat.New(p)
	} else {
		p.fs = afero.NewOsFs()
	}

	return p.fs
}

func (p *LocalConnection) FileInfo(path string) (shared.FileInfoDetails, error) {
	fs := p.FileSystem()
	afs := &afero.Afero{Fs: fs}

	// Use Lstat as the primary call — for non-symlinks it returns the same
	// result as Stat with no extra cost. For symlinks we detect the type
	// here and call Stat once more to get the target's metadata.
	lstater, hasLstat := fs.(afero.Lstater)
	if hasLstat {
		linfo, _, err := lstater.LstatIfPossible(path)
		if err != nil {
			return shared.FileInfoDetails{}, err
		}

		if linfo.Mode()&os.ModeSymlink != 0 {
			stat, err := afs.Stat(path)
			if err != nil {
				if !os.IsNotExist(err) {
					return shared.FileInfoDetails{}, err
				}
				// Dangling symlink: target doesn't exist, use lstat info.
				uid, gid := p.fileowner(linfo)
				return shared.FileInfoDetails{
					Mode: shared.FileModeDetails{FileMode: linfo.Mode()},
					Size: linfo.Size(),
					Uid:  uid,
					Gid:  gid,
				}, nil
			}
			uid, gid := p.fileowner(stat)
			return shared.FileInfoDetails{
				Mode: shared.FileModeDetails{FileMode: stat.Mode() | os.ModeSymlink},
				Size: stat.Size(),
				Uid:  uid,
				Gid:  gid,
			}, nil
		}

		// Not a symlink — lstat result is the final answer.
		uid, gid := p.fileowner(linfo)
		return shared.FileInfoDetails{
			Mode: shared.FileModeDetails{FileMode: linfo.Mode()},
			Size: linfo.Size(),
			Uid:  uid,
			Gid:  gid,
		}, nil
	}

	// Fallback for filesystems without Lstat.
	stat, err := afs.Stat(path)
	if err != nil {
		return shared.FileInfoDetails{}, err
	}
	uid, gid := p.fileowner(stat)
	return shared.FileInfoDetails{
		Mode: shared.FileModeDetails{FileMode: stat.Mode()},
		Size: stat.Size(),
		Uid:  uid,
		Gid:  gid,
	}, nil
}

type CommandRunner struct {
	shared.Command
	cmdExecutor *exec.Cmd
	Shell       []string
}

func (c *CommandRunner) Exec(usercmd string, args []string) (*shared.Command, error) {
	return c.ExecContext(context.Background(), usercmd, args)
}

func (c *CommandRunner) ExecContext(parent context.Context, usercmd string, args []string) (*shared.Command, error) {
	ctx, cancel, err := shared.CommandContext(parent)
	if err != nil {
		return nil, err
	}
	defer cancel()
	c.Stats.Start = time.Now()

	var cmd string
	cmdArgs := []string{}

	// When the default shell is PowerShell and the command is already a
	// self-contained PowerShell invocation (as produced by powershell.Encode /
	// powershell.Wrap), run it directly. Otherwise it would be nested inside a
	// second `powershell -c "..."`, spawning a redundant powershell.exe that
	// endpoint protection flags as an encoded-command / LOLBIN-chain attack.
	if argv, ok := unnestPowershell(c.Shell, usercmd); ok {
		cmd = argv[0]
		cmdArgs = append(cmdArgs, argv[1:]...)
	} else if len(c.Shell) > 0 {
		shellCommand, shellArgs := c.Shell[0], c.Shell[1:]
		cmd = shellCommand
		cmdArgs = append(cmdArgs, shellArgs...)
		if isPowershell(shellCommand) {
			cmdArgs = append(cmdArgs, powershell.UTF8Stream+usercmd)
		} else {
			cmdArgs = append(cmdArgs, usercmd)
		}
	} else {
		cmd = usercmd
	}
	cmdArgs = append(cmdArgs, args...)

	// this only stores the user command, not the shell
	c.Command.Command = usercmd + " " + strings.Join(args, " ")
	// Started before the process, so goroutines os/exec starts for it carry
	// the command's profile label too.
	finished := startCommand(cmd, usercmd)
	c.cmdExecutor = exec.CommandContext(ctx, cmd, cmdArgs...)
	c.cmdExecutor.Env = commandEnv(os.Environ())
	// A command's descendants may keep inherited output pipes open after its
	// main process exits. Bound that drain as well as the process itself.
	c.cmdExecutor.WaitDelay = time.Second
	process, err := newCommandProcess(c.cmdExecutor)
	if err != nil {
		finished(time.Since(c.Stats.Start), err)
		return nil, err
	}
	defer process.close()

	output, err := shared.NewCommandOutput(cancel)
	if err != nil {
		finished(time.Since(c.Stats.Start), err)
		return nil, err
	}
	c.Stdout = output.Stdout
	c.Stderr = output.Stderr

	c.cmdExecutor.Stdout = c.Stdout
	c.cmdExecutor.Stderr = c.Stderr

	err = c.cmdExecutor.Start()
	if err == nil {
		if err = process.started(); err != nil {
			_ = c.cmdExecutor.Process.Kill()
			_ = c.cmdExecutor.Wait()
		} else {
			err = c.cmdExecutor.Wait()
		}
	}
	c.Stats.Duration = time.Since(c.Stats.Start)
	finished(c.Stats.Duration, err)

	if err := output.Error(); err != nil {
		return &c.Command, err
	}
	if ctx.Err() != nil {
		return &c.Command, ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return &c.Command, err
	}

	// command completed successfully, great :-)
	if err == nil {
		return &c.Command, nil
	}

	// if the program failed, we do not return err but its exit code
	if exiterr, ok := err.(*exec.ExitError); ok {
		if status, ok := exiterr.Sys().(syscall.WaitStatus); ok {
			c.ExitStatus = status.ExitStatus()
		}
		return &c.Command, nil
	}

	// all other errors are real errors and not expected
	return &c.Command, err
}

// startCommand begins counting a command for diagnostics, as
// command/<name> (see commandName), and returns the function to call when it
// has finished. That function also logs the command's duration and outcome at
// debug level, next to the "run command" line logged when it started. While
// diagnostics are on and the provider is profiling, the goroutine is labeled
// with the command until then, so profile samples taken while the provider
// waits for it name it.
//
// With diagnostics off and debug logging off it does nothing, not even
// naming the command.
func startCommand(program, usercmd string) func(d time.Duration, err error) {
	debug := zerolog.GlobalLevel() <= zerolog.DebugLevel && log.Logger.GetLevel() <= zerolog.DebugLevel
	if !debug && !diagnostics.Enabled() {
		return func(time.Duration, error) {}
	}
	name := commandName(program, usercmd)
	done := diagnostics.Time("command/" + name)
	return func(d time.Duration, err error) {
		done(err)
		if !debug {
			return
		}
		var exitCode int
		if exiterr, ok := err.(*exec.ExitError); ok {
			exitCode = exiterr.ExitCode()
		}
		log.Debug().
			Str("command", name).
			Dur("duration", d).
			Int("exit_code", exitCode).
			Err(err).
			Msg("local> command finished")
	}
}

// pluginHandshakeEnv names the variables the mql host sets on a provider
// process to run the go-plugin handshake (hashicorp/go-plugin client.go and
// constants.go, plus the magic cookie key from plugin.Handshake). They describe
// the provider process, not the scanned system, and PLUGIN_CLIENT_CERT holds
// the certificate the host presents to this provider.
var pluginHandshakeEnv = map[string]struct{}{
	plugin.Handshake.MagicCookieKey: {},
	"PLUGIN_CLIENT_CERT":            {},
	"PLUGIN_MIN_PORT":               {},
	"PLUGIN_MAX_PORT":               {},
	"PLUGIN_PROTOCOL_VERSIONS":      {},
	"PLUGIN_MULTIPLEX_GRPC":         {},
	"PLUGIN_UNIX_SOCKET_DIR":        {},
	"PLUGIN_UNIX_SOCKET_GROUP":      {},
}

// commandEnv returns the environment for a command run on the local system:
// the provider's own environment without the go-plugin handshake variables, so
// commands (and os.env) see what the user who started the scan has.
func commandEnv(environ []string) []string {
	res := make([]string, 0, len(environ))
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		if _, ok := pluginHandshakeEnv[key]; ok {
			continue
		}
		res = append(res, kv)
	}
	return res
}

// unnestPowershell returns the argv to run usercmd directly, without wrapping
// it in the shell, when both the shell and the command are PowerShell. This
// avoids spawning powershell.exe inside powershell.exe. It only fires for the
// PowerShell shell (Windows local default) so unix `sh -c` behavior and plain
// commands (e.g. `hostname`) are untouched.
//
// The script then writes its output as UTF-8 (powershell.WithUTF8Stream), as
// commands run through the shell do.
func unnestPowershell(shell []string, usercmd string) ([]string, bool) {
	if len(shell) == 0 || !isPowershell(shell[0]) {
		return nil, false
	}
	if utf8cmd, ok := powershell.WithUTF8Stream(usercmd); ok {
		usercmd = utf8cmd
	} else if utf8cmd, ok := powershell.WithUTF8Output(usercmd); ok {
		// The script is too long for UTF8Stream but not for the shorter
		// UTF8Output, which changes the code page of this command's own
		// console only.
		usercmd = utf8cmd
	}
	return powershell.SplitInvocation(usercmd)
}

func isPowershell(shell string) bool {
	switch strings.ToLower(shell) {
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	default:
		return false
	}
}
