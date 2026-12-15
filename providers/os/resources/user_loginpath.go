// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// loginPathCmd prints the PATH of the user's login shell. `su -l` starts the
// user's own shell as a login shell, so /etc/profile, /etc/profile.d and the
// user's dot files run first. printenv is a program, not shell syntax, so it
// works whatever the shell is. The login shell runs detached from any
// terminal (setsid), so a profile cannot inject input into the scanner's
// terminal, with stdin closed so that su fails instead of waiting for a
// password, and under timeout so a profile that hangs cannot stall the scan.
// timeout makes itself a process group leader and runs setsid as its child,
// so setsid starts the new session in place instead of forking away.
func loginPathCmd(name string) string {
	return `T=; command -v timeout >/dev/null 2>&1 && T="timeout 30"; ` +
		`S=; command -v setsid >/dev/null 2>&1 && S=setsid; ` +
		`$T $S su -l ` + shared.ShellEscape(name) + ` -c 'printenv PATH' </dev/null`
}

// parseLoginPath reads the output of loginPathCmd. Dot files may print text
// of their own before it, so the PATH is the last line. Empty entries, from
// `::` or a leading or trailing `:`, are kept: the shell searches the current
// directory for them.
func parseLoginPath(stdout string) []string {
	lines := strings.Split(strings.TrimRight(stdout, "\r\n"), "\n")
	last := strings.TrimRight(lines[len(lines)-1], "\r")
	if last == "" {
		return []string{}
	}
	return strings.Split(last, ":")
}

// loginPathRefused tells whether su refused to switch users because the
// scan could not authenticate, which happens when it does not run as root.
func loginPathRefused(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "authentication failure") ||
		strings.Contains(s, "must be run from a terminal")
}

func (u *mqlUser) loginPath() ([]any, error) {
	conn := u.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().GetPlatform()
	if pf == nil || !pf.IsFamily("unix") || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		u.LoginPath.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// Only root's login PATH is read. Starting another user's login shell
	// runs dot files that user controls inside the scan, as root.
	if u.Uid.Data != 0 {
		u.LoginPath.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// An account without a login shell has no login PATH: su would fail
	// with "This account is currently not available".
	if hasShell := u.GetHasLoginShell(); hasShell.Error == nil && !hasShell.IsNull() && !hasShell.Data {
		u.LoginPath.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	raw, err := CreateResource(u.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(loginPathCmd(u.Name.Data)),
	})
	if err != nil {
		return nil, err
	}
	cmd := raw.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return nil, stdout.Error
	}
	stderr := strings.TrimSpace(cmd.GetStderr().Data)
	switch {
	case exit.Data == 0:
		return llx.TArr2Raw(parseLoginPath(stdout.Data)), nil
	case exit.Data == 1 && stderr == "":
		// printenv exits 1 without a word when PATH is not set
		return []any{}, nil
	case loginPathRefused(stderr):
		return nil, llx.Forbidden(fmt.Errorf("cannot read the login PATH of %s: su needs root: %s", u.Name.Data, stderr))
	case exit.Data == 124:
		return nil, llx.Unavailable(fmt.Errorf("cannot read the login PATH of %s: the login shell did not finish within 30 seconds", u.Name.Data))
	}
	if stderr == "" {
		stderr = fmt.Sprintf("exit code %d", exit.Data)
	}
	return nil, errors.New("cannot read the login PATH of " + u.Name.Data + ": " + stderr)
}
