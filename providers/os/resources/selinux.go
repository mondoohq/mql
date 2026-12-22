// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type mqlSelinuxInternal struct {
	configParsed    bool
	cfgMode         string
	cfgType         string
	getenforced     bool
	getenforceMode  string
	getenforceAvail bool
	lock            sync.Mutex

	kernelOnce sync.Once
	kernelOn   bool
	kernelErr  error
}

func (s *mqlSelinux) id() (string, error) {
	return "selinux", nil
}

func (s *mqlSelinuxBoolean) id() (string, error) {
	return "selinux.boolean:" + s.Name.Data, nil
}

// id keys a module on its name and priority: semodule --list-modules=full
// lists a module once per priority it is installed at (400 sweeppol and
// 300 sweeppol), and only the highest is active. A module listed without a
// priority keeps the bare name, which no listed priority can collide with.
func (s *mqlSelinuxModule) id() (string, error) {
	if !s.Priority.IsSet() || s.Priority.IsNull() {
		return "selinux.module:" + s.Name.Data, nil
	}
	return fmt.Sprintf("selinux.module:%s:%d", s.Name.Data, s.Priority.Data), nil
}

// getenforceCmd runs getenforce from /usr/sbin, where libselinux installs it
// on every distribution, before searching PATH. A non-root PATH on Debian has
// no sbin directory, and getenforce needs no privileges.
const getenforceCmd = "/usr/sbin/getenforce 2>/dev/null || getenforce"

// selinuxfsPath is where the kernel exposes SELinux while it is enabled.
const selinuxfsPath = "/sys/fs/selinux"

// fetchGetenforce runs getenforce once and caches the result.
// Uses double-checked locking (same pattern as apparmor.fetchStatus):
// the first unlocked check is the fast path for already-cached results,
// the second check inside the lock guards against concurrent first calls.
func (s *mqlSelinux) fetchGetenforce() (available bool, mode string, err error) {
	if s.getenforced {
		return s.getenforceAvail, s.getenforceMode, nil
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.getenforced {
		return s.getenforceAvail, s.getenforceMode, nil
	}

	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		s.getenforced = true
		return false, "", nil
	}

	o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(getenforceCmd),
	})
	if err != nil {
		s.getenforced = true
		return false, "", err
	}
	cmd := o.(*mqlCommand)
	run, cmdErr := commandResult(cmd)
	if cmdErr != nil || run.exitcode != 0 {
		// Either getenforce is absent or the command never ran. Both mean we
		// have no runtime mode to report, so fall through to the
		// /etc/selinux/config read rather than claiming one we never measured.
		s.getenforced = true
		s.getenforceAvail = false
		return false, "", nil
	}

	s.getenforceAvail = true
	s.getenforceMode = strings.ToLower(strings.TrimSpace(run.stdout))
	s.getenforced = true
	return s.getenforceAvail, s.getenforceMode, nil
}

func (s *mqlSelinux) installed() (bool, error) {
	// Try command-based detection first (gives us runtime mode too)
	avail, _, err := s.fetchGetenforce()
	if err != nil {
		return false, err
	}
	if avail {
		return true, nil
	}
	// Fall back to checking /etc/selinux/config for disk scan scenarios
	// where command execution is not available
	if err := s.parseConfig(); err != nil {
		return false, err
	}
	return s.cfgMode != "", nil
}

func (s *mqlSelinux) mode() (string, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		// A disk or image scan has no running kernel, so the configured
		// mode is the only answer.
		if err := s.parseConfig(); err != nil {
			return "", err
		}
		return s.cfgMode, nil
	}

	avail, mode, err := s.fetchGetenforce()
	if err != nil {
		return "", err
	}
	if avail {
		return mode, nil
	}

	// Without getenforce, the kernel's selinuxfs answers. The configured mode
	// does not: SELINUX=permissive in /etc/selinux/config on a host booted
	// with SELinux disabled is not what the kernel enforces.
	fs := conn.FileSystem()
	present, err := afero.DirExists(fs, selinuxfsPath)
	if err != nil {
		return "", err
	}
	var enforce []byte
	if present {
		enforce, err = afero.ReadFile(fs, selinuxfsPath+"/enforce")
		if err != nil {
			return "", fmt.Errorf("could not read SELinux mode from %s/enforce: %w", selinuxfsPath, err)
		}
	}
	return selinuxRuntimeMode(present, enforce)
}

// selinuxRuntimeMode reports the mode a live kernel enforces from selinuxfs:
// its enforce file holds "1" for enforcing and "0" for permissive, and the
// file system is not there while SELinux is disabled. That includes a host
// without SELinux at all, which getenforce also reports as disabled: an empty
// mode there would pass a `mode != "disabled"` check on a kernel that
// enforces nothing. `installed` is what tells the two hosts apart.
func selinuxRuntimeMode(selinuxfsPresent bool, enforce []byte) (string, error) {
	if !selinuxfsPresent {
		return "disabled", nil
	}
	switch strings.TrimSpace(string(enforce)) {
	case "1":
		return "enforcing", nil
	case "0":
		return "permissive", nil
	}
	return "", fmt.Errorf("unexpected SELinux enforce value %q", strings.TrimSpace(string(enforce)))
}

// parseConfig reads /etc/selinux/config and extracts SELINUX= and SELINUXTYPE= values.
// Uses double-checked locking (same pattern as fetchGetenforce above).
func (s *mqlSelinux) parseConfig() error {
	if s.configParsed {
		return nil
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.configParsed {
		return nil
	}

	fileRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData("/etc/selinux/config"),
	})
	if err != nil {
		s.configParsed = true
		return err
	}
	f := fileRes.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil || !exists.Data {
		s.configParsed = true
		return nil
	}

	content := f.GetContent()
	if content.Error != nil {
		s.configParsed = true
		return content.Error
	}

	mode, policyType := ParseSelinuxConfig(content.Data)
	s.cfgMode = mode
	s.cfgType = policyType
	s.configParsed = true
	return nil
}

// ParseSelinuxConfig extracts SELINUX and SELINUXTYPE from /etc/selinux/config content.
func ParseSelinuxConfig(content string) (mode string, policyType string) {
	for raw := range strings.Lines(content) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		switch key {
		case "SELINUX":
			mode = value
		case "SELINUXTYPE":
			policyType = value
		}
	}
	return mode, policyType
}

func (s *mqlSelinux) configMode() (string, error) {
	if err := s.parseConfig(); err != nil {
		return "", err
	}
	return s.cfgMode, nil
}

func (s *mqlSelinux) policyType() (string, error) {
	if err := s.parseConfig(); err != nil {
		return "", err
	}
	return s.cfgType, nil
}

// SELinuxBool represents a parsed getsebool entry.
type SELinuxBool struct {
	Name  string
	Value bool
}

// ParseGetsebool parses the output of "getsebool -a" (format: "name --> on/off").
func ParseGetsebool(output string) []SELinuxBool {
	var bools []SELinuxBool
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Format: "name --> on" or "name --> off"
		parts := strings.SplitN(line, "-->", 2)
		if len(parts) != 2 {
			continue
		}

		name := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		bools = append(bools, SELinuxBool{
			Name:  name,
			Value: val == "on",
		})
	}
	return bools
}

func (s *mqlSelinux) booleans() ([]any, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		// Nothing was read. An empty list would be worse than no list at all:
		// `booleans.none(...)` and `booleans.all(...)` are vacuously true over
		// an empty list, so an unreadable host would pass every assertion. A
		// null list fails them instead.
		s.Booleans.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	// read records whether a source answered at all, which is not the same as
	// whether it answered with entries.
	read := false
	var parsed []SELinuxBool
	if conn.Capabilities().Has(shared.Capability_RunCommand) {
		o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData("getsebool -a"),
		})
		if err == nil {
			cmd := o.(*mqlCommand)
			// exitcode reads as 0 on a command that never ran, so an errored
			// result must not be parsed as an empty boolean list -- that would
			// also skip the /sys/fs/selinux fallback below.
			if run, cmdErr := commandResult(cmd); cmdErr == nil && run.exitcode == 0 {
				parsed = ParseGetsebool(run.stdout)
				read = true
			}
		}
	}

	// Fall back to /sys/fs/selinux/booleans/ directory (each file contains
	// "1" or "0" for the boolean's current value)
	if len(parsed) == 0 {
		if fsBools, fsRead := readSelinuxBooleansFromFS(conn.FileSystem()); fsRead {
			parsed = fsBools
			read = true
		}
	}

	if !read {
		// Neither getsebool nor selinuxfs answered, so the boolean set is
		// unknown rather than empty.
		s.Booleans.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res := make([]any, 0, len(parsed))
	for _, b := range parsed {
		r, err := CreateResource(s.MqlRuntime, "selinux.boolean", map[string]*llx.RawData{
			"name":  llx.StringData(b.Name),
			"value": llx.BoolData(b.Value),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// readSelinuxBooleansFromFS reads boolean values from /sys/fs/selinux/booleans/.
// Each file in that directory contains "1" (on) or "0" (off).
//
// The second return value reports whether the directory could be read at all.
// It separates "selinuxfs is not mounted, so we know nothing" from "selinuxfs
// is mounted and exposes no booleans", which the slice alone cannot express.
func readSelinuxBooleansFromFS(fs afero.Fs) ([]SELinuxBool, bool) {
	const dir = "/sys/fs/selinux/booleans"
	entries, err := afero.ReadDir(fs, dir)
	if err != nil {
		return nil, false
	}
	var bools []SELinuxBool
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := afero.ReadFile(fs, filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		bools = append(bools, SELinuxBool{
			Name:  entry.Name(),
			Value: selinuxBooleanFileValue(data),
		})
	}
	return bools, true
}

// selinuxBooleanFileValue reads a /sys/fs/selinux/booleans/<name> file, which
// holds the current and the pending value ("1 1", "0 0", or "0 1" while a
// change is pending). The first is what the kernel enforces.
func selinuxBooleanFileValue(data []byte) bool {
	current, _, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	return current == "1"
}

// SELinuxModule represents a parsed semodule entry.
type SELinuxModule struct {
	Name   string
	Status string
	// Priority is nil when the listing does not show it (semodule -l).
	Priority *int
}

// semoduleListCmd lists every module with its priority and whether it is
// disabled. semodule -l omits disabled modules and priorities since
// policycoreutils 2.4 (RHEL 7 prints the module version instead), so it is
// only the fallback for a semodule that predates --list-modules=full.
// That one, which RHEL 6 ships, rejects the option with its usage text on
// stdout, so the output of the first command only counts when it succeeded.
const (
	semoduleListCmd       = "semodule --list-modules=full"
	semoduleLegacyListCmd = "semodule -l"
)

// ParseSemodule parses semodule module listings:
//
//	400 sweeppol          pp
//	100 zosremote         pp  disabled
//
// from `semodule --list-modules=full` (priority, name, language, and
// "disabled" for a disabled module), and from `semodule -l` either the bare
// name, or the name and version followed by "Disabled" on older releases.
func ParseSemodule(output string) []SELinuxModule {
	var modules []SELinuxModule
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}

		var m SELinuxModule
		rest := fields[1:]
		if priority, err := strconv.Atoi(fields[0]); err == nil && len(fields) >= 2 {
			m.Priority = &priority
			m.Name = fields[1]
			rest = fields[2:]
		} else {
			m.Name = fields[0]
		}

		m.Status = "enabled"
		for _, f := range rest {
			if strings.EqualFold(f, "disabled") {
				m.Status = "disabled"
			}
		}
		modules = append(modules, m)
	}
	return modules
}

func (s *mqlSelinux) modules() ([]any, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		// Without command execution the module list was never read. An empty
		// list is vacuously true for `modules.none(...)` and `modules.all(...)`,
		// so report nothing rather than a measurement we never made.
		s.Modules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	var run commandRun
	for _, command := range []string{semoduleListCmd, semoduleLegacyListCmd} {
		o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(command),
		})
		if err != nil {
			return nil, err
		}
		run, err = commandResult(o.(*mqlCommand))
		if err != nil {
			return nil, err
		}
		// A refusal is about the module store, not the option, so the older
		// listing would be refused too.
		if run.exitcode == 0 || commandRefused(run.stderr) {
			break
		}
	}
	if run.exitcode != 0 {
		if plugin.StructuredErrors() && commandRefused(run.stderr) {
			return nil, llx.Forbidden(fmt.Errorf("semodule could not read the SELinux module store (you must be root): %s", strings.TrimSpace(run.stderr)))
		}
		// semodule is absent or refused to answer, so the loaded modules are
		// unknown. Only an exit code of 0 licenses an empty list.
		s.Modules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	parsed := ParseSemodule(run.stdout)
	res := make([]any, 0, len(parsed))
	for _, m := range parsed {
		r, err := CreateResource(s.MqlRuntime, "selinux.module", map[string]*llx.RawData{
			"name":     llx.StringData(m.Name),
			"status":   llx.StringData(m.Status),
			"priority": llx.IntDataPtr(m.Priority),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// selinuxContext is an SELinux security context split into its parts.
type selinuxContext struct {
	Label string
	User  string
	Role  string
	Type  string
	// Level is empty when the policy has no MLS or MCS levels.
	Level string
}

// parseSelinuxContext splits a security context as the kernel reports it in
// /proc/<pid>/attr/current: `user:role:type[:level]`, terminated by a NUL
// byte. The level may itself hold colons (s0-s0:c0.c1023), so only the first
// three separate fields.
func parseSelinuxContext(raw string) (selinuxContext, error) {
	label := strings.TrimSpace(strings.TrimRight(raw, "\x00\n"))
	parts := strings.SplitN(label, ":", 4)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return selinuxContext{}, fmt.Errorf("unexpected SELinux context %q", label)
	}
	c := selinuxContext{Label: label, User: parts[0], Role: parts[1], Type: parts[2]}
	if len(parts) == 4 {
		c.Level = parts[3]
	}
	return c, nil
}

func (c *mqlSelinuxContext) id() (string, error) {
	return "selinux.context:" + c.Label.Data, nil
}

// newSelinuxContext creates the selinux.context resource for a parsed
// context. Contexts with the same label are the same resource.
func newSelinuxContext(runtime *plugin.Runtime, c selinuxContext) (*mqlSelinuxContext, error) {
	level := llx.StringData(c.Level)
	if c.Level == "" {
		level = llx.NilData
	}
	res, err := CreateResource(runtime, "selinux.context", map[string]*llx.RawData{
		"label": llx.StringData(c.Label),
		"user":  llx.StringData(c.User),
		"role":  llx.StringData(c.Role),
		"type":  llx.StringData(c.Type),
		"level": level,
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSelinuxContext), nil
}

// kernelEnabled reports whether SELinux is enabled in the running kernel,
// which mounts selinuxfs while it is. Read once per scan.
func (s *mqlSelinux) kernelEnabled() (bool, error) {
	s.kernelOnce.Do(func() {
		conn, ok := s.MqlRuntime.Connection.(shared.Connection)
		if !ok {
			return
		}
		s.kernelOn, s.kernelErr = afero.Exists(conn.FileSystem(), selinuxfsPath+"/enforce")
	})
	return s.kernelOn, s.kernelErr
}
