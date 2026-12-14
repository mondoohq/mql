// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"maps"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/kernel"
	"go.mondoo.com/mql/types"
)

// kernelSysctls is the live and configured state of every kernel parameter,
// read once per query by loadSysctls and shared by kernel.sysctls and every
// kernel.parameter.
type kernelSysctls struct {
	// live maps parameter names to their running values, whitespace
	// normalized like configured values.
	live map[string]string
	// observable is false when no running kernel could be read, such as on
	// an image scan. live is empty then, and every parameter's `active` is
	// null rather than false.
	observable bool
	// denied holds the parameters the running kernel has but the scan was
	// not permitted to read.
	denied map[string]bool
	// deniedCommands holds the AIX tunable commands (vmo, ioo, schedo,
	// raso) the scan was not permitted to run. Their tunables are unknown.
	deniedCommands map[string]bool
	config         *kernel.SysctlConfig
	// exists reports whether the running kernel has a parameter that is
	// neither live nor denied, such as one sysctl could not read for
	// another reason.
	exists func(name string) bool
}

type mqlKernelParameterSettingInternal struct {
	path string
}

func (k *mqlKernel) loadSysctls() (*kernelSysctls, error) {
	k.sysctlOnce.Do(func() {
		conn := k.MqlRuntime.Connection.(shared.Connection)

		live, denied, deniedCommands, observable, err := readLiveSysctls(conn)
		if err != nil {
			k.sysctlErr = err
			return
		}
		config, err := readSysctlConfig(k.MqlRuntime, conn, sysctlKernelRelease(conn, live, observable))
		if err != nil {
			k.sysctlErr = err
			return
		}
		k.sysctlState = &kernelSysctls{
			live:           live,
			denied:         denied,
			deniedCommands: deniedCommands,
			observable:     observable,
			config:         config,
			exists:         procSysExists(conn),
		}
	})
	return k.sysctlState, k.sysctlErr
}

// readLiveSysctls reads the running kernel's parameters, and reports whether
// there was a running kernel to read.
//
// There is none when the connection can't run commands and the target has
// no /proc/sys: an image or a mounted filesystem. That is decided before
// reading, so a read that is attempted and fails is returned as an error
// rather than reported as "no kernel". A running Linux, macOS or BSD kernel
// exposes hundreds of parameters, so an empty result also means nothing was
// read: on Linux the /proc/sys walk skips entries it can't read rather than
// failing. Those it was not permitted to read are returned as denied, and
// on AIX the tunable commands it was not permitted to run as denied
// commands.
func readLiveSysctls(conn shared.Connection) (map[string]string, map[string]bool, map[string]bool, bool, error) {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		if _, err := conn.FileSystem().Stat("/proc/sys"); err != nil {
			return map[string]string{}, nil, nil, false, nil
		}
	}

	mm, err := kernel.ResolveManager(conn)
	if err != nil {
		return nil, nil, nil, false, err
	}

	var params map[string]string
	var deniedNames, deniedCmds []string
	switch m := mm.(type) {
	case *kernel.LinuxKernelManager:
		params, deniedNames, err = m.ParametersWithDenied()
	case *kernel.AixKernelManager:
		params, deniedCmds, err = m.ParametersWithDenied()
	default:
		params, err = mm.Parameters()
	}
	if err != nil {
		return nil, nil, nil, false, err
	}
	if len(params) == 0 {
		return map[string]string{}, nil, nil, false, nil
	}

	live := make(map[string]string, len(params))
	for name, value := range params {
		live[name] = kernel.NormalizeSysctlValue(value)
	}
	denied := make(map[string]bool, len(deniedNames))
	for _, name := range deniedNames {
		denied[kernel.NormalizeSysctlName(name)] = true
	}
	deniedCommands := make(map[string]bool, len(deniedCmds))
	for _, c := range deniedCmds {
		deniedCommands[c] = true
	}
	return live, denied, deniedCommands, true, nil
}

// procSysExists returns a function that reports whether a Linux kernel has
// a parameter, from its file under /proc/sys. On other platforms every
// parameter the kernel has is live, and it reports false.
func procSysExists(conn shared.Connection) func(string) bool {
	if !conn.Asset().Platform.IsFamily("linux") {
		return func(string) bool { return false }
	}
	fs := conn.FileSystem()
	return func(name string) bool {
		fi, err := fs.Stat(kernel.SysctlPath(name))
		return err == nil && !fi.IsDir()
	}
}

// systemdSysctlFeatures returns the sysctl.d syntax the target's
// systemd-sysctl understands, from its version. systemd before 245 reads no
// globs and no exclusions, and before 243 a leading "-" is part of the key.
// When the version can't be read, the current syntax is assumed.
func systemdSysctlFeatures(conn shared.Connection, binary string) kernel.SysctlFeatures {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return kernel.ModernSysctlFeatures
	}
	cmd, err := conn.RunCommand(binary + " --version")
	if err != nil || cmd.ExitStatus != 0 {
		log.Debug().Err(err).Str("binary", binary).Msg("could not read the systemd-sysctl version, assuming current syntax")
		return kernel.ModernSysctlFeatures
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return kernel.ModernSysctlFeatures
	}
	features, ok := kernel.ParseSystemdSysctlFeatures(string(out))
	if !ok {
		log.Debug().Str("binary", binary).Msg("could not parse the systemd-sysctl version, assuming current syntax")
		return kernel.ModernSysctlFeatures
	}
	return features
}

// readSysctlConfig parses the configuration files the platform applies, in
// the order it applies them. A file that exists but can't be read is an
// error: leaving it out would report a configured value that isn't the one
// the system applies.
func readSysctlConfig(runtime *plugin.Runtime, conn shared.Connection, release string) (*kernel.SysctlConfig, error) {
	// listConfDFiles returns the files it could list alongside the error for
	// a directory it couldn't. modprobe uses that partial list; here it is
	// rejected, because a missing directory can hide the file whose
	// assignment wins, and configured would name a value the system does
	// not apply.
	files, err := sysctlConfigFiles(runtime, conn, release)
	if err != nil {
		return nil, err
	}

	fs := conn.FileSystem()
	config := kernel.NewSysctlConfig()
	if conn.Asset().Platform.IsFamily("linux") {
		if bins := existingRegularFiles(fs, kernel.SystemdSysctlBinaries...); len(bins) > 0 {
			config.Features = systemdSysctlFeatures(conn, bins[0])
		} else if sysctlIsBusybox(conn) {
			config.Features = kernel.BusyboxSysctlFeatures
		}
	}
	for _, path := range files {
		f, err := fs.Open(path)
		if err != nil {
			return nil, err
		}
		if conn.Asset().Platform.Name == "aix" {
			err = config.ParseAixNextboot(f, path)
		} else {
			err = config.Parse(f, path)
		}
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return config, nil
}

// sysctlKernelRelease returns the release of the kernel whose per-kernel
// sysctl file a SUSE host applies, or "" on another platform. It is the
// running kernel's kernel.osrelease, the release `uname -r` prints. Without a
// running kernel, such as on an image scan, it is the one release that has a
// per-kernel file, since that is the kernel the image boots; with several
// there is no telling which one boots, and it is "".
func sysctlKernelRelease(conn shared.Connection, live map[string]string, observable bool) string {
	if !conn.Asset().Platform.IsFamily("suse") {
		return ""
	}
	if observable {
		return live["kernel.osrelease"]
	}
	if releases := kernel.SuseKernelSysctlReleases(conn.FileSystem()); len(releases) == 1 {
		return releases[0]
	}
	return ""
}

// sysctlConfigFiles returns the sysctl configuration files the platform
// applies at boot, in order.
//
// On Linux these are the sysctl.d files. systemd-sysctl, which applies them
// at boot on a systemd host, does not read /etc/sysctl.conf; distributions
// link it in as /etc/sysctl.d/99-sysctl.conf, so it is applied in that
// position. Without systemd-sysctl, procps `sysctl --system` is what applies
// them, and it reads /etc/sysctl.conf after every sysctl.d file. On Alpine,
// OpenRC's sysctl script applies them in an order of its own
// (kernel.OpenRCSysctlFiles). On SUSE the
// per-kernel sysctl file of the kernel release comes first: it is applied
// before systemd-sysctl, so every sysctl.d file overrides it.
func sysctlConfigFiles(runtime *plugin.Runtime, conn shared.Connection, release string) ([]string, error) {
	fs := conn.FileSystem()
	platform := conn.Asset().Platform

	switch {
	case platform.Name == "solaris":
		return nil, nil
	case platform.Name == "aix":
		return aixNextbootFiles(fs)
	case platform.IsFamily("linux") && openrcAppliesSysctlFiles(fs):
		return kernel.OpenRCSysctlFiles(fs)
	case platform.IsFamily("linux"):
		files, err := listConfDFiles(runtime, kernel.SysctlDirs)
		if err != nil {
			return nil, err
		}
		if !anyRegularFile(fs, kernel.SystemdSysctlBinaries...) {
			files = append(files, existingRegularFiles(fs, kernel.SysctlConf)...)
		}
		if platform.IsFamily("suse") {
			if f := kernel.SuseKernelSysctlFile(fs, release); f != "" {
				files = append([]string{f}, files...)
			}
		}
		return files, nil
	case platform.Name == "freebsd":
		return existingRegularFiles(fs, kernel.SysctlConf, "/etc/sysctl.conf.local"), nil
	case platform.IsFamily("darwin") || platform.IsFamily("bsd"):
		return existingRegularFiles(fs, kernel.SysctlConf), nil
	}
	return nil, nil
}

// openrcAppliesSysctlFiles reports whether OpenRC's sysctl init script, not
// systemd-sysctl, applies the sysctl configuration at boot, and does so file
// by file in its own order (Alpine) rather than with `sysctl --system`.
func openrcAppliesSysctlFiles(fs afero.Fs) bool {
	if anyRegularFile(fs, kernel.SystemdSysctlBinaries...) {
		return false
	}
	script, err := afero.ReadFile(fs, kernel.OpenRCSysctlScript)
	if err != nil {
		return false
	}
	return kernel.OpenRCSysctlScriptAppliesFiles(string(script))
}

// sysctlPaths are where the sysctl that applies configuration files lives.
// The first one that exists is the one on the PATH of an init script.
var sysctlPaths = []string{"/sbin/sysctl", "/usr/sbin/sysctl"}

// sysctlIsBusybox reports whether the host's sysctl is BusyBox's applet, a
// symlink to the busybox binary. procps-ng replaces the link with its own
// binary.
func sysctlIsBusybox(conn shared.Connection) bool {
	bins := existingRegularFiles(conn.FileSystem(), sysctlPaths...)
	if len(bins) == 0 {
		return false
	}
	targets, err := readSymlinkTargets(conn, bins[:1])
	if err != nil {
		return false
	}
	target, ok := targets[bins[0]]
	return ok && path.Base(target) == "busybox"
}

// existingRegularFiles returns the paths that exist and are not directories,
// following symlinks.
func existingRegularFiles(fs afero.Fs, paths ...string) []string {
	var res []string
	for _, p := range paths {
		if fi, err := fs.Stat(p); err == nil && !fi.IsDir() {
			res = append(res, p)
		}
	}
	return res
}

// aixNextbootFiles returns /etc/tunables/nextboot when it exists. Its
// directory is mode 0700 root, so a scan that is not root can't even tell
// whether it exists. With StructuredErrors that is a refusal; reading it as
// absent would make every tunable look not configured.
func aixNextbootFiles(fs afero.Fs) ([]string, error) {
	fi, err := fs.Stat(kernel.AixNextbootFile)
	if err != nil {
		if errors.Is(err, iofs.ErrPermission) && plugin.StructuredErrors() {
			return nil, llx.Forbidden(fmt.Errorf("cannot read %s: %w", kernel.AixNextbootFile, err))
		}
		return nil, nil
	}
	if fi.IsDir() {
		return nil, nil
	}
	return []string{kernel.AixNextbootFile}, nil
}

func anyRegularFile(fs afero.Fs, paths ...string) bool {
	return len(existingRegularFiles(fs, paths...)) > 0
}

func (k *mqlKernel) sysctls() ([]any, error) {
	state, err := k.loadSysctls()
	if err != nil {
		return nil, err
	}

	names := sysctlNames(state, plugin.StructuredErrors())
	res := make([]any, 0, len(names))
	for _, name := range names {
		args, err := kernelParameterArgs(k.MqlRuntime, state, name)
		if err != nil {
			return nil, err
		}
		p, err := CreateResource(k.MqlRuntime, "kernel.parameter", args)
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, deniedCommandsGap(state.deniedCommands)
}

// deniedCommandsGap returns, with StructuredErrors, a Forbidden partial
// result naming the AIX tunable commands the scan was not permitted to run:
// their tunables are missing from the list, which would otherwise look
// complete.
func deniedCommandsGap(denied map[string]bool) error {
	if len(denied) == 0 || !plugin.StructuredErrors() {
		return nil
	}
	return llx.Partial(llx.Forbidden(fmt.Errorf("permission denied reading kernel parameters %s", strings.Join(deniedCommandPatterns(denied), ", "))))
}

// deniedCommandPatterns names the tunables of each denied command, sorted:
// vmo.*, ioo.*.
func deniedCommandPatterns(denied map[string]bool) []string {
	res := make([]string, 0, len(denied))
	for c := range denied {
		res = append(res, c+".*")
	}
	sort.Strings(res)
	return res
}

// sysctlNames returns the sorted names kernel.sysctls lists: every live
// parameter and every configured one. With includeDenied, the parameters the
// scan was not permitted to read are listed too, so their value is a
// refusal; leaving them out would let a check over the list pass on a
// parameter nobody read.
func sysctlNames(state *kernelSysctls, includeDenied bool) []string {
	kernelNames := make(map[string]struct{}, len(state.live))
	for name := range state.live {
		kernelNames[name] = struct{}{}
	}
	if includeDenied {
		for name := range state.denied {
			kernelNames[name] = struct{}{}
		}
	}
	names := maps.Clone(kernelNames)
	for _, name := range state.config.Names() {
		if _, ok := names[name]; ok {
			continue
		}
		// A glob takes part through the kernel parameters it matches. Only
		// one that matches none is listed under its pattern, so that no
		// configured setting goes missing from the list.
		if state.config.IsGlob(name) && globMatchesAny(name, kernelNames) {
			continue
		}
		names[name] = struct{}{}
	}

	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	return sorted
}

func globMatchesAny(pattern string, names map[string]struct{}) bool {
	for name := range names {
		if kernel.MatchSysctlGlob(pattern, name) {
			return true
		}
	}
	return false
}

func initKernelParameter(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	nameRaw := args["name"]
	if nameRaw == nil {
		return args, nil, nil
	}
	name, ok := nameRaw.Value.(string)
	if !ok || name == "" {
		return nil, nil, errors.New("kernel.parameter requires a name")
	}

	obj, err := CreateResource(runtime, "kernel", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	state, err := obj.(*mqlKernel).loadSysctls()
	if err != nil {
		return nil, nil, err
	}

	res, err := kernelParameterArgs(runtime, state, name)
	return res, nil, err
}

// kernelParameterArgs builds the fields of one kernel.parameter from the
// live and configured state.
func kernelParameterArgs(runtime *plugin.Runtime, state *kernelSysctls, name string) (map[string]*llx.RawData, error) {
	name = kernel.NormalizeSysctlName(name)
	args := map[string]*llx.RawData{
		"__id":       llx.StringData("kernel.parameter/" + name),
		"name":       llx.StringData(name),
		"active":     llx.NilData,
		"value":      llx.NilData,
		"configured": llx.NilData,
	}

	if state.observable {
		args["active"], args["value"] = liveParameter(state, name)
	}

	assignments, effective := state.config.Lookup(name)
	if effective >= 0 {
		args["configured"] = llx.StringData(assignments[effective].Value)
	}

	settings := make([]any, len(assignments))
	for i, a := range assignments {
		s, err := CreateResource(runtime, "kernel.parameter.setting", map[string]*llx.RawData{
			"__id":         llx.StringData("kernel.parameter.setting/" + name + "/" + a.File + ":" + strconv.Itoa(a.Line)),
			"key":          llx.StringData(a.Key),
			"value":        llx.StringData(a.Value),
			"line":         llx.IntData(int64(a.Line)),
			"effective":    llx.BoolData(i == effective),
			"ignoreErrors": llx.BoolData(a.IgnoreErrors),
		})
		if err != nil {
			return nil, err
		}
		setting := s.(*mqlKernelParameterSetting)
		setting.path = a.File
		settings[i] = setting
	}
	args["settings"] = llx.ArrayData(settings, types.Resource("kernel.parameter.setting"))

	return args, nil
}

// liveParameter returns the active and value fields of a parameter on a
// running kernel. A parameter the scan was not permitted to read is active,
// and its value is a Forbidden error. One that exists but whose value could
// not be read for another reason is active with a null value.
func liveParameter(state *kernelSysctls, name string) (*llx.RawData, *llx.RawData) {
	if value, ok := state.live[name]; ok {
		return llx.BoolData(true), llx.StringData(value)
	}
	if state.denied[name] {
		return llx.BoolData(true), &llx.RawData{
			Type:  types.String,
			Error: llx.Forbidden(fmt.Errorf("permission denied reading kernel parameter %s", name)),
		}
	}
	if !kernel.IsSysctlGlob(name) && state.exists != nil && state.exists(name) {
		return llx.BoolData(true), llx.NilData
	}
	// an AIX tunable whose command the scan may not run: whether it exists
	// is as unknown as its value
	if command, _, ok := strings.Cut(name, "."); ok && state.deniedCommands[command] && plugin.StructuredErrors() {
		err := llx.Forbidden(fmt.Errorf("permission denied running %s to read kernel parameter %s", command, name))
		return &llx.RawData{Type: types.Bool, Error: err}, &llx.RawData{Type: types.String, Error: err}
	}
	return llx.BoolData(false), llx.NilData
}

func (s *mqlKernelParameterSetting) file() (*mqlFile, error) {
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(s.path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}
