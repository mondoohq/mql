// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// modprobeRule captures the "module must not load" intent expressed by a
// modprobe configuration file. It is the union of every directive observed
// across the files modprobe reads: if any of them blacklists the module the
// rule is blacklisted, and if any install rule short-circuits to a no-op
// binary like /bin/true or /bin/false the rule has installBypass set.
type modprobeRule struct {
	blacklisted   bool
	installBypass bool
}

// modprobeSearchPaths is the directory search order libkmod uses for
// modprobe.d configuration (default_config_paths in libkmod.c). When the
// same file name exists in more than one directory, the copy in the earlier
// directory wins and the later ones are ignored, so an /etc/modprobe.d file
// overrides a package-shipped file of the same name in /usr/lib or /lib.
//
// Not every kmod release reads every directory, see modprobeSearchPathsFor.
var modprobeSearchPaths = []string{
	"/etc/modprobe.d",
	"/run/modprobe.d",
	modprobeUsrLocalLibDir,
	modprobeUsrLibDir,
	"/lib/modprobe.d",
}

const (
	modprobeUsrLocalLibDir = "/usr/local/lib/modprobe.d"
	modprobeUsrLibDir      = "/usr/lib/modprobe.d"

	// kmod 29 added /usr/local/lib/modprobe.d to default_config_paths.
	kmodReleaseUsrLocalLib = 29
	// kmod 32 added DISTCONFDIR/modprobe.d, /usr/lib/modprobe.d by default.
	kmodReleaseUsrLib = 32
	// SUSE's usr-lib-modprobe.patch adds /usr/lib/modprobe.d to older
	// releases. The first SUSE enterprise kmod carrying it is 28 (SLE 15 SP3).
	// SLE 12 SP5 and SLE 15 SP2 ship kmod 25 without it.
	kmodReleaseSuseUsrLib = 28
	// kmodReleaseSuseUnpatched stands in for the unpatched kmod of a SUSE
	// release whose kmod version can't be read: SLE 12 ships kmod 17 or 25,
	// SLE 15 before SP3 kmod 25. Both read the same directories.
	kmodReleaseSuseUnpatched = 25
)

// modprobeSearchPathsFor returns the modprobe.d directories the installed
// kmod reads, in search order. kmodRelease is the kmod release number (0 when
// unknown, which keeps every directory). Before kmod 29 libkmod skips
// /usr/local/lib/modprobe.d, so a file placed there on RHEL 7, 8 or 9 (kmod
// 20, 25, 28) is never applied. Before kmod 32 it skips /usr/lib/modprobe.d,
// except where that directory is /lib/modprobe.d (usrMerged: /lib links to
// /usr/lib) and on SUSE from kmod 28, whose kmod is patched to read it.
func modprobeSearchPathsFor(kmodRelease int, usrMerged bool, suse bool) []string {
	if kmodRelease <= 0 {
		return modprobeSearchPaths
	}
	res := make([]string, 0, len(modprobeSearchPaths))
	for _, dir := range modprobeSearchPaths {
		switch dir {
		case modprobeUsrLocalLibDir:
			if kmodRelease < kmodReleaseUsrLocalLib {
				continue
			}
		case modprobeUsrLibDir:
			suseReadsUsrLib := suse && kmodRelease >= kmodReleaseSuseUsrLib
			if kmodRelease < kmodReleaseUsrLib && !usrMerged && !suseReadsUsrLib {
				continue
			}
		}
		res = append(res, dir)
	}
	return res
}

var kmodVersionRegex = regexp.MustCompile(`^kmod version (\d+)`)

// parseKmodRelease returns the release number from `kmod --version` output
// ("kmod version 28", "kmod version 34.2"), or 0 when it isn't there.
func parseKmodRelease(out string) int {
	m := kmodVersionRegex.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// kmodVersion runs `kmod --version` once per query and caches the release
// number. A host without kmod, or a connection that can't run commands,
// yields 0, which keeps every search directory.
func (k *mqlKernel) kmodVersion() int {
	k.kmodOnce.Do(func() {
		o, err := CreateResource(k.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData("kmod --version"),
		})
		if err != nil {
			return
		}
		cmd := o.(*mqlCommand)
		if exit := cmd.GetExitcode(); exit.Error != nil || exit.Data != 0 {
			return
		}
		k.kmodRelease = parseKmodRelease(cmd.GetStdout().Data)
	})
	return k.kmodRelease
}

// activeModprobeSearchPaths returns the modprobe.d directories the asset's
// kmod reads. See modprobeSearchPathsFor.
func activeModprobeSearchPaths(runtime *plugin.Runtime, fs afero.Fs) []string {
	obj, err := CreateResource(runtime, "kernel", map[string]*llx.RawData{})
	if err != nil {
		return modprobeSearchPaths
	}
	release := obj.(*mqlKernel).kmodVersion()
	if release >= kmodReleaseUsrLib {
		return modprobeSearchPathsFor(release, false, false)
	}

	conn := runtime.Connection.(shared.Connection)
	pf := conn.Asset().Platform
	suse := pf != nil && pf.IsFamily("suse")
	if release <= 0 {
		// kmod can't be run (no kmod binary, or a connection without
		// commands such as an image or snapshot scan). On SUSE the
		// platform version still says whether its kmod reads /usr/lib.
		if suse {
			release = suseKmodReleaseFromPlatform(pf.Name, pf.Version)
		}
		if release <= 0 {
			return modprobeSearchPaths
		}
	}
	return modprobeSearchPathsFor(release, isUsrMerged(fs), suse)
}

// suseKmodReleaseFromPlatform returns kmodReleaseSuseUnpatched for SUSE
// releases whose kmod predates usr-lib-modprobe.patch: SLES 12 and older,
// SLES and openSUSE Leap 15 before 15.3, openSUSE Leap 42, openSUSE 13 and
// older, and SLE Micro 5.0 (built from SLE 15 SP2). Every other release
// (SLES 15 SP3 and later, SLES 16, Leap 16, Tumbleweed, SL Micro 6) reads
// /usr/lib/modprobe.d and yields 0, the unknown release.
func suseKmodReleaseFromPlatform(name string, version string) int {
	majorStr, rest, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil {
		return 0
	}
	minor, err := strconv.Atoi(strings.SplitN(rest, ".", 2)[0])
	if err != nil {
		minor = 0
	}

	unpatched := false
	switch name {
	case "sles":
		unpatched = major < 15 || (major == 15 && minor < 3)
	case "opensuse", "opensuse-leap":
		// Leap 42 is built from SLE 12. Tumbleweed versions are snapshot
		// dates and stay patched.
		unpatched = major == 42 || major < 15 || (major == 15 && minor < 3)
	case "suse-microos":
		unpatched = major == 5 && minor == 0
	}
	if unpatched {
		return kmodReleaseSuseUnpatched
	}
	return 0
}

// isUsrMerged reports whether /lib is a symlink, the merged-/usr layout where
// /lib/modprobe.d and /usr/lib/modprobe.d are the same directory.
func isUsrMerged(fs afero.Fs) bool {
	entries, err := afero.ReadDir(fs, "/")
	if err != nil {
		// keep /usr/lib/modprobe.d when the layout can't be checked
		return true
	}
	for _, entry := range entries {
		if entry.Name() == "lib" {
			return entry.Mode()&os.ModeSymlink != 0
		}
	}
	return false
}

// listModprobeConfigFiles returns the modprobe.d configuration files modprobe
// reads, in the order it applies them. See listConfDFiles.
func listModprobeConfigFiles(runtime *plugin.Runtime) ([]string, error) {
	conn := runtime.Connection.(shared.Connection)
	return listConfDFiles(runtime, activeModprobeSearchPaths(runtime, conn.FileSystem()))
}

// installBypassBins are the executable paths whose presence as the command
// of an `install <mod> ...` line means the load is short-circuited rather
// than actually invoking modprobe / insmod. /bin/true and /bin/false appear
// in CIS guidance and in the wild — admins use them interchangeably (false
// is more semantically honest because it reports an error, true is silent).
// The /usr/bin variants are equivalent on modern distros where /bin is a
// symlink to /usr/bin, and admins write either form.
var installBypassBins = map[string]bool{
	"/bin/true":      true,
	"/bin/false":     true,
	"/usr/bin/true":  true,
	"/usr/bin/false": true,
}

// parseModprobeConfig parses a single modprobe configuration blob and
// returns the per-module rules it declares. Lines are interpreted per
// modprobe.d(5):
//
//   - `#` introduces a comment to end-of-line.
//   - `blacklist <name>` marks <name> as blacklisted.
//   - `install <name> <cmd>...` records installBypass when <cmd> resolves
//     to a no-op binary — /bin/true, /bin/false, or their /usr/bin
//     equivalents. A leading `exec` is stripped because modprobe accepts
//     `install foo exec /bin/false` and treats it the same as
//     `install foo /bin/false`.
//   - alias, options, softdep, remove and anything else are ignored — they
//     don't express "must not load" intent.
//
// Module names are normalized with normalizeModuleName, because modprobe
// treats '-' and '_' as interchangeable: `blacklist firewire-core` and
// `blacklist firewire_core` express the same rule, and CIS remediations
// write the dashed spelling while lsmod reports the underscore one. Keying
// on the underscore form lets either spelling resolve.
//
// The same module can appear in multiple files; the returned rule is the
// per-field OR across every occurrence.
func parseModprobeConfig(content string) map[string]modprobeRule {
	out := map[string]modprobeRule{}

	for _, l := range modprobeLines(content) {
		line := stripModprobeComment(l.text)
		// kmod splits on spaces and tabs only: `blacklist dummy\r` names
		// a module "dummy\r" and does not blacklist dummy
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		case "blacklist":
			name := normalizeModuleName(fields[1])
			rule := out[name]
			rule.blacklisted = true
			out[name] = rule
		case "install":
			if len(fields) < 3 {
				continue
			}
			name := normalizeModuleName(fields[1])
			// modprobe accepts an optional leading `exec` before the
			// command — `install foo exec /bin/false` is equivalent to
			// `install foo /bin/false`. Strip it so the bypass check
			// always inspects the actual binary path.
			cmd := fields[2]
			if cmd == "exec" && len(fields) >= 4 {
				cmd = fields[3]
			}
			if installBypassBins[cmd] {
				rule := out[name]
				rule.installBypass = true
				out[name] = rule
			}
		}
	}

	return out
}

// stripModprobeComment removes everything from the first `#` to end-of-line.
// modprobe's parser treats `#` as a comment introducer anywhere on a line
// (there is no quoting in modprobe.d syntax).
func stripModprobeComment(line string) string {
	if before, _, ok := strings.Cut(line, "#"); ok {
		return before
	}
	return line
}

// loadModprobeRules reads the modprobe.d files modprobe itself reads (see
// listModprobeConfigFiles), parses each, and stores the merged per-module
// rule set on the kernel resource. A file in /etc/modprobe.d shadows a file
// of the same name in a later search directory, so its rules replace the
// shadowed file's instead of adding to them.
//
// Uses sync.Once with an explicit error capture so all three accessors
// (blacklisted, installBypass, disabled) share a single walk per query.
func (k *mqlKernel) loadModprobeRules() (map[string]modprobeRule, error) {
	k.modprobeOnce.Do(func() {
		rules := map[string]modprobeRule{}

		paths, err := listModprobeConfigFiles(k.MqlRuntime)
		if err != nil && plugin.StructuredErrors() {
			k.modprobeErr = err
			return
		}
		// v13 behavior: an unreadable search directory contributes no rules,
		// the readable ones still count.

		conn := k.MqlRuntime.Connection.(shared.Connection)
		for _, p := range paths {
			content, err := readFileContent(conn, p)
			if err != nil {
				if plugin.StructuredErrors() {
					k.modprobeErr = err
					return
				}
				continue
			}

			for name, rule := range parseModprobeConfig(content) {
				merged := rules[name]
				if rule.blacklisted {
					merged.blacklisted = true
				}
				if rule.installBypass {
					merged.installBypass = true
				}
				rules[name] = merged
			}
		}

		k.modprobeRules = rules
	})

	return k.modprobeRules, k.modprobeErr
}

// moduleRule resolves the parent kernel resource and returns the rule the
// platform's module configuration has for this module's name. On Linux that
// is a one-shot modprobe walk. The name is
// normalized the same way the rule keys are, so `kernel.module("firewire-core")`
// and `kernel.module("firewire_core")` both find a rule written with either
// spelling. A module with no matching rule yields a zero-value modprobeRule
// (both fields false), which is exactly what the accessors want.
func (m *mqlKernelModule) moduleRule() (modprobeRule, error) {
	obj, err := CreateResource(m.MqlRuntime, "kernel", map[string]*llx.RawData{})
	if err != nil {
		return modprobeRule{}, err
	}
	return obj.(*mqlKernel).moduleConfig().rule(m.Name.Data)
}

// rule is the modprobe.d rule for a module name (kernelModuleConfig).
func (l linuxKernelModules) rule(name string) (modprobeRule, error) {
	rules, err := l.kernel.loadModprobeRules()
	if err != nil {
		return modprobeRule{}, err
	}
	return lookupModprobeRule(rules, name), nil
}

// lookupModprobeRule finds the rule for a module name in a parsed rule set.
// The name is normalized the same way parseModprobeConfig normalizes its
// keys, so a config written with dashes answers a query written with
// underscores and the other way round.
func lookupModprobeRule(rules map[string]modprobeRule, name string) modprobeRule {
	return rules[normalizeModuleName(name)]
}

func (m *mqlKernelModule) blacklisted() (bool, error) {
	rule, err := m.moduleRule()
	if err != nil {
		return false, err
	}
	return rule.blacklisted, nil
}

func (m *mqlKernelModule) installBypass() (bool, error) {
	rule, err := m.moduleRule()
	if err != nil || !rule.installBypass {
		return false, err
	}
	builtIn, err := m.runningBuiltIn()
	return !builtIn, err
}

func (m *mqlKernelModule) disabled() (bool, error) {
	rule, err := m.moduleRule()
	if err != nil || (!rule.blacklisted && !rule.installBypass) {
		return false, err
	}
	builtIn, err := m.runningBuiltIn()
	return !builtIn, err
}

// runningBuiltIn reports whether the running kernel has the module compiled
// in. Neither a blacklist nor an install rule can keep such a module off:
// modprobe answers a request for it as already loaded without running the
// install command. A connection that cannot run commands (a container image,
// a disk snapshot) has no running kernel, so there the configuration alone
// answers.
func (m *mqlKernelModule) runningBuiltIn() (bool, error) {
	conn := m.MqlRuntime.Connection.(shared.Connection)
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return false, nil
	}
	builtIn := m.GetBuiltIn()
	return builtIn.Data, builtIn.Error
}
