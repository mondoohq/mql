// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Lock files are read rather than the tools being asked, so a held package is
// reported the same way on a running host, a container image and a mounted
// filesystem. The commands (`dnf versionlock list`, `zypper locks`) only print
// what these files already contain, and they cannot run on an image at all.

// The RPM family's lock stores, newest first.
//
// On RHEL 9 and its rebuilds the yum paths are symlinks to the dnf ones, so
// probing rather than gating on a platform version resolves both with one read
// and stays correct on distributions this list has never heard of.
const dnf5VersionlockPath = "/etc/dnf/versionlock.toml" // dnf5: Fedora 41+

// versionlockPlugins are the dnf4 (RHEL 8 to 10, Fedora <= 40) and yum (RHEL
// 7, Amazon Linux 2) versionlock plugins: the plugin configuration, and the
// store it reads unless the configuration names another with `locklist`.
//
// main is the package manager's own configuration, whose `plugins` option
// turns every plugin off. dnf loads plugins unless it says otherwise; yum
// loads none unless it says `plugins=1`, which every yum.conf a distribution
// ships does.
var versionlockPlugins = []struct {
	conf, list, main string
	pluginsByDefault bool
	parse            func(string) versionlockStore
}{
	{"/etc/dnf/plugins/versionlock.conf", "/etc/dnf/plugins/versionlock.list", "/etc/dnf/dnf.conf", true, parseDnfVersionlockList},
	{"/etc/yum/pluginconf.d/versionlock.conf", "/etc/yum/pluginconf.d/versionlock.list", "/etc/yum.conf", false, parseYumVersionlockList},
}

// versionlockStore is a parsed lock store. Whether a dnf4 entry holds a
// package depends on which other packages are installed (see
// dnfVersionlock), so a store is bound to the installed packages before it is
// asked about one of them.
type versionlockStore interface {
	bind(installed []Package) lockSet
}

// lockedNames is the set of package names a dnf5 store holds. A nil or empty
// set means nothing is locked, which is the normal state of most hosts.
type lockedNames map[string]struct{}

// lockSet reports whether a lock store holds an installed package.
type lockSet interface {
	holds(pkg Package) bool
}

func (l lockedNames) bind([]Package) lockSet {
	return l
}

// holds matches a dnf5 store on the name alone, see parseVersionlockTOML.
func (l lockedNames) holds(pkg Package) bool {
	return l.has(pkg.Name)
}

func (l lockedNames) has(name string) bool {
	if len(l) == 0 || name == "" {
		return false
	}
	if _, ok := l[name]; ok {
		return true
	}
	// A lock may be written as a glob, e.g. `kernel*`.
	for pattern := range l {
		if !strings.ContainsAny(pattern, "*?[") {
			continue
		}
		if ok, err := path.Match(pattern, name); err == nil && ok {
			return true
		}
	}
	return false
}

// readVersionlock returns the versionlock store of an RPM-family host. A
// missing store is the common case and is not an error: it means the
// versionlock plugin is not installed, so nothing is locked. A store that
// exists but cannot be read (a 0600 file and a non-root scan) is an error:
// nothing is known about the locks it holds.
func readVersionlock(fs afero.Fs) (versionlockStore, error) {
	raw, err := readLockStore(fs, dnf5VersionlockPath)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		return parseVersionlockTOML(raw), nil
	}

	for _, p := range versionlockPlugins {
		list := p.list
		conf, err := readLockStore(fs, p.conf)
		if err != nil {
			return nil, err
		}
		if conf != nil {
			mainConf, err := readLockStore(fs, p.main)
			if err != nil {
				return nil, err
			}
			if mainConf != nil && !parsePluginsEnabled(string(mainConf), p.pluginsByDefault) {
				// the package manager loads no plugins: its locks hold nothing
				return nil, nil
			}

			enabled, locklist := parseVersionlockConf(string(conf))
			if !enabled {
				// the plugin is installed and turned off: its locks hold nothing
				return nil, nil
			}
			if locklist != "" {
				list = locklist
			}
		}

		raw, err := readLockStore(fs, list)
		if err != nil {
			return nil, err
		}
		if raw != nil {
			return p.parse(string(raw)), nil
		}
		if conf != nil {
			// the plugin is installed and enabled and has no store yet: it
			// reads no other plugin's store, so nothing is locked
			return nil, nil
		}
	}
	return nil, nil
}

// readLockStore reads a lock store or plugin configuration. A file that does
// not exist returns nil and no error.
func readLockStore(fs afero.Fs, p string) ([]byte, error) {
	f, err := fs.Open(p)
	if err != nil {
		if errors.Is(err, iofs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		raw = []byte{}
	}
	return raw, nil
}

// parseVersionlockConf reads the [main] section of the versionlock plugin's
// configuration as AlmaLinux 9 ships it:
//
//	[main]
//	enabled = 1
//	locklist = /etc/dnf/plugins/versionlock.list
//
// A plugin is enabled unless `enabled` says otherwise. locklist is "" when
// the configuration names no store.
func parseVersionlockConf(content string) (enabled bool, locklist string) {
	enabled = true
	inMain := false
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			inMain = strings.TrimSpace(strings.Trim(line, "[]")) == "main"
			continue
		}
		if !inMain {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "enabled":
			switch strings.ToLower(value) {
			case "0", "false", "no", "off":
				enabled = false
			default:
				enabled = true
			}
		case "locklist":
			locklist = value
		}
	}
	return enabled, locklist
}

// parsePluginsEnabled reads the `plugins` option of a dnf.conf or yum.conf
// [main] section. def is what the package manager assumes when the option is
// not set.
func parsePluginsEnabled(content string, def bool) bool {
	enabled := def
	inMain := false
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			inMain = strings.TrimSpace(strings.Trim(line, "[]")) == "main"
			continue
		}
		if !inMain {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(key) != "plugins" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "0", "false", "no", "off":
			enabled = false
		case "1", "true", "yes", "on":
			enabled = true
		}
	}
	return enabled
}

// The dnf4 and yum plugins read the same one-entry-per-line store, but they
// do not read an entry the same way, and neither reduces it to a name. Both
// were read from the plugins as RHEL ships them (dnf-plugins-core 4.3.0
// `versionlock.py` on RHEL 9.8, yum-plugin-versionlock 1.1.31 on RHEL 7.9),
// and every case in the tests was checked with `check-update` on those hosts.
//
// Each skips a line that starts with `#` or is blank, and only those: a `#`
// later in the line is part of the entry. An entry that starts with `!` is an
// exclude: it keeps the versions it names out and holds nothing.

// parseDnfVersionlockList reads the store as the dnf4 plugin does.
func parseDnfVersionlockList(content string) versionlockStore {
	var out dnfVersionlock
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		entry := strings.TrimSpace(line)
		if entry == "" || entry[0] == '!' {
			continue
		}
		// The plugin skips an entry no form parses, with an error.
		if forms := nevraPossibilities(entry); len(forms) > 0 {
			out = append(out, forms)
		}
	}
	return out
}

// dnfVersionlock is a dnf4 store: for each entry, the ways the plugin reads
// it, in the order it tries them.
//
// The plugin hands the entry to hawkey, which offers every form it parses as:
// name-[epoch:]version-release.arch, name-[epoch:]version-release,
// name-[epoch:]version, name.arch and name. It takes them in that order and
// stops at the first that matches a package. Each one it reaches, matching or
// not, adds its name to the locked names, and the matching one decides which
// versions stay available. Every other version of a locked name is excluded.
//
// So the store holds a package when its name matches a locked name and the
// entry that matched leaves out some of its versions:
//
//	g03-lock-0:1.0-1.*          holds g03-lock at 1.0-1
//	g03-globlock*               holds nothing: the name form allows every version
//	NetworkManager-cloud-setup  holds NetworkManager, not NetworkManager-cloud-setup
//
// The last one is the plugin's own reading: the form name-version-release
// reads it as NetworkManager at version "cloud", which matches nothing, so
// NetworkManager is locked to a version that does not exist; the name form
// then matches NetworkManager-cloud-setup and allows all of its versions.
//
// The plugin stops at a package from the repositories too. Only the installed
// ones are known here, so an entry is followed past a form that matches only
// a repository package. That adds names no installed package carries, except
// for an entry locking a version that is not installed, which then reads as
// holding the package: the plugin offers only that version, and whether a
// repository has it is not known from the files.
type dnfVersionlock [][]nevraPattern

// nevraPattern is one reading of an entry. An empty field is not part of the
// pattern; the others are globs, matched case sensitively as hawkey does.
type nevraPattern struct {
	name, epoch, version, release, arch string
}

// The forms hawkey parses an entry as. A name cannot hold `:`; a version or
// release cannot hold `-` or `:`, and an arch cannot hold `.` either.
var nevraForms = []*regexp.Regexp{
	regexp.MustCompile(`^([^:(/=<> ]+)-(?:([0-9]+):)?([^-:(/=<> ]+)-([^-:(/=<> ]+)\.([^-:.(/=<> ]+)$`),
	regexp.MustCompile(`^([^:(/=<> ]+)-(?:([0-9]+):)?([^-:(/=<> ]+)-([^-:(/=<> ]+)$`),
	regexp.MustCompile(`^([^:(/=<> ]+)-(?:([0-9]+):)?([^-:(/=<> ]+)$`),
	regexp.MustCompile(`^([^:(/=<> ]+)\.([^-:.(/=<> ]+)$`),
	regexp.MustCompile(`^([^:(/=<> ]+)$`),
}

// nevraPossibilities returns the readings of an entry, in hawkey's order.
func nevraPossibilities(entry string) []nevraPattern {
	var out []nevraPattern
	for i, re := range nevraForms {
		m := re.FindStringSubmatch(entry)
		if m == nil {
			continue
		}
		switch i {
		case 0:
			out = append(out, nevraPattern{name: m[1], epoch: m[2], version: m[3], release: m[4], arch: m[5]})
		case 1:
			out = append(out, nevraPattern{name: m[1], epoch: m[2], version: m[3], release: m[4]})
		case 2:
			out = append(out, nevraPattern{name: m[1], epoch: m[2], version: m[3]})
		case 3:
			out = append(out, nevraPattern{name: m[1], arch: m[2]})
		case 4:
			out = append(out, nevraPattern{name: m[1]})
		}
	}
	return out
}

func globMatch(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

// matches reports whether a reading selects an installed package.
func (p nevraPattern) matches(pkg Package) bool {
	if !globMatch(p.name, pkg.Name) {
		return false
	}
	epoch, version, release := splitEVR(installedEVR(pkg))
	if p.epoch != "" {
		e, err := strconv.ParseUint(p.epoch, 10, 64)
		if err != nil || e != epoch {
			return false
		}
	}
	if p.version != "" && !globMatch(p.version, version) {
		return false
	}
	if p.release != "" && !globMatch(p.release, release) {
		return false
	}
	if p.arch != "" && !globMatch(p.arch, pkg.Arch) {
		return false
	}
	return true
}

// allowsEveryVersion reports whether a reading leaves every version of the
// packages it matches available.
func (p nevraPattern) allowsEveryVersion() bool {
	return p.epoch == "" && (p.version == "" || p.version == "*") && (p.release == "" || p.release == "*")
}

func (d dnfVersionlock) bind(installed []Package) lockSet {
	var l dnfLocks
	for _, forms := range d {
		for _, p := range forms {
			l.names = append(l.names, p.name)
			if slices.ContainsFunc(installed, p.matches) {
				l.allowed = append(l.allowed, p)
				break
			}
		}
	}
	return l
}

// dnfLocks is a dnf4 store bound to the installed packages: the locked names,
// and the readings that matched an installed package.
type dnfLocks struct {
	names   []string
	allowed []nevraPattern
}

func (l dnfLocks) holds(pkg Package) bool {
	if pkg.Name == "" || !slices.ContainsFunc(l.names, func(n string) bool { return globMatch(n, pkg.Name) }) {
		return false
	}
	for _, p := range l.allowed {
		if p.allowsEveryVersion() && p.matches(pkg) {
			return false
		}
	}
	return true
}

// parseYumVersionlockList reads the store as the yum 3 plugin does. yum
// splits each entry with splitFilename and locks the name it returns, matched
// exactly and without regard to case. Only the epoch:version-release that
// follows stays available, and yum compares it as a string, so a glob there
// allows nothing and still holds the package.
//
// splitFilename expects name-version-release.arch, optionally with a leading
// `epoch:`, which is what `yum versionlock add` writes. It does not check the
// shape, so other entries give other names: `g03-globlock*` locks a package
// called `g03-globlock`, an entry in dnf's order (`name-epoch:version-...`)
// locks nothing, and `kernel` locks `kerne`.
func parseYumVersionlockList(content string) versionlockStore {
	out := yumVersionlock{}
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		entry := strings.TrimRightFunc(line, unicode.IsSpace)
		if entry[0] == '!' {
			continue
		}
		if name := yumEntryName(entry); name != "" {
			out[strings.ToLower(name)] = struct{}{}
		}
	}
	return out
}

// yumVersionlock is a yum 3 store: the lower-cased names it locks.
type yumVersionlock map[string]struct{}

func (y yumVersionlock) bind([]Package) lockSet {
	return y
}

func (y yumVersionlock) holds(pkg Package) bool {
	_, ok := y[strings.ToLower(pkg.Name)]
	return ok && pkg.Name != ""
}

// yumEntryName is the name rpmUtils.miscutils.splitFilename returns, kept to
// its Python slicing: a find that fails returns -1, and a slice ending at -1
// drops the last character.
func yumEntryName(entry string) string {
	s := strings.TrimSuffix(entry, ".rpm")
	archIndex := strings.LastIndexByte(s, '.')
	relIndex := strings.LastIndexByte(pySlice(s, 0, archIndex), '-')
	verIndex := strings.LastIndexByte(pySlice(s, 0, relIndex), '-')
	epochIndex := strings.IndexByte(s, ':')
	return pySlice(s, epochIndex+1, verIndex)
}

// pySlice is Python's s[i:j].
func pySlice(s string, i, j int) string {
	clamp := func(k int) int {
		if k < 0 {
			k += len(s)
		}
		return max(0, min(k, len(s)))
	}
	i, j = clamp(i), clamp(j)
	if i >= j {
		return ""
	}
	return s[i:j]
}

// versionlockTOML is the store dnf5 writes, which is a different format rather
// than a different path:
//
//	version = "1.0"
//
//	[[packages]]
//	name = "vim-minimal"
//	comment = "Added by 'versionlock add' command on 2026-08-23"
//
//	[[packages.conditions]]
//	key = "evr"
//	comparator = "="
//	value = "2:9.2.530-1.fc44"
//
// Only the name is needed: a lock pinned to a specific version still means the
// installed package is held. The exception is the entry `dnf versionlock
// exclude` writes, whose condition is `!=`: it keeps one version out and
// leaves the package free to update.
type versionlockTOML struct {
	Packages []struct {
		Name       string `toml:"name"`
		Conditions []struct {
			Comparator string `toml:"comparator"`
		} `toml:"conditions"`
	} `toml:"packages"`
}

func parseVersionlockTOML(raw []byte) lockedNames {
	var doc versionlockTOML
	if err := toml.Unmarshal(raw, &doc); err != nil {
		// A store that does not parse is not an empty store. Report it and
		// return nothing rather than claiming the host has no locks.
		log.Warn().Err(err).Msg("could not parse the dnf versionlock store, locks will not be reported")
		return nil
	}

	out := lockedNames{}
	for _, pkg := range doc.Packages {
		if pkg.Name == "" {
			continue
		}
		exclude := false
		for _, c := range pkg.Conditions {
			if c.Comparator == "!=" || c.Comparator == "<>" {
				exclude = true
			}
		}
		if !exclude {
			out[pkg.Name] = struct{}{}
		}
	}
	return out
}

// markPinned flags the packages a lock store holds. Called once per listing,
// so the store is read once rather than once per package. readErr is why the
// store could not be read: with StructuredErrors every package's pinned is
// that error; v13 reported nothing pinned.
func markPinned(pkgs []Package, locks lockSet, readErr error) []Package {
	if readErr != nil {
		if !plugin.StructuredErrors() {
			log.Warn().Err(readErr).Msg("could not read the package lock store, packages report not pinned")
			return pkgs
		}
		if errors.Is(readErr, iofs.ErrPermission) {
			readErr = llx.Forbidden(fmt.Errorf("cannot read the package lock store: %w", readErr))
		} else {
			readErr = fmt.Errorf("cannot read the package lock store: %w", readErr)
		}
		for i := range pkgs {
			pkgs[i].PinnedErr = readErr
		}
		return pkgs
	}
	if locks == nil {
		return pkgs
	}
	for i := range pkgs {
		if locks.holds(pkgs[i]) {
			pkgs[i].Pinned = true
		}
	}
	return pkgs
}
