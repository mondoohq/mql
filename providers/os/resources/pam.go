// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/pam"
	"go.mondoo.com/mql/types"
)

const (
	defaultPamConf = "/etc/pam.conf"
	defaultPamDir  = "/etc/pam.d"
	// solarisPamIncludeDir is where Solaris looks up an included PAM file
	// given by a relative name. see pam.conf(5) on Solaris 11.4
	solarisPamIncludeDir = "/usr/lib/security"
	// solarisPamMaxIncludeLevel: "32 levels of included PAM configuration
	// files are supported", pam.conf(5) on Solaris 11.4
	solarisPamMaxIncludeLevel = 32
)

// solarisPamTypes are the module types, in the order a Solaris stack lists
// them. Solaris resolves each type on its own (see solarisServiceEntries).
var solarisPamTypes = []string{"auth", "account", "session", "password"}

// isSolarisPam reports whether the target uses Solaris PAM: /etc/pam.conf
// is read before /etc/pam.d, every module type is looked up on its own and
// falls back to the "other" service, and includes resolve under
// /usr/lib/security.
func isSolarisPam(runtime *plugin.Runtime) bool {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return false
	}
	a := conn.Asset()
	return a != nil && a.Platform != nil && a.Platform.Name == "solaris"
}

// pamTypeKey is an entry's type as Solaris and Linux-PAM compare it
func pamTypeKey(e *mqlPamConfServiceEntry) string {
	return strings.ToLower(e.PamType.Data)
}

// pamServiceDirs lists the directories Linux-PAM reads a service's
// configuration from, in lookup order: the admin's /etc/pam.d, then the
// distribution defaults in /usr/lib/pam.d, then the pam.d of each vendor
// directory (see pamVendorDirs). The first file named after the service
// wins, so a file in /etc/pam.d shadows the vendor copy. see
// libpam/pam_handlers.c: _pam_open_config_file
func pamServiceDirs(vendorDirs []string) []string {
	dirs := []string{defaultPamDir, "/usr/lib/pam.d"}
	for _, d := range vendorDirs {
		dirs = append(dirs, d+"/pam.d")
	}
	return dirs
}

// isPamServiceDir reports whether the file lives directly in one of the
// per-service PAM directories of any Linux-PAM build, where the file name is
// the service name.
func isPamServiceDir(filePath string) bool {
	dir := filepath.Dir(filePath)
	return slices.Contains(pamServiceDirs(pamKnownVendorDirs), dir)
}

// serviceDirs returns the per-service PAM directories of this system.
func (s *mqlPamConf) serviceDirs() []string {
	s.dirsOnce.Do(func() {
		var fs afero.Fs
		if conn, ok := s.MqlRuntime.Connection.(shared.Connection); ok {
			fs = conn.FileSystem()
		}
		s.dirs = pamServiceDirs(pamVendorDirs(fs))
	})
	return s.dirs
}

// pamPathExists reports whether path exists on the target.
func pamPathExists(runtime *plugin.Runtime, path string) (bool, error) {
	raw, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return false, err
	}
	exist := raw.(*mqlFile).GetExists()
	return exist.Data, exist.Error
}

func initPamConf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' it must be a string")
		}

		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, nil, err
		}
		args["files"] = llx.ArrayData([]any{f}, types.Resource("file"))
		delete(args, "path")
	}

	return args, nil, nil
}

func (s *mqlPamConf) id() (string, error) {
	checksum := checksums.New
	for i := range s.Files.Data {
		path := s.Files.Data[i].(*mqlFile).Path.Data
		checksum = checksum.Add(path)
	}

	return checksum.String(), nil
}

func (se *mqlPamConfServiceEntry) id() (string, error) {
	ptype := se.PamType.Data
	mod := se.Module.Data
	s := se.Service.Data
	ln := se.LineNumber.Data
	lnstr := strconv.FormatInt(ln, 10)

	id := s + "/" + lnstr + "/" + ptype

	// for include mod is empty
	if mod != "" {
		id += "/" + mod
	}

	return id, nil
}

// exists reports whether any PAM configuration is present, checking the
// pam.d directories and the single-file pam.conf the same way files() selects
// between them. Unlike files() it never errors when nothing is found, so
// audits can guard PAM checks on hosts that ship no PAM configuration.
func (s *mqlPamConf) exists() (bool, error) {
	// The directories every Linux-PAM build reads, and pam.conf, come first:
	// on most systems one of them answers, and the vendor directories need
	// libpam read from the target to be known.
	fixed := append(pamServiceDirs(nil), defaultPamConf)
	found, err := s.anyPathExists(fixed)
	if err != nil || found {
		return found, err
	}
	var vendor []string
	for _, dir := range s.serviceDirs() {
		if !slices.Contains(fixed, dir) {
			vendor = append(vendor, dir)
		}
	}
	return s.anyPathExists(vendor)
}

func (s *mqlPamConf) anyPathExists(paths []string) (bool, error) {
	for _, path := range paths {
		exist, err := pamPathExists(s.MqlRuntime, path)
		if err != nil {
			return false, err
		}
		if exist {
			return true, nil
		}
	}
	return false, nil
}

// GetFiles is called when the user has not provided a custom path. Otherwise files are set in the init
// method and this function is never called then since the data is already cached.
func (s *mqlPamConf) files() ([]any, error) {
	// Linux-PAM uses the per-service directories when any of them exists and
	// ignores the legacy single-file /etc/pam.conf entirely; only when none
	// exists does it fall back to /etc/pam.conf. Within the directories it
	// loads the first file named after the service, in pamServiceDirs order.
	// We parse the same files PAM itself loads so audits reflect the
	// effective configuration rather than shadowed or dead files.
	// see https://web.archive.org/web/20191231062425/http://www.linux-pam.org/Linux-PAM-html/sag-configuration.html
	var res []any
	var leftover []bool
	seen := map[string]struct{}{}
	anyDir := false
	for _, dir := range s.serviceDirs() {
		exist, err := pamPathExists(s.MqlRuntime, dir)
		if err != nil {
			return nil, err
		}
		if !exist {
			continue
		}
		anyDir = true

		files, err := getSortedPathFiles(s.MqlRuntime, dir)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			service := strings.TrimPrefix(f.(*mqlFile).Path.Data, dir+"/")
			if _, ok := seen[service]; ok {
				continue
			}
			seen[service] = struct{}{}
			res = append(res, f)
			leftover = append(leftover, isPamLeftoverFile(service))
		}
	}

	solaris := isSolarisPam(s.MqlRuntime)
	if !anyDir {
		conf, err := getSortedPathFiles(s.MqlRuntime, defaultPamConf)
		if err != nil || !solaris {
			return conf, err
		}
		return s.addSolarisIncludedFiles(conf)
	}
	res, err := s.dropUnreferencedLeftovers(res, leftover)
	if err != nil || !solaris {
		return res, err
	}

	// Solaris reads /etc/pam.conf first, and a service's lines there take
	// precedence over its /etc/pam.d file, so pam.conf is never dead
	// configuration there. see pam.conf(5) on Solaris 11.4
	exist, err := pamPathExists(s.MqlRuntime, defaultPamConf)
	if err != nil {
		return nil, err
	}
	if exist {
		conf, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(defaultPamConf),
		})
		if err != nil {
			return nil, err
		}
		res = append([]any{conf}, res...)
	}
	return s.addSolarisIncludedFiles(res)
}

// addSolarisIncludedFiles appends the files that the include lines of the
// listed files name, and those that they include in turn. On Solaris a
// relative name is a file in /usr/lib/security, outside the pam.d directory,
// such as pam_authtok_common, which /etc/pam.d/other includes for the
// password checks of every service.
func (s *mqlPamConf) addSolarisIncludedFiles(files []any) ([]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	listed := make(map[string]bool, len(files))
	for _, f := range files {
		listed[f.(*mqlFile).Path.Data] = true
	}
	for i := 0; i < len(files) && len(files) < pamMaxIncludes; i++ {
		f := files[i].(*mqlFile)
		content := f.GetContent()
		if content.Error != nil {
			return nil, content.Error
		}
		for _, name := range solarisPamIncludeTargets(f.Path.Data, content.Data) {
			path := solarisPamIncludePath(name)
			if listed[path] {
				continue
			}
			listed[path] = true
			// a missing included file is reported by stack, which fails
			st, err := conn.FileSystem().Stat(path)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return nil, err
			}
			if !st.Mode().IsRegular() {
				continue
			}
			included, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
				"path": llx.StringData(path),
			})
			if err != nil {
				return nil, err
			}
			files = append(files, included)
		}
	}
	return files, nil
}

// solarisPamIncludePath is the file a Solaris include line names: an
// absolute path as it is, a relative one in /usr/lib/security.
func solarisPamIncludePath(name string) string {
	if strings.HasPrefix(name, "/") {
		return filepath.Clean(name)
	}
	return solarisPamIncludeDir + "/" + name
}

// solarisPamIncludeTargets returns the file names the include lines of a
// Solaris PAM file give, in either the /etc/pam.conf or the pam.d layout.
func solarisPamIncludeTargets(filePath, content string) []string {
	if !isPamSingleFileFormat(filePath, content) {
		return pamIncludeTargets(content)
	}
	var res []string
	for _, l := range parsePamConfLines(filePath, content) {
		if strings.EqualFold(l.entry.Control, "include") {
			res = append(res, l.entry.Module)
		}
	}
	return res
}

// dropUnreferencedLeftovers removes the files with a leftover name (see
// isPamLeftoverFile) that no other kept file includes. An include, substack
// or @include line of a kept file keeps the file it names, and so on
// through the files it keeps in turn.
func (s *mqlPamConf) dropUnreferencedLeftovers(files []any, leftover []bool) ([]any, error) {
	if !slices.Contains(leftover, true) {
		return files, nil
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.(*mqlFile).Path.Data
	}
	keep := slices.Clone(leftover)
	for i := range keep {
		keep[i] = !keep[i]
	}
	includes := func(i int) ([]string, error) {
		content := files[i].(*mqlFile).GetContent()
		if content.Error != nil {
			return nil, content.Error
		}
		return pamIncludeTargets(content.Data), nil
	}
	if err := pamKeepIncludedFiles(paths, keep, s.serviceDirs(), includes); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(files))
	for i, f := range files {
		if keep[i] {
			res = append(res, f)
		}
	}
	return res, nil
}

// pamKeepIncludedFiles marks as kept every file of paths that a kept file
// includes, until no more are added. includes returns the names the i-th
// file's include lines give, which are looked up in serviceDirs.
func pamKeepIncludedFiles(paths []string, keep []bool, serviceDirs []string, includes func(i int) ([]string, error)) error {
	index := make(map[string]int, len(paths))
	for i, p := range paths {
		index[p] = i
	}
	queue := []int{}
	for i, k := range keep {
		if k {
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		names, err := includes(i)
		if err != nil {
			return err
		}
		for _, name := range names {
			for _, candidate := range pamIncludeCandidates(name, serviceDirs) {
				j, ok := index[candidate]
				if ok && !keep[j] {
					keep[j] = true
					queue = append(queue, j)
				}
			}
		}
	}
	return nil
}

// pamIncludeCandidates lists the paths an include name may load: the name
// itself when absolute, else the name in each pam.d directory of serviceDirs.
func pamIncludeCandidates(name string, serviceDirs []string) []string {
	if strings.HasPrefix(name, "/") {
		return []string{filepath.Clean(name)}
	}
	res := make([]string, 0, len(serviceDirs))
	for _, dir := range serviceDirs {
		res = append(res, dir+"/"+name)
	}
	return res
}

// pamIncludeTargets returns the file names the include, substack and
// @include lines of a pam.d-format file give.
func pamIncludeTargets(content string) []string {
	var res []string
	for _, line := range pam.Lines(content) {
		entry, err := pam.ParseLine(line.Text)
		if err != nil || entry == nil {
			continue
		}
		switch {
		case entry.PamType == "@include":
			res = append(res, entry.Control)
		case strings.EqualFold(entry.Control, "include") || strings.EqualFold(entry.Control, "substack"):
			res = append(res, entry.Module)
		}
	}
	return res
}

// pamLeftoverSuffixes end the names of backups that package managers,
// pam-config and editors leave next to a PAM file: SUSE's pam-config keeps
// common-session.pam-config-backup when it rewrites common-session.
var pamLeftoverSuffixes = []string{
	".pam-config-backup",
	".rpmsave", ".rpmnew", ".rpmorig",
	".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".dpkg-tmp",
	".ucf-old", ".ucf-dist", ".ucf-new",
	".bak", ".orig", ".swp", "~",
}

// isPamLeftoverFile reports whether a file name in a pam.d directory is a
// backup or hidden file. PAM loads a service's file by the service name and
// an include by the name it gives, so no service runs these lines unless a
// listed file includes one by name.
func isPamLeftoverFile(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	for _, suffix := range pamLeftoverSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

type mqlPamConfInternal struct {
	aliasOnce    sync.Once
	aliasTargets map[string]bool
	dirsOnce     sync.Once
	dirs         []string
}

// aliasTargets returns the listed files that another listed file is a
// symlink to. Views that gather lines across services skip them, so a line
// is reported once, under the name services include it by: SUSE's
// pam-config makes common-session a link to common-session-pc, and services
// include common-session. files and entries still list both. Where links
// cannot be read, there are none.
func (s *mqlPamConf) pamAliasTargets() map[string]bool {
	s.aliasOnce.Do(func() {
		s.aliasTargets = map[string]bool{}
		conn, ok := s.MqlRuntime.Connection.(shared.Connection)
		if !ok {
			return
		}
		files := s.GetFiles()
		if files.Error != nil || len(files.Data) == 0 {
			return
		}
		paths := make([]string, len(files.Data))
		for i, f := range files.Data {
			paths[i] = f.(*mqlFile).Path.Data
		}
		links, err := readSymlinkTargets(conn, paths)
		if err != nil {
			log.Debug().Err(err).Msg("cannot read PAM file symlinks")
			return
		}
		for i, keep := range pamFilesWithoutLinkTargets(paths, links) {
			if !keep {
				s.aliasTargets[paths[i]] = true
			}
		}
	})
	return s.aliasTargets
}

// pamFilesWithoutLinkTargets reports which of paths to keep: all but those
// another of paths links to. links maps a symlink to its target as readlink
// prints it; a relative target is resolved against the link's directory.
func pamFilesWithoutLinkTargets(paths []string, links map[string]string) []bool {
	listed := make(map[string]bool, len(paths))
	for _, p := range paths {
		listed[p] = true
	}
	targets := map[string]bool{}
	for _, p := range paths {
		target, ok := links[p]
		if !ok || target == "" {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		target = filepath.Clean(target)
		if target != p && listed[target] {
			targets[target] = true
		}
	}
	keep := make([]bool, len(paths))
	for i, p := range paths {
		keep[i] = !targets[p]
	}
	return keep
}

func (s *mqlPamConf) content(files []any) (string, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)

	var res strings.Builder
	var notReadyError error = nil

	for i := range files {
		file := files[i].(*mqlFile)

		f, err := conn.FileSystem().Open(file.Path.Data)
		if err != nil {
			return "", err
		}

		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return "", err
		}

		res.WriteString(string(raw))
		res.WriteString("\n")
	}

	if notReadyError != nil {
		return "", notReadyError
	}

	return res.String(), nil
}

func (s *mqlPamConf) services(files []any) (map[string]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)

	contents := map[string]string{}
	var notReadyError error = nil

	for i := range files {
		file := files[i].(*mqlFile)

		f, err := conn.FileSystem().Open(file.Path.Data)
		if err != nil {
			return nil, err
		}

		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return nil, err
		}

		contents[file.Path.Data] = string(raw)
	}

	if notReadyError != nil {
		return nil, notReadyError
	}

	services := map[string]any{}
	for basename, content := range contents {
		settings := []any{}
		for _, l := range pam.Lines(content) {
			line := l.Text

			if idx := strings.Index(line, "#"); idx >= 0 {
				line = line[0:idx]
			}
			line = strings.Trim(line, " \t\r")

			if line != "" {
				settings = append(settings, line)
			}
		}
		services[basename] = settings
	}

	return services, nil
}

// canonicalizePamModuleName strips a leading path and `.so` suffix from a PAM
// module reference so callers can look modules up by short name. Case is
// preserved — PAM module names are conventionally lowercase, but we don't
// fold them.
func canonicalizePamModuleName(name string) string {
	if _, after, ok := strings.CutLast(name, "/"); ok {
		name = after
	}
	name = strings.TrimSuffix(name, ".so")
	return name
}

// aggregatePamParams merges `key=value` options from one or more service
// entries into a single dict. Bare options without `=` are stored with an
// empty string value so `params["use_authtok"] != null` works as an
// existence check. Later occurrences of the same key overwrite earlier
// ones, matching how PAM itself evaluates duplicate flags.
func aggregatePamParams(optionLists ...[]any) map[string]any {
	params := map[string]any{}
	for _, opts := range optionLists {
		for _, raw := range opts {
			token, ok := raw.(string)
			if !ok {
				continue
			}
			if token == "" {
				continue
			}
			if before, after, ok := strings.Cut(token, "="); ok {
				key := strings.ToLower(before)
				value := after
				params[key] = value
			} else {
				params[strings.ToLower(token)] = ""
			}
		}
	}
	return params
}

// params parses this entry's raw options into key/value pairs, applying the
// same rules as the aggregated pam.module.params (see aggregatePamParams).
func (se *mqlPamConfServiceEntry) params(options []any) (map[string]any, error) {
	return aggregatePamParams(options), nil
}

// isPamControlEnabled reports whether a PAM control acts on the module's
// result. A bracketed control does not only when every return value is
// ignored: `[default=ignore]` or `[success=ignore default=ignore]`. One
// value that jumps (`success=2`), returns (`ok`, `done`, `bad`, `die`) or
// resets is enough, so pam-auth-update's `[success=2 default=ignore]
// pam_unix.so` runs pam_unix on every authentication. A value the control
// does not name, with no `default=`, counts as `bad` in Linux-PAM.
// see libpam/pam_handlers.c: _pam_parse_control
func isPamControlEnabled(control string) bool {
	c := strings.TrimSpace(control)
	if c == "" {
		return false
	}
	if !strings.HasPrefix(c, "[") {
		// Bare controls: required, requisite, sufficient, optional,
		// substack, include all count as loaded.
		return true
	}
	hasDefault := false
	for tok := range strings.FieldsSeq(strings.Trim(c, "[]")) {
		value, action, ok := strings.Cut(strings.ToLower(tok), "=")
		if !ok {
			continue
		}
		if value == "default" {
			hasDefault = true
		}
		// `skip` is not a Linux-PAM action; it is kept as "ignore" as it
		// always was here.
		if action != "ignore" && action != "skip" {
			return true
		}
	}
	return !hasDefault
}

func initPamModule(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	nameRaw := args["name"]
	if nameRaw == nil {
		return args, nil, nil
	}
	name, ok := nameRaw.Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'name', it must be a string")
	}
	name = canonicalizePamModuleName(name)

	conf, err := CreateResource(runtime, "pam.conf", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	pamConf := conf.(*mqlPamConf)

	modules := pamConf.GetModules()
	if modules.Error != nil {
		return nil, nil, modules.Error
	}

	for _, m := range modules.Data {
		mod, ok := m.(*mqlPamModule)
		if !ok {
			continue
		}
		if mod.Name.Data == name {
			return nil, mod, nil
		}
	}

	// Module is not referenced by any service — return an empty husk.
	res, err := CreateResource(runtime, "pam.module", map[string]*llx.RawData{
		"name":    llx.StringData(name),
		"params":  llx.MapData(map[string]any{}, types.String),
		"enabled": llx.BoolData(false),
		"entries": llx.ArrayData([]any{}, types.Resource("pam.conf.serviceEntry")),
	})
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (m *mqlPamModule) id() (string, error) {
	return "pam.module/" + m.Name.Data, nil
}

// buildPamModules aggregates the given service entries by canonical module
// name and returns one pam.module resource per distinct module, in first-seen
// order. idScope namespaces the cache key: pass "" for the global view across
// all services, or a service name so a per-service module
// (e.g. pam.module/su/pam_wheel) does not collide with the global aggregation
// (pam.module/pam_wheel), which can have different enabled/params values.
//
// skip lists services whose lines are left out, the link targets of
// pamAliasTargets in the global view.
func buildPamModules(runtime *plugin.Runtime, entries map[string]any, idScope string, skip map[string]bool) ([]any, error) {
	// Collect entries grouped by canonical module name, preserving source
	// order across files for last-write-wins option aggregation.
	type moduleAgg struct {
		name       string
		entries    []any
		optionSets [][]any
		anyEnabled bool
	}

	byName := map[string]*moduleAgg{}
	order := []string{}

	// Iterate services in a stable order so the resulting []pam.module
	// list is deterministic across calls.
	serviceNames := make([]string, 0, len(entries))
	for svc := range entries {
		if skip[svc] {
			continue
		}
		serviceNames = append(serviceNames, svc)
	}
	sort.Strings(serviceNames)

	for _, svc := range serviceNames {
		raw := entries[svc]
		list, ok := raw.([]any)
		if !ok {
			continue
		}
		for _, e := range list {
			entry, ok := e.(*mqlPamConfServiceEntry)
			if !ok {
				continue
			}
			rawModule := entry.Module.Data
			if rawModule == "" || isPamIncludeEntry(entry) {
				// An include line names a file, not a module: skip it like
				// anything else that doesn't reference a real module.
				continue
			}
			name := canonicalizePamModuleName(rawModule)
			agg, ok := byName[name]
			if !ok {
				agg = &moduleAgg{name: name}
				byName[name] = agg
				order = append(order, name)
			}
			agg.entries = append(agg.entries, entry)
			agg.optionSets = append(agg.optionSets, entry.Options.Data)
			if isPamControlEnabled(entry.Control.Data) {
				agg.anyEnabled = true
			}
		}
	}

	out := make([]any, 0, len(order))
	for _, name := range order {
		agg := byName[name]
		params := aggregatePamParams(agg.optionSets...)
		modArgs := map[string]*llx.RawData{
			"name":    llx.StringData(agg.name),
			"params":  llx.MapData(params, types.String),
			"enabled": llx.BoolData(agg.anyEnabled),
			"entries": llx.ArrayData(agg.entries, types.Resource("pam.conf.serviceEntry")),
		}
		if idScope != "" {
			modArgs["__id"] = llx.StringData("pam.module/" + idScope + "/" + agg.name)
		}
		res, err := CreateResource(runtime, "pam.module", modArgs)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// isPamIncludeEntry reports whether the entry is an `@include`, `include` or
// `substack` line, whose module column names a PAM file.
func isPamIncludeEntry(e *mqlPamConfServiceEntry) bool {
	return e.PamType.Data == "@include" ||
		strings.EqualFold(e.Control.Data, "include") ||
		strings.EqualFold(e.Control.Data, "substack")
}

func (s *mqlPamConf) modules(entries map[string]any) ([]any, error) {
	return buildPamModules(s.MqlRuntime, entries, "", s.pamAliasTargets())
}

// initPamConfService selects a single PAM service by name and caches its
// parsed entries. The name matches the file PAM loads for the service (e.g.
// "su" -> /etc/pam.d/su, or /usr/lib/pam.d/su when only the distribution
// default exists) or the service column in the single-file /etc/pam.conf. When
// no such service is configured the resource is returned with an empty path
// and no entries rather than an error, so audits can branch on it cleanly.
func initPamConfService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	nameRaw := args["name"]
	if nameRaw == nil {
		return nil, nil, errors.New("pam.conf.service requires a 'name'")
	}
	name, ok := nameRaw.Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'name', it must be a string")
	}

	conf, err := CreateResource(runtime, "pam.conf", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	pamConf := conf.(*mqlPamConf)

	// No PAM configuration on this host: return an empty service rather than
	// erroring, mirroring pam.conf.exists, so audits don't blow up.
	exists := pamConf.GetExists()
	if exists.Error != nil {
		return nil, nil, exists.Error
	}
	if !exists.Data {
		args["name"] = llx.StringData(name)
		args["path"] = llx.StringData("")
		args["entries"] = llx.ArrayData([]any{}, types.Resource("pam.conf.serviceEntry"))
		return args, nil, nil
	}

	entries := pamConf.GetEntries()
	if entries.Error != nil {
		return nil, nil, entries.Error
	}

	if isSolarisPam(runtime) {
		path, serviceEntries := solarisServiceEntries(entries.Data, name)
		args["name"] = llx.StringData(name)
		args["path"] = llx.StringData(path)
		args["entries"] = llx.ArrayData(serviceEntries, types.Resource("pam.conf.serviceEntry"))
		return args, nil, nil
	}

	// entries is keyed by the <pam.d dir>/<name> file path, or by the bare
	// service name for single-file /etc/pam.conf. filepath.Base matches both.
	path := ""
	serviceEntries := []any{}
	for key, raw := range entries.Data {
		if filepath.Base(key) != name {
			continue
		}
		if list, ok := raw.([]any); ok {
			serviceEntries = list
		}
		if strings.Contains(key, "/") {
			path = key
		} else {
			path = defaultPamConf
		}
		break
	}

	args["name"] = llx.StringData(name)
	args["path"] = llx.StringData(path)
	args["entries"] = llx.ArrayData(serviceEntries, types.Resource("pam.conf.serviceEntry"))
	return args, nil, nil
}

// solarisServiceEntries returns the lines Solaris uses for a service from its
// own configuration, and the file they come from. Each module type is looked
// up on its own: the /etc/pam.conf lines naming the service and type when
// there are any, else those of /etc/pam.d/<name>. path is /etc/pam.conf when
// any line comes from there, else the pam.d file, empty when neither
// configures the service. entries is pam.conf.entries.
func solarisServiceEntries(entries map[string]any, name string) (string, []any) {
	conf, _ := entries[name].([]any)
	pamdPath := defaultPamDir + "/" + name
	pamd, hasPamd := entries[pamdPath].([]any)

	defined := map[string]bool{}
	for _, e := range conf {
		defined[pamTypeKey(e.(*mqlPamConfServiceEntry))] = true
	}
	res := slices.Clone(conf)
	for _, e := range pamd {
		if !defined[pamTypeKey(e.(*mqlPamConfServiceEntry))] {
			res = append(res, e)
		}
	}
	if res == nil {
		res = []any{}
	}

	switch {
	case len(conf) > 0:
		return defaultPamConf, res
	case hasPamd:
		return pamdPath, res
	default:
		return "", res
	}
}

// pamEntriesOfType returns the entries of list with the given type
func pamEntriesOfType(list []any, pamType string) []any {
	var res []any
	for _, raw := range list {
		if e, ok := raw.(*mqlPamConfServiceEntry); ok && pamTypeKey(e) == pamType {
			res = append(res, e)
		}
	}
	return res
}

func (s *mqlPamConfService) id() (string, error) {
	return "pam.conf.service/" + s.Name.Data, nil
}

func (s *mqlPamConfService) modules() (map[string]any, error) {
	entries := s.GetStack()
	if entries.Error != nil {
		return nil, entries.Error
	}

	// Scope the shared aggregator to this single service and key the result
	// by canonical module name so callers can write modules["pam_wheel"].
	scoped := map[string]any{s.Name.Data: entries.Data}
	mods, err := buildPamModules(s.MqlRuntime, scoped, s.Name.Data, nil)
	if err != nil {
		return nil, err
	}

	out := make(map[string]any, len(mods))
	for _, m := range mods {
		mod := m.(*mqlPamModule)
		out[mod.Name.Data] = mod
	}
	return out, nil
}

func (s *mqlPamConf) entries(files []any) (map[string]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)

	contents := map[string]string{}
	var notReadyError error = nil

	for i := range files {
		file := files[i].(*mqlFile)

		f, err := conn.FileSystem().Open(file.Path.Data)
		if err != nil {
			return nil, err
		}

		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return nil, err
		}

		contents[file.Path.Data] = string(raw)
	}

	if notReadyError != nil {
		return nil, notReadyError
	}

	// On Solaris an included file can have the /etc/pam.conf layout, with
	// lines for several services. It is keyed by its path, so its lines
	// are not taken for those of /etc/pam.conf.
	solaris := isSolarisPam(s.MqlRuntime)
	services := map[string]any{}
	for filePath, content := range contents {
		keyByPath := solaris && filePath != defaultPamConf
		if err := parsePamFile(s.MqlRuntime, filePath, content, isPamSingleFileFormat(filePath, content), keyByPath, services); err != nil {
			return nil, err
		}
	}

	return services, nil
}

// isPamSingleFileFormat reports whether a PAM file uses the legacy
// /etc/pam.conf layout, where every line starts with the service name, rather
// than the pam.d layout, where it starts with the type. A file in a pam.d
// directory is always pam.d format. Any other file, such as one passed to
// pam.conf("<path>") or an authselect profile template, is judged by where
// its lines put the type: first means pam.d format, second the single file.
// Lines with neither, such as authselect's `{imply ...}` directives, do not
// count.
func isPamSingleFileFormat(filePath, content string) bool {
	if isPamServiceDir(filePath) {
		return false
	}
	typeFirst, typeSecond := 0, 0
	for _, line := range pam.Lines(content) {
		fields := strings.Fields(pam.StripComments(line.Text))
		switch {
		case len(fields) == 0:
		case fields[0] == "@include" || pam.IsType(fields[0]):
			typeFirst++
		case len(fields) > 1 && pam.IsType(fields[1]):
			typeSecond++
		}
	}
	return typeFirst <= typeSecond
}

// parsePamFile parses one PAM file into service entries, appended to
// services. A pam.d-format file is one service keyed by its path; a
// single-file /etc/pam.conf groups lines by the service in its first column,
// unless keyByPath puts all of its lines under its path.
func parsePamFile(runtime *plugin.Runtime, filePath, content string, singleFile, keyByPath bool, services map[string]any) error {
	if !singleFile || keyByPath {
		// Preserve the empty-service key so e.g.
		// pam.conf.entries["/etc/pam.d/su"] stays an empty list rather
		// than null when the file has no parsable entries.
		if _, ok := services[filePath]; !ok {
			services[filePath] = []any{}
		}
	}

	var lines []pamConfLine
	if singleFile {
		lines = parsePamConfLines(filePath, content)
	} else {
		lines = parsePamDLines(filePath, content)
	}
	for _, l := range lines {
		service := filePath
		if singleFile && !keyByPath {
			service = l.service
		}
		pamEntry, err := CreateResource(runtime, "pam.conf.serviceEntry", pamServiceEntryArgs(service, l.number, l.entry))
		if err != nil {
			return err
		}
		list, _ := services[service].([]any)
		services[service] = append(list, pamEntry.(*mqlPamConfServiceEntry))
	}
	return nil
}

// pamConfLine is one parsed line of a PAM file. service is the first column
// of a file in the /etc/pam.conf layout, empty for the pam.d layout. number
// is zero-based.
type pamConfLine struct {
	service string
	number  int
	entry   *pam.PamLine
}

// parsePamConfLines parses a file in the /etc/pam.conf layout, where every
// line starts with the service name.
func parsePamConfLines(filePath, content string) []pamConfLine {
	var res []pamConfLine
	for _, l := range pam.Lines(content) {
		fields := strings.Fields(pam.StripComments(l.Text))
		if len(fields) < 2 {
			// Blank/comment line or one with no module reference.
			continue
		}
		if entry := parsePamLine(filePath, l.Number, strings.Join(fields[1:], " ")); entry != nil {
			res = append(res, pamConfLine{service: fields[0], number: l.Number, entry: entry})
		}
	}
	return res
}

// parsePamDLines parses a file in the pam.d layout, where every line starts
// with the type.
func parsePamDLines(filePath, content string) []pamConfLine {
	var res []pamConfLine
	for _, l := range pam.Lines(content) {
		if entry := parsePamLine(filePath, l.Number, l.Text); entry != nil {
			res = append(res, pamConfLine{number: l.Number, entry: entry})
		}
	}
	return res
}

// parsePamLine parses one line without its service column, nil for a blank
// or comment line and for a malformed one.
func parsePamLine(filePath string, number int, line string) *pam.PamLine {
	entry, err := pam.ParseLine(line)
	if err != nil {
		// A single malformed line must not abort parsing of the whole
		// PAM configuration. Log it and continue with the rest, like
		// the other config parsers in this package do.
		log.Warn().Err(err).Str("path", filePath).Int("line", number+1).Msg("skipping malformed PAM line")
		return nil
	}
	// empty lines parse as empty object
	return entry
}

// pamServiceEntryArgs are the fields of the pam.conf.serviceEntry for one
// parsed line. lineNumber is zero-based.
func pamServiceEntryArgs(service string, lineNumber int, entry *pam.PamLine) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"service":       llx.StringData(service),
		"lineNumber":    llx.IntData(int64(lineNumber)), // Used for ID
		"pamType":       llx.StringData(entry.PamType),
		"ignoreMissing": llx.BoolData(entry.IgnoreMissing),
		"control":       llx.StringData(entry.Control),
		"module":        llx.StringData(entry.Module),
		"options":       llx.ArrayData(entry.Options, types.String),
	}
}

const (
	// pamMaxIncludeLevel is Linux-PAM's PAM_SUBSTACK_MAX_LEVEL: a service
	// whose includes nest this deep fails to load.
	pamMaxIncludeLevel = 16
	// pamMaxIncludes caps the include lines one stack expands. Nesting is
	// capped, fan-out is not: a file including another twice per level would
	// expand 2^16 times. Stock configurations expand around ten.
	pamMaxIncludes = 1000
	// pamMaxIncludedFileSize caps an included file read outside the files
	// pam.conf lists.
	pamMaxIncludedFileSize = 1 << 20
)

// pamStack expands the include lines of one service into the entries PAM
// runs. see libpam/pam_handlers.c: _pam_parse_conf_file, _pam_load_conf_file
type pamStack struct {
	runtime *plugin.Runtime
	// entries is pam.conf.entries keyed by file path, plus the files load
	// read itself; nil until the first include needs it
	entries map[string]any
	// includes counts the include lines expanded so far
	includes int
	// dirs are the per-service PAM directories, set with entries
	dirs []string
	// solarisService is set for Solaris, where an included file in the
	// /etc/pam.conf layout contributes the lines naming this service
	solarisService string
	// solarisFiles caches the included files read on Solaris, by path
	solarisFiles map[string]string
}

// files returns the parsed files known so far, reading pam.conf.entries on
// first use.
func (p *pamStack) files() (map[string]any, error) {
	if p.entries != nil {
		return p.entries, nil
	}
	conf, err := CreateResource(p.runtime, "pam.conf", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := conf.(*mqlPamConf).GetEntries()
	if all.Error != nil {
		return nil, all.Error
	}
	p.dirs = conf.(*mqlPamConf).serviceDirs()
	// a copy, so the files load reads do not show up in pam.conf.entries
	p.entries = make(map[string]any, len(all.Data))
	maps.Copy(p.entries, all.Data)
	return p.entries, nil
}

// expand returns the entries PAM runs for list, read from file path. filter
// is the type an `include` or `substack` line restricts the included file to
// ("" for every type). An `@include` line keeps the filter it is read under,
// so an `@include` inside an `auth include` still brings in only auth lines.
func (p *pamStack) expand(path string, list []any, filter string, level int) ([]any, error) {
	out := []any{}
	for _, raw := range list {
		e, ok := raw.(*mqlPamConfServiceEntry)
		if !ok {
			continue
		}
		var target, subFilter string
		switch {
		case e.PamType.Data == "@include":
			target, subFilter = e.Control.Data, filter
		case filter != "" && !strings.EqualFold(e.PamType.Data, filter):
			continue
		case strings.EqualFold(e.Control.Data, "include") || strings.EqualFold(e.Control.Data, "substack"):
			target, subFilter = e.Module.Data, strings.ToLower(e.PamType.Data)
		default:
			out = append(out, e)
			continue
		}

		src, maxLevel := path, pamMaxIncludeLevel
		if p.solarisService != "" {
			// a Solaris stack mixes the lines of several files
			src, maxLevel = e.Service.Data, solarisPamMaxIncludeLevel
			if !strings.HasPrefix(src, "/") {
				src = defaultPamConf
			}
		}
		if level+1 >= maxLevel {
			return nil, fmt.Errorf("%s: PAM includes nest more than %d levels deep", src, maxLevel)
		}
		p.includes++
		if p.includes > pamMaxIncludes {
			return nil, fmt.Errorf("%s: more than %d PAM include lines to expand", src, pamMaxIncludes)
		}
		var includedPath string
		var included []any
		var err error
		if p.solarisService != "" {
			includedPath, included, err = p.loadSolaris(target, subFilter)
		} else {
			includedPath, included, err = p.load(target)
		}
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", src, e.LineNumber.Data+1, err)
		}
		expanded, err := p.expand(includedPath, included, subFilter, level+1)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
	}
	return out, nil
}

// load returns the path and parsed entries of an included file. An absolute
// name is that file; a relative one is looked up in the pam.d directories in
// the order PAM uses (see _pam_open_config_file). Files pam.conf already
// parsed are reused; any other, such as one outside the pam.d directories, is
// read here.
func (p *pamStack) load(name string) (string, []any, error) {
	known, err := p.files()
	if err != nil {
		return "", nil, err
	}
	candidates := []string{name}
	if !strings.HasPrefix(name, "/") {
		candidates = candidates[:0]
		for _, dir := range p.dirs {
			candidates = append(candidates, dir+"/"+name)
		}
	}
	for _, path := range candidates {
		if list, ok := known[path].([]any); ok {
			return path, list, nil
		}
		raw, err := p.readIncluded(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return "", nil, err
		}
		parsed := map[string]any{}
		if err := parsePamFile(p.runtime, path, raw, false, false, parsed); err != nil {
			return "", nil, err
		}
		list, _ := parsed[path].([]any)
		known[path] = list
		return path, list, nil
	}
	return "", nil, llx.NotFound(fmt.Errorf("included PAM file %s not found", name))
}

// readIncluded reads an included file outside the files pam.conf lists.
// Only a regular file is read, and only up to a size: an include naming
// /dev/zero or a FIFO would otherwise never finish reading.
func (p *pamStack) readIncluded(path string) (string, error) {
	conn := p.runtime.Connection.(shared.Connection)
	st, err := conn.FileSystem().Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("included PAM file %s is not a regular file", path)
	}
	f, err := conn.FileSystem().Open(path)
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(f, pamMaxIncludedFileSize+1))
	f.Close()
	if err != nil {
		return "", err
	}
	if len(raw) > pamMaxIncludedFileSize {
		return "", fmt.Errorf("included PAM file %s is larger than %d bytes", path, pamMaxIncludedFileSize)
	}
	return string(raw), nil
}

// loadSolaris returns the path and the lines of type pamType that a Solaris
// include line brings in. The file can have the pam.d layout, then its lines
// of that type count, or the /etc/pam.conf layout, then those naming the
// service, or, when none does for that type, those naming "other". Its
// entries are keyed by its path, as in pam.conf.entries.
func (p *pamStack) loadSolaris(name, pamType string) (string, []any, error) {
	path := solarisPamIncludePath(name)
	raw, ok := p.solarisFiles[path]
	if !ok {
		var err error
		raw, err = p.readIncluded(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return "", nil, llx.NotFound(fmt.Errorf("included PAM file %s not found", path))
			}
			return "", nil, err
		}
		if p.solarisFiles == nil {
			p.solarisFiles = map[string]string{}
		}
		p.solarisFiles[path] = raw
	}

	if !isPamSingleFileFormat(path, raw) {
		parsed := map[string]any{}
		if err := parsePamFile(p.runtime, path, raw, false, false, parsed); err != nil {
			return "", nil, err
		}
		list, _ := parsed[path].([]any)
		return path, pamEntriesOfType(list, pamType), nil
	}

	lines := parsePamConfLines(path, raw)
	selected := solarisSelectLines(lines, p.solarisService, pamType)
	if len(selected) == 0 {
		selected = solarisSelectLines(lines, "other", pamType)
	}
	res := make([]any, 0, len(selected))
	for _, l := range selected {
		e, err := CreateResource(p.runtime, "pam.conf.serviceEntry", pamServiceEntryArgs(path, l.number, l.entry))
		if err != nil {
			return "", nil, err
		}
		res = append(res, e)
	}
	return path, res, nil
}

// solarisSelectLines returns the lines of an /etc/pam.conf-layout file that
// name the service and have the type
func solarisSelectLines(lines []pamConfLine, service, pamType string) []pamConfLine {
	var res []pamConfLine
	for _, l := range lines {
		if l.service == service && strings.EqualFold(l.entry.PamType, pamType) {
			res = append(res, l)
		}
	}
	return res
}

func (s *mqlPamConfService) stack() ([]any, error) {
	entries := s.GetEntries()
	if entries.Error != nil {
		return nil, entries.Error
	}
	if isSolarisPam(s.MqlRuntime) {
		return s.solarisStack(entries.Data)
	}
	p := &pamStack{runtime: s.MqlRuntime}
	return p.expand(s.Path.Data, entries.Data, "", 0)
}

// solarisStack expands the stack Solaris runs for the service: for each
// module type the service's own lines of that type (see
// solarisServiceEntries), or, when it has none, those of the "other"
// service, with includes expanded.
func (s *mqlPamConfService) solarisStack(own []any) ([]any, error) {
	p := &pamStack{runtime: s.MqlRuntime, solarisService: s.Name.Data}
	known, err := p.files()
	if err != nil {
		return nil, err
	}
	_, other := solarisServiceEntries(known, "other")
	out := []any{}
	for _, t := range solarisPamTypes {
		list := pamEntriesOfType(own, t)
		if len(list) == 0 {
			list = pamEntriesOfType(other, t)
		}
		expanded, err := p.expand("", list, t, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
	}
	return out, nil
}
