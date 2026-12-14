// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Inventory is the parsed static inventory of a project: which hosts and groups
// exist and the variables that apply to them (including group_vars/host_vars).
// Dynamic inventory (plugin configs and inventory scripts) is not parsed,
// since its hosts are only known once Ansible runs it.
type Inventory struct {
	Groups []*InventoryGroup
	Hosts  []*InventoryHost

	// Err joins the errors of inventory and variable files that exist but do
	// not decode. The groups and hosts are incomplete when it is set.
	Err error
}

// InventoryGroup is a named group of hosts.
type InventoryGroup struct {
	Name     string
	Hosts    []string
	Children []string
	Vars     map[string]any
}

// InventoryHost is a named host and the variables that apply to it.
type InventoryHost struct {
	Name   string
	Groups []string
	Vars   map[string]any
}

// inventoryBuilder accumulates groups and hosts as files are parsed, keeping
// each unique by name so INI, YAML, and group_vars/host_vars overlays merge.
type inventoryBuilder struct {
	groups map[string]*InventoryGroup
	hosts  map[string]*InventoryHost
}

func newInventoryBuilder() *inventoryBuilder {
	return &inventoryBuilder{
		groups: map[string]*InventoryGroup{},
		hosts:  map[string]*InventoryHost{},
	}
}

func (b *inventoryBuilder) group(name string) *InventoryGroup {
	g, ok := b.groups[name]
	if !ok {
		g = &InventoryGroup{Name: name, Vars: map[string]any{}}
		b.groups[name] = g
	}
	return g
}

func (b *inventoryBuilder) host(name string) *InventoryHost {
	h, ok := b.hosts[name]
	if !ok {
		h = &InventoryHost{Name: name, Vars: map[string]any{}}
		b.hosts[name] = h
	}
	return h
}

func (b *inventoryBuilder) addHostToGroup(group, host string) {
	g := b.group(group)
	if !slices.Contains(g.Hosts, host) {
		g.Hosts = append(g.Hosts, host)
	}
	h := b.host(host)
	if !slices.Contains(h.Groups, group) {
		h.Groups = append(h.Groups, group)
	}
}

func (b *inventoryBuilder) result() *Inventory {
	inv := &Inventory{}
	names := make([]string, 0, len(b.groups))
	for n := range b.groups {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		g := b.groups[n]
		sort.Strings(g.Hosts)
		sort.Strings(g.Children)
		inv.Groups = append(inv.Groups, g)
	}

	hostNames := make([]string, 0, len(b.hosts))
	for n := range b.hosts {
		hostNames = append(hostNames, n)
	}
	sort.Strings(hostNames)
	for _, n := range hostNames {
		h := b.hosts[n]
		sort.Strings(h.Groups)
		inv.Hosts = append(inv.Hosts, h)
	}
	return inv
}

// loadInventory discovers and parses the project's static inventory plus
// group_vars/ and host_vars/. Returns nil when nothing inventory-related exists.
func loadInventory(root string) (*Inventory, error) {
	b := newInventoryBuilder()
	found := false
	var errs []error

	sources := inventorySources(root)
	for _, src := range sources {
		data, err := os.ReadFile(src)
		if err != nil || isVaultEncrypted(data) || !isStaticInventory(src, data) {
			continue
		}
		found = true
		if isINIInventory(data) {
			parseINIInventory(b, data)
		} else if err := parseYAMLInventory(b, data); err != nil {
			// Keep the other files' hosts and report this one's error
			// instead of dropping it silently.
			errs = append(errs, parseError(src, err))
		}
	}

	// group_vars/ and host_vars/ live beside each inventory source and at the
	// project root, where the playbooks are. Ansible applies the
	// inventory-adjacent ones first and lets the playbook-adjacent ones
	// override them, so the root goes last.
	var varBases []string
	for _, src := range sources {
		dir := filepath.Dir(src)
		if dir != root && !slices.Contains(varBases, dir) {
			varBases = append(varBases, dir)
		}
	}
	sort.Strings(varBases)
	varBases = append(varBases, root)

	// Ansible only reads the variable files of hosts and groups that are in
	// the inventory; a host_vars/<name> file for an unknown host adds no
	// host. The implicit `all` group always exists.
	groupNames := sortedKeys(b.groups)
	if !slices.Contains(groupNames, "all") {
		groupNames = append(groupNames, "all")
	}
	hostNames := sortedKeys(b.hosts)
	for _, base := range varBases {
		applied, varErrs := applyVarsDir(root, filepath.Join(base, "group_vars"), groupNames, b.groupVars)
		found = found || applied
		errs = append(errs, varErrs...)
		applied, varErrs = applyVarsDir(root, filepath.Join(base, "host_vars"), hostNames, b.hostVars)
		found = found || applied
		errs = append(errs, varErrs...)
	}

	if !found {
		return nil, nil
	}
	inv := b.result()
	inv.Err = errors.Join(errs...)
	return inv, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// inventorySources returns candidate inventory files: conventional filenames at
// the root, plus every file inside an inventory/ directory. Files whose real
// path escapes the project root (via a symlink) are dropped.
func inventorySources(root string) []string {
	var sources []string
	add := func(p string) {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && withinRoot(root, p) {
			sources = append(sources, p)
		}
	}
	for _, name := range []string{
		"inventory", "inventory.ini", "inventory.yml", "inventory.yaml",
		"hosts", "hosts.ini", "hosts.yml", "hosts.yaml",
	} {
		add(filepath.Join(root, name))
	}
	invDir := filepath.Join(root, "inventory")
	if fi, err := os.Stat(invDir); err == nil && fi.IsDir() {
		entries, _ := os.ReadDir(invDir)
		for _, e := range entries {
			if !e.IsDir() {
				add(filepath.Join(invDir, e.Name()))
			}
		}
	}
	return sources
}

// inventoryIgnoreExts are the extensions Ansible skips in an inventory
// directory by default (INVENTORY_IGNORE_EXTS), so a README.md beside the
// inventory files is not read as a list of hosts.
var inventoryIgnoreExts = []string{".pyc", ".pyo", ".swp", ".bak", "~", ".rpm", ".md", ".txt", ".rst", ".orig", ".cfg", ".retry"}

// isStaticInventory reports whether an inventory source holds static
// inventory that can be parsed without running anything. It rejects:
//   - files Ansible ignores by extension (INVENTORY_IGNORE_EXTS),
//   - inventory scripts (a `#!` shebang), whose hosts only exist once the
//     script runs,
//   - inventory plugin configs, a YAML mapping with a top-level `plugin:` key
//     (for example `plugin: amazon.aws.aws_ec2`), whose hosts come from an API.
//
// Ansible's own yaml inventory plugin refuses a file with a `plugin` key for
// the same reason.
func isStaticInventory(path string, data []byte) bool {
	name := filepath.Base(path)
	for _, ext := range inventoryIgnoreExts {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	if strings.HasPrefix(string(data), "#!") {
		return false
	}
	return !isInventoryPluginConfig(data)
}

func isInventoryPluginConfig(data []byte) bool {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false
	}
	_, ok := doc["plugin"].(string)
	return ok
}

// isINIInventory heuristically distinguishes an INI inventory from a YAML one:
// INI inventories open with a `[section]` header or bare host lines, whereas
// YAML inventories use `key:` mappings.
func isINIInventory(data []byte) bool {
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// A YAML document marker (--- / ...) can only start a YAML inventory;
		// INI has no such construct. Skip it so classification keys off the
		// first real content line (e.g. an `all:` mapping) rather than
		// mistaking `---` for a bare INI host line.
		if line == "---" || line == "..." {
			return false
		}
		if strings.HasPrefix(line, "[") {
			return true
		}
		// A YAML inventory's first meaningful line is a `key:` mapping.
		if strings.HasSuffix(line, ":") || strings.Contains(line, ": ") {
			return false
		}
		return true // a bare host line — INI style
	}
	return false
}

// iniSectionPattern is the section header of an INI inventory, as Ansible's
// ini inventory plugin matches it: `[name]` or `[name:type]`, optionally
// followed by a comment.
var iniSectionPattern = regexp.MustCompile(`^\[([^:\]\s]+)(?::(\w+))?\]\s*(?:#.*)?$`)

// parseINIInventory parses Ansible's INI inventory format, including
// `[group:vars]` and `[group:children]` sections and inline `key=value` host
// variables.
func parseINIInventory(b *inventoryBuilder, data []byte) {
	section := "ungrouped"
	sectionType := "hosts"

	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		if m := iniSectionPattern.FindStringSubmatch(line); m != nil {
			section, sectionType = m[1], "hosts"
			if m[2] != "" {
				sectionType = m[2]
			}
			b.group(section) // ensure empty groups still appear
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			// Ansible rejects a malformed section header, for example one
			// with a space in the group name. Don't read it as a host.
			continue
		}

		switch sectionType {
		case "vars":
			if k, v, ok := splitKV(line, "="); ok {
				b.group(section).Vars[k] = parseINIValue(v)
			}
		case "children":
			child := strings.Fields(line)[0]
			g := b.group(section)
			if !slices.Contains(g.Children, child) {
				g.Children = append(g.Children, child)
			}
			b.group(child)
		default:
			parseINIHostLine(b, section, line)
		}
	}
}

// parseINIHostLine adds the hosts of one INI host line to a group. The line is
// split like a shell command line (quotes group words, `#` starts a comment),
// as Ansible does. The first word is a host pattern, which may carry a port
// (`db:5432`) and numeric or alphabetic ranges (`web[01:10].example.com`);
// the rest are `key=value` host variables.
func parseINIHostLine(b *inventoryBuilder, group, line string) {
	tokens := shlexSplit(line, true)
	if len(tokens) == 0 {
		return
	}
	hosts, port := expandHostPattern(tokens[0])
	for _, host := range hosts {
		b.addHostToGroup(group, host)
		vars := b.host(host).Vars
		if port != nil {
			vars["ansible_port"] = *port
		}
		for _, f := range tokens[1:] {
			if k, v, ok := strings.Cut(f, "="); ok {
				vars[k] = parseINIValue(v)
			}
		}
	}
}

// parseINIValue converts an INI inventory value the way Ansible does with
// Python's literal_eval: integers, floats, True, False and None become typed
// values, a quoted string loses its quotes, and anything else stays text.
func parseINIValue(v string) any {
	v = strings.TrimSpace(v)
	switch v {
	case "True":
		return true
	case "False":
		return false
	case "None":
		return nil
	}
	if isPythonInt(v) {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	if isPythonFloat(v) {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] && !strings.ContainsRune(v[1:len(v)-1], rune(v[0])) {
		return v[1 : len(v)-1]
	}
	return v
}

// isPythonInt reports whether s is a decimal integer literal: an optional
// sign and digits, without the leading zero Python rejects.
func isPythonInt(s string) bool {
	digits := strings.TrimLeft(s, "+-")
	if digits == "" || len(s)-len(digits) > 1 {
		return false
	}
	if len(digits) > 1 && digits[0] == '0' {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isPythonFloat reports whether s is a decimal float literal such as 1.5,
// -0.25 or 1e3. Words Go parses as floats (inf, nan) are not, and neither are
// bare digits, which are an integer or, with a leading zero, text.
func isPythonFloat(s string) bool {
	if !strings.ContainsAny(s, ".eE") {
		return false
	}
	hasDigit := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '.' || r == 'e' || r == 'E' || r == '+' || r == '-':
		default:
			return false
		}
	}
	return hasDigit
}

// maxHostRangeExpansion bounds how many hosts one range pattern expands to,
// so a pattern such as `h[0:99999999]` cannot exhaust memory.
const maxHostRangeExpansion = 100000

// expandHostPattern splits an inventory host pattern into its host names and
// optional port, as Ansible's inventory plugins do. A port follows the last
// colon (`db.example.com:5432`, `[2001:db8::1]:22`); a bare IPv6 address has
// none. Ranges in brackets expand to one host each.
func expandHostPattern(pattern string) ([]string, *int64) {
	host, port := splitHostPort(pattern)
	hosts, ok := expandHostRange(host, maxHostRangeExpansion)
	if !ok {
		hosts = []string{host}
	}
	return hosts, port
}

func splitHostPort(pattern string) (string, *int64) {
	// [ipv6]:port
	if strings.HasPrefix(pattern, "[") {
		if end := strings.LastIndex(pattern, "]:"); end > 0 {
			inner := pattern[1:end]
			if strings.Count(inner, ":") >= 2 {
				if port, ok := parsePort(pattern[end+2:]); ok {
					return inner, &port
				}
			}
		}
	}
	// host:port, where the colon is outside any range brackets and the host
	// has no other colon (else it is an IPv6 address without a port).
	depth := 0
	colons := []int{}
	for i, r := range pattern {
		switch r {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 {
				colons = append(colons, i)
			}
		}
	}
	if len(colons) == 1 {
		if port, ok := parsePort(pattern[colons[0]+1:]); ok {
			return pattern[:colons[0]], &port
		}
	}
	return pattern, nil
}

func parsePort(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

const asciiLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// expandHostRange expands the `[begin:end]` or `[begin:end:step]` ranges of a
// host name, following Ansible's expand_hostname_range: numeric bounds with a
// leading zero are zero-padded to their width, single letters expand
// alphabetically, and several ranges multiply. A name without a range is
// returned as is. The second result is false for a malformed range or one
// that expands to more than limit names.
func expandHostRange(name string, limit int) ([]string, bool) {
	open := strings.IndexByte(name, '[')
	if open < 0 {
		return []string{name}, true
	}
	closing := strings.IndexByte(name[open:], ']')
	if closing < 0 {
		return []string{name}, true
	}
	closing += open
	head, nrange, tail := name[:open], name[open+1:closing], name[closing+1:]
	bounds := strings.Split(nrange, ":")
	if len(bounds) != 2 && len(bounds) != 3 {
		// Brackets without a range, such as an IPv6 address.
		return []string{name}, len(bounds) == 1
	}
	beg, end := bounds[0], bounds[1]
	step := 1
	if len(bounds) == 3 {
		n, err := strconv.Atoi(bounds[2])
		if err != nil || n <= 0 {
			return nil, false
		}
		step = n
	}
	if beg == "" {
		beg = "0"
	}
	if end == "" {
		return nil, false
	}

	var seq []string
	if ib, ie := strings.Index(asciiLetters, beg), strings.Index(asciiLetters, end); len(beg) == 1 && len(end) == 1 && ib >= 0 && ie >= 0 {
		if ib > ie {
			return nil, false
		}
		for i := ib; i <= ie; i += step {
			seq = append(seq, asciiLetters[i:i+1])
		}
	} else {
		width := 0
		if beg[0] == '0' && len(beg) > 1 {
			if len(beg) != len(end) {
				return nil, false
			}
			width = len(beg)
		}
		// Ansible's ranges are unsigned digits. Without a sign both bounds
		// are non-negative, so e-b can't overflow, and iterating by count
		// keeps b+n*step at or below e.
		if !isDigits(beg) || !isDigits(end) {
			return nil, false
		}
		b, err1 := strconv.Atoi(beg)
		e, err2 := strconv.Atoi(end)
		if err1 != nil || err2 != nil || b > e || (e-b)/step >= limit {
			return nil, false
		}
		count := (e-b)/step + 1
		for n := 0; n < count; n++ {
			s := strconv.Itoa(b + n*step)
			for len(s) < width {
				s = "0" + s
			}
			seq = append(seq, s)
		}
	}

	var out []string
	for _, part := range seq {
		expanded, ok := expandHostRange(head+part+tail, limit-len(out))
		if !ok || len(out)+len(expanded) > limit {
			return nil, false
		}
		out = append(out, expanded...)
	}
	return out, true
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseYAMLInventory parses Ansible's YAML inventory format, recursing through
// nested `children`. Keys are visited in sorted order, so when a host appears
// in several groups with conflicting variables the result is the same on
// every load.
func parseYAMLInventory(b *inventoryBuilder, data []byte) error {
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	for _, name := range sortedKeys(root) {
		walkYAMLGroup(b, name, root[name], 0)
	}
	return nil
}

// maxInventoryDepth bounds the recursion through nested `children`.
const maxInventoryDepth = 64

func walkYAMLGroup(b *inventoryBuilder, name string, body any, depth int) {
	g := b.group(name)
	m, ok := body.(map[string]any)
	if !ok || depth > maxInventoryDepth {
		return
	}

	switch hosts := m["hosts"].(type) {
	case map[string]any:
		for _, pattern := range sortedKeys(hosts) {
			names, port := expandHostPattern(pattern)
			for _, host := range names {
				b.addHostToGroup(name, host)
				if port != nil {
					b.host(host).Vars["ansible_port"] = *port
				}
				if vars, ok := hosts[pattern].(map[string]any); ok {
					maps.Copy(b.host(host).Vars, vars)
				}
			}
		}
	case []any:
		// Ansible also accepts a `hosts:` list (each element a hostname with
		// no per-host vars); a map type-assertion alone silently dropped them.
		for _, hv := range hosts {
			if pattern, ok := hv.(string); ok && pattern != "" {
				names, port := expandHostPattern(pattern)
				for _, host := range names {
					b.addHostToGroup(name, host)
					if port != nil {
						b.host(host).Vars["ansible_port"] = *port
					}
				}
			}
		}
	}

	if vars, ok := m["vars"].(map[string]any); ok {
		maps.Copy(g.Vars, vars)
	}

	if children, ok := m["children"].(map[string]any); ok {
		for _, child := range sortedKeys(children) {
			if !slices.Contains(g.Children, child) {
				g.Children = append(g.Children, child)
			}
			walkYAMLGroup(b, child, children[child], depth+1)
		}
	}
}

// varsFileExtensions are the extensions Ansible reads a group_vars or
// host_vars file with (YAML_FILENAME_EXTENSIONS plus none at all).
var varsFileExtensions = []string{"", ".yml", ".yaml", ".json"}

// applyVarsDir merges the group_vars/ or host_vars/ files of the named groups
// or hosts, the way Ansible's host_group_vars plugin finds them: the first of
// <name>, <name>.yml, <name>.yaml and <name>.json that exists, where a
// directory contributes every vars file under it in sorted order. Files whose
// real path escapes root (via a symlink) are skipped. It returns whether any
// file was applied, and the errors of files that do not decode.
func applyVarsDir(root, dir string, names []string, resolveVars func(string) map[string]any) (bool, []error) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return false, nil
	}

	applied := false
	var errs []error
	for _, name := range names {
		for _, f := range findVarsFiles(dir, name) {
			if !withinRoot(root, f) {
				continue
			}
			data, err := os.ReadFile(f)
			if err != nil || isVaultEncrypted(data) {
				continue
			}
			var vars map[string]any
			if err := yaml.Unmarshal(data, &vars); err != nil {
				errs = append(errs, parseError(f, err))
				continue
			}
			maps.Copy(resolveVars(name), vars)
			applied = true
		}
	}
	return applied, errs
}

// findVarsFiles returns the vars files for one group or host name in dir.
func findVarsFiles(dir, name string) []string {
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil
	}
	for _, ext := range varsFileExtensions {
		p := filepath.Join(dir, name+ext)
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			return dirVarsFiles(p, 0)
		}
		return []string{p}
	}
	return nil
}

// dirVarsFiles lists the vars files under a group_vars/<name>/ directory in
// sorted order, recursing into subdirectories. Hidden files and backups
// (a trailing ~) are skipped, as are files with an extension Ansible does not
// read vars from.
func dirVarsFiles(dir string, depth int) []string {
	if depth > maxInventoryDepth {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
			continue
		}
		full := filepath.Join(dir, name)
		ext := filepath.Ext(name)
		if e.IsDir() {
			if ext == "" {
				out = append(out, dirVarsFiles(full, depth+1)...)
			}
			continue
		}
		if slices.Contains(varsFileExtensions, ext) {
			out = append(out, full)
		}
	}
	return out
}

// group/host resolvers used by applyVarsDir return the Vars map to merge into.
func (b *inventoryBuilder) groupVars(name string) map[string]any { return b.group(name).Vars }
func (b *inventoryBuilder) hostVars(name string) map[string]any  { return b.host(name).Vars }

func splitKV(s, sep string) (string, string, bool) {
	idx := strings.Index(s, sep)
	if idx < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}
