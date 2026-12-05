// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

// The Limine configuration format follows CONFIG.md of Limine 12.11.3, the
// version Alpine 3.24 ships:
// https://github.com/limine-bootloader/limine/blob/v12.11.3/CONFIG.md
//
// The legacy limine.cfg format (`:Entry`, `KEY=VALUE`) is not read. Limine
// 9.0.0 dropped it, so a limine.cfg left on a host running a current Limine is
// not what boots it.

// limineMaxNesting is the deepest menu nesting Limine accepts.
const limineMaxNesting = 64

// Bounds on what the parser reads and produces. A limine.conf is a few hundred
// bytes; the bounds keep a crafted file from exhausting the scan's memory.
// Expansion substitutes each reference once and never re-expands what it
// substituted, as Limine does (expand_macros in common/lib/config.c), but one
// line can still reference a long macro thousands of times.
const (
	// limineMaxConfigSize is the most bytes read from the file. Limine itself
	// reads the whole file into a buffer of its size, with no fixed limit.
	limineMaxConfigSize = 1 << 20
	// limineMaxMacroName and limineMaxMacroValue are the longest macro name
	// and value Limine accepts (struct macro in common/lib/config.c); it
	// refuses to boot with a longer one.
	limineMaxMacroName  = 1023
	limineMaxMacroValue = 2047
	// limineMaxOptionValue is where Limine truncates an option's value
	// (CONFIG.md, Options).
	limineMaxOptionValue = 4095
	// limineMaxExpandedLine and limineMaxExpandedSize bound the result of
	// macro expansion for one line and for the whole file.
	limineMaxExpandedLine = 64 << 10
	limineMaxExpandedSize = 4 << 20
)

// errLimineTooLarge marks a configuration that exceeds one of the bounds.
var errLimineTooLarge = errors.New("limine configuration exceeds the parser's size limit")

// limineVolumes are the mount points of the FAT partitions Limine reads its
// configuration from, in the order they are searched. Limine reads FAT and ISO
// 9660 only, so the root filesystem of an installed host never holds it. The
// EFI system partition is searched before a separate /boot, as Limine searches
// the volume it was started from first.
var limineVolumes = []string{"/boot/efi", "/efi", "/boot"}

// limineConfigNames are the file names Limine tries on each volume, in order:
// the directory of the EFI binary (EFI/BOOT for the fallback path, EFI/limine
// where it is installed under its own name), then the four fixed names.
var limineConfigNames = []string{
	"EFI/BOOT/limine.conf",
	"EFI/limine/limine.conf",
	"boot/limine/limine.conf",
	"boot/limine.conf",
	"limine/limine.conf",
	"limine.conf",
}

// limineCommandLineProtocols are the protocols that boot a kernel or an EFI
// application with a command line. bios and efi_boot_entry take none.
var limineCommandLineProtocols = map[string]bool{
	"linux":         true,
	"limine":        true,
	"multiboot":     true,
	"multiboot1":    true,
	"multiboot2":    true,
	"efi":           true,
	"uefi":          true,
	"efi_chainload": true,
}

// limineBuiltinMacros are expanded by Limine from the machine it runs on, which
// a scan of the configuration cannot know, so they are left as written.
var limineBuiltinMacros = map[string]bool{
	"ARCH":        true,
	"FW_TYPE":     true,
	"LOADER_ARCH": true,
}

var reLimineOption = regexp.MustCompile(`^([A-Za-z0-9_]+):[ \t]*(.*)$`)

// limineConfig is a parsed limine.conf.
type limineConfig struct {
	Options map[string]string
	Macros  map[string]string
	Entries []*limineEntry
}

// limineEntry is one menu entry.
type limineEntry struct {
	Title     string
	MenuPath  string
	Depth     int
	Directory bool
	Bootable  bool
	Protocol  string
	Kernel    string
	Modules   []string
	Cmdline   string
	Hashed    bool
	Comment   string
	Options   map[string]string

	parent *limineEntry
	body   []string
}

// parseLimineConfig parses the contents of a limine.conf. It returns an error
// for the configurations Limine refuses to load: an unterminated macro
// reference, a sub-entry without a parent, and nesting deeper than Limine
// allows.
func parseLimineConfig(content string) (*limineConfig, error) {
	lines := normalizeLimineLines(content)

	macros, err := limineMacroDefinitions(lines)
	if err != nil {
		return nil, err
	}
	expanded, err := expandLimineMacros(lines, macros)
	if err != nil {
		return nil, err
	}

	cfg := &limineConfig{
		Options: map[string]string{},
		Macros:  macros,
		Entries: []*limineEntry{},
	}

	first := len(expanded)
	for i, line := range expanded {
		if strings.HasPrefix(line, "/") {
			first = i
			break
		}
	}

	// Options after the first entry belong to entries, so only the lines
	// before it are global.
	cfg.Options, _ = limineOptions(expanded[:first])

	var lastAtDepth [limineMaxNesting + 2]*limineEntry
	var current *limineEntry
	for _, line := range expanded[first:] {
		if !strings.HasPrefix(line, "/") {
			current.body = append(current.body, line)
			continue
		}

		depth := 0
		for depth < len(line) && line[depth] == '/' {
			depth++
		}
		if depth > limineMaxNesting {
			return nil, fmt.Errorf("limine menu nesting is deeper than %d", limineMaxNesting)
		}
		if depth > 1 && lastAtDepth[depth-1] == nil {
			return nil, fmt.Errorf("limine entry %q has no parent entry", line)
		}

		// A + before the title opens a directory by default.
		title := strings.TrimPrefix(line[depth:], "+")
		title = strings.TrimLeft(title, " \t")

		current = &limineEntry{Title: title, Depth: depth, parent: lastAtDepth[depth-1]}
		if current.parent != nil {
			current.parent.Directory = true
		}
		cfg.Entries = append(cfg.Entries, current)

		lastAtDepth[depth] = current
		for d := depth + 1; d < len(lastAtDepth); d++ {
			lastAtDepth[d] = nil
		}
	}

	seen := map[*limineEntry]map[string]int{}
	for _, entry := range cfg.Entries {
		siblings := seen[entry.parent]
		if siblings == nil {
			siblings = map[string]int{}
			seen[entry.parent] = siblings
		}
		name := escapeLimineMenuName(entry.Title)
		if n := siblings[entry.Title]; n > 0 {
			name += "#" + strconv.Itoa(n)
		}
		siblings[entry.Title]++
		if entry.parent != nil {
			name = entry.parent.MenuPath + "/" + name
		}
		entry.MenuPath = name

		finishLimineEntry(entry)
	}

	return cfg, nil
}

// normalizeLimineLines splits the configuration into lines the way Limine
// reads it: carriage returns are dropped and the whitespace at either end of a
// line is removed, so an indented option or entry reads the same as one that
// is not.
func normalizeLimineLines(content string) []string {
	content = strings.ReplaceAll(content, "\r", "")
	lines := strings.Split(content, "\n")
	for i := range lines {
		lines[i] = strings.Trim(lines[i], " \t")
	}
	return lines
}

// limineMacroDefinition returns the name and value of a `${NAME}=value` line.
func limineMacroDefinition(line string) (string, string, bool) {
	if !strings.HasPrefix(line, "${") {
		return "", "", false
	}
	end := strings.IndexByte(line, '}')
	if end < 0 || end+1 >= len(line) || line[end+1] != '=' {
		return "", "", false
	}
	return line[2:end], line[end+2:], true
}

// limineMacroDefinitions collects the macro definitions. A macro defined more
// than once takes its last value, as Limine looks up the most recent one. A
// name or value longer than Limine accepts is an error, as Limine refuses to
// boot with it.
func limineMacroDefinitions(lines []string) (map[string]string, error) {
	macros := map[string]string{}
	for _, line := range lines {
		name, value, ok := limineMacroDefinition(line)
		if !ok {
			continue
		}
		if len(name) > limineMaxMacroName {
			return nil, fmt.Errorf("limine macro name is longer than %d bytes", limineMaxMacroName)
		}
		if len(value) > limineMaxMacroValue {
			return nil, fmt.Errorf("limine macro %q value is longer than %d bytes", name, limineMaxMacroValue)
		}
		macros[name] = value
	}
	return macros, nil
}

// expandLimineMacros replaces each macro reference with its value. Definition
// lines are dropped. A macro that is not defined expands to nothing, as in
// Limine, except for the built-in macros, whose value depends on the machine
// Limine runs on. Each reference is substituted once: the substituted text is
// not searched for further references. A line or a file whose expansion
// exceeds the bounds is an error.
func expandLimineMacros(lines []string, macros map[string]string) ([]string, error) {
	res := make([]string, 0, len(lines))
	total := 0
	for _, line := range lines {
		if _, _, ok := limineMacroDefinition(line); ok {
			res = append(res, "")
			continue
		}
		if !strings.Contains(line, "${") {
			res = append(res, line)
			continue
		}

		var b strings.Builder
		rest := line
		for {
			start := strings.Index(rest, "${")
			if start < 0 {
				b.WriteString(rest)
				break
			}
			b.WriteString(rest[:start])
			end := strings.IndexByte(rest[start:], '}')
			if end < 0 {
				return nil, fmt.Errorf("malformed limine macro reference in %q", line)
			}
			name := rest[start+2 : start+end]
			if value, ok := macros[name]; ok {
				b.WriteString(value)
			} else if limineBuiltinMacros[name] {
				b.WriteString(rest[start : start+end+1])
			}
			if b.Len() > limineMaxExpandedLine {
				return nil, fmt.Errorf("%w: a line expands to more than %d bytes", errLimineTooLarge, limineMaxExpandedLine)
			}
			rest = rest[start+end+1:]
		}
		if b.Len() > limineMaxExpandedLine {
			return nil, fmt.Errorf("%w: a line expands to more than %d bytes", errLimineTooLarge, limineMaxExpandedLine)
		}
		total += b.Len()
		if total > limineMaxExpandedSize {
			return nil, fmt.Errorf("%w: the file expands to more than %d bytes", errLimineTooLarge, limineMaxExpandedSize)
		}
		res = append(res, b.String())
	}
	return res, nil
}

// limineOptions returns the options among lines, keyed by their lower-case
// name with the first value of each, which is the one Limine reads, and every
// value of each option in order. Comments and other lines are skipped.
func limineOptions(lines []string) (map[string]string, map[string][]string) {
	first := map[string]string{}
	all := map[string][]string{}
	for _, line := range lines {
		m := reLimineOption.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := strings.ToLower(m[1])
		value := m[2]
		if len(value) > limineMaxOptionValue {
			value = value[:limineMaxOptionValue]
		}
		if _, ok := first[key]; !ok {
			first[key] = value
		}
		all[key] = append(all[key], value)
	}
	return first, all
}

// finishLimineEntry reads the options of an entry.
func finishLimineEntry(entry *limineEntry) {
	options, all := limineOptions(entry.body)
	entry.Options = options
	entry.Protocol = options["protocol"]
	entry.Comment = options["comment"]
	entry.Kernel = firstLimineOption(options, "path", "kernel_path", "image_path")
	entry.Cmdline = firstLimineOption(options, "kernel_cmdline", "cmdline")
	entry.Modules = all["module_path"]
	if entry.Modules == nil {
		entry.Modules = []string{}
	}
	entry.Bootable = !entry.Directory && limineCommandLineProtocols[entry.Protocol]

	files := []string{}
	if entry.Kernel != "" {
		files = append(files, entry.Kernel)
	}
	files = append(files, entry.Modules...)
	if dtb, ok := options["dtb_path"]; ok {
		files = append(files, dtb)
	}
	entry.Hashed = len(files) > 0
	for _, f := range files {
		if !limineHasHash(f) {
			entry.Hashed = false
			break
		}
	}
}

func firstLimineOption(options map[string]string, keys ...string) string {
	for _, key := range keys {
		if value, ok := options[key]; ok {
			return value
		}
	}
	return ""
}

// limineHasHash reports whether a Limine path ends in a BLAKE2b hash, which is
// `#` followed by 128 hexadecimal digits. Limine refuses a path whose text
// after the last `#` is anything else.
func limineHasHash(p string) bool {
	idx := strings.LastIndexByte(p, '#')
	if idx < 0 {
		return false
	}
	hash := p[idx+1:]
	if len(hash) != 128 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

// escapeLimineMenuName escapes a title for a menu path, as default_entry
// takes it.
func escapeLimineMenuName(name string) string {
	return strings.NewReplacer(`\`, `\\`, `/`, `\/`, `#`, `\#`).Replace(name)
}

// findLimineConfig returns the configuration file Limine would boot with, or
// an empty path when there is none. A candidate the scan may not look at is a
// refusal, since Limine would have used it if it exists.
func findLimineConfig(fs afero.Fs) (string, error) {
	seen := map[string]bool{}
	for _, volume := range limineVolumes {
		for _, name := range limineConfigNames {
			p := path.Join(volume, name)
			if seen[p] {
				continue
			}
			seen[p] = true

			info, err := fs.Stat(p)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return "", llx.Forbidden(fmt.Errorf("cannot look for the limine configuration at %s: %w", p, err))
				}
				continue
			}
			if info.Mode().IsRegular() {
				return p, nil
			}
		}
	}
	return "", nil
}

// readLimineConfig reads and parses the configuration at p. A file that does
// not exist yields no configuration and no error, a file the scan may not read
// is a refusal, and one Limine would refuse to load, or one past the parser's
// bounds, is malformed.
func readLimineConfig(fs afero.Fs, p string) (*limineConfig, error) {
	data, err := readLimineFile(fs, p)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrPermission):
			return nil, llx.Forbidden(fmt.Errorf("cannot read the limine configuration %s: %w", p, err))
		case errors.Is(err, os.ErrNotExist):
			return nil, nil
		case errors.Is(err, errLimineTooLarge):
			return nil, llx.MalformedData(fmt.Errorf("cannot read the limine configuration %s: %w", p, err))
		default:
			return nil, err
		}
	}

	cfg, err := parseLimineConfig(string(data))
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse the limine configuration %s: %w", p, err))
	}
	return cfg, nil
}

// readLimineFile reads at most limineMaxConfigSize bytes of the file at p.
func readLimineFile(fs afero.Fs, p string) ([]byte, error) {
	f, err := fs.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > limineMaxConfigSize {
		return nil, fmt.Errorf("%w: the file is larger than %d bytes", errLimineTooLarge, limineMaxConfigSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, limineMaxConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limineMaxConfigSize {
		return nil, fmt.Errorf("%w: the file is larger than %d bytes", errLimineTooLarge, limineMaxConfigSize)
	}
	return data, nil
}

type mqlLimineInternal struct {
	once   sync.Once
	config *limineConfig
	err    error
}

func initLimine(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		if p, ok := x.Value.(string); ok && p != "" {
			return args, nil, nil
		}
	}

	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil, nil, errors.New("wrong connection type")
	}
	fs := conn.FileSystem()
	if fs == nil {
		return nil, nil, errors.New("filesystem not available")
	}

	p, err := findLimineConfig(fs)
	switch {
	case err != nil:
		args["path"] = &llx.RawData{Type: types.String, Error: err}
	case p == "":
		args["path"] = llx.NilData
	default:
		args["path"] = llx.StringData(p)
	}
	return args, nil, nil
}

func (l *mqlLimine) id() (string, error) {
	return "limine:" + l.Path.Data, nil
}

// load reads and parses the configuration once. It returns nil and no error
// when no configuration file exists.
func (l *mqlLimine) load() (*limineConfig, error) {
	l.once.Do(func() {
		if l.Path.Error != nil {
			l.err = l.Path.Error
			return
		}
		if l.Path.IsNull() || l.Path.Data == "" {
			return
		}

		conn, ok := l.MqlRuntime.Connection.(shared.Connection)
		if !ok {
			l.err = errors.New("wrong connection type")
			return
		}
		fs := conn.FileSystem()
		if fs == nil {
			l.err = errors.New("filesystem not available")
			return
		}

		l.config, l.err = readLimineConfig(fs, l.Path.Data)
	})
	return l.config, l.err
}

// globalOption returns a global option, or false when the option is not set
// or there is no configuration.
func (l *mqlLimine) globalOption(name string) (*limineConfig, string, bool, error) {
	cfg, err := l.load()
	if err != nil || cfg == nil {
		return cfg, "", false, err
	}
	value, ok := cfg.Options[name]
	return cfg, value, ok, nil
}

func (l *mqlLimine) timeout() (string, error) {
	_, value, ok, err := l.globalOption("timeout")
	if err != nil {
		return "", err
	}
	if !ok {
		l.Timeout.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return value, nil
}

func (l *mqlLimine) defaultEntry() (string, error) {
	_, value, ok, err := l.globalOption("default_entry")
	if err != nil {
		return "", err
	}
	if !ok {
		l.DefaultEntry.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return value, nil
}

func (l *mqlLimine) editorEnabled() (bool, error) {
	cfg, value, ok, err := l.globalOption("editor_enabled")
	if err != nil {
		return false, err
	}
	if cfg == nil {
		l.EditorEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return limineEditorEnabled(value, ok), nil
}

func (l *mqlLimine) hashMismatchPanic() (bool, error) {
	cfg, value, ok, err := l.globalOption("hash_mismatch_panic")
	if err != nil {
		return false, err
	}
	if cfg == nil {
		l.HashMismatchPanic.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return limineHashMismatchPanic(value, ok), nil
}

func (l *mqlLimine) measuredBoot() (bool, error) {
	cfg, value, ok, err := l.globalOption("measured_boot")
	if err != nil {
		return false, err
	}
	if cfg == nil {
		l.MeasuredBoot.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return limineMeasuredBoot(value, ok), nil
}

// limineEditorEnabled reads editor_enabled as Limine does: enabled unless the
// option is set to anything other than `yes`.
func limineEditorEnabled(value string, set bool) bool {
	return !set || value == "yes"
}

// limineHashMismatchPanic reads hash_mismatch_panic as Limine does: on unless
// the option is `no`, in any case.
func limineHashMismatchPanic(value string, set bool) bool {
	return !set || !strings.EqualFold(value, "no")
}

// limineMeasuredBoot reads measured_boot as Limine does: on only when the
// option is `yes`.
func limineMeasuredBoot(value string, set bool) bool {
	return set && value == "yes"
}

func (l *mqlLimine) options() (map[string]any, error) {
	cfg, err := l.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		l.Options.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.MapToInterfaceMap(cfg.Options), nil
}

func (l *mqlLimine) macros() (map[string]any, error) {
	cfg, err := l.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		l.Macros.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.MapToInterfaceMap(cfg.Macros), nil
}

func (l *mqlLimine) entries() ([]any, error) {
	cfg, err := l.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		// A host without a Limine configuration has no Limine entries. An
		// empty list would satisfy every assertion made over them.
		l.Entries.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res := make([]any, 0, len(cfg.Entries))
	for i, entry := range cfg.Entries {
		params, flags := ParseCmdline(entry.Cmdline)
		resource, err := CreateResource(l.MqlRuntime, "limine.entry", map[string]*llx.RawData{
			"__id":            llx.StringData("limine.entry:" + l.Path.Data + ":" + strconv.Itoa(i)),
			"title":           llx.StringData(entry.Title),
			"menuPath":        llx.StringData(entry.MenuPath),
			"directory":       llx.BoolData(entry.Directory),
			"bootable":        llx.BoolData(entry.Bootable),
			"protocol":        llx.StringData(entry.Protocol),
			"kernel":          llx.StringData(entry.Kernel),
			"modules":         llx.ArrayData(convert.SliceAnyToInterface(entry.Modules), types.String),
			"cmdline":         llx.StringData(entry.Cmdline),
			"parameters":      llx.MapData(convert.MapToInterfaceMap(params), types.String),
			"parameterValues": llx.MapData(parameterValuesData(ParseCmdlineValues(entry.Cmdline)), types.Array(types.String)),
			"flags":           llx.ArrayData(convert.SliceAnyToInterface(flags), types.String),
			"hashed":          llx.BoolData(entry.Hashed),
			"comment":         llx.StringData(entry.Comment),
			"options":         llx.MapData(convert.MapToInterfaceMap(entry.Options), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

func (e *mqlLimineEntry) id() (string, error) {
	return e.MqlID(), nil
}
