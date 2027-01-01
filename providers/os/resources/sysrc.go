// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// sysrcPaths lists the rc.conf file paths to check on FreeBSD systems.
var sysrcPaths = []string{
	"/etc/rc.conf",
	"/etc/rc.conf.local",
	"/usr/local/etc/rc.conf",
}

// sysrcDirs lists the rc.conf.d directories to check on FreeBSD systems.
var sysrcDirs = []string{
	"/etc/rc.conf.d",
}

// sysrcDefaultsPaths are sourced by sysrc before any rc.conf file, in order.
// /etc/defaults/rc.conf sources vendor.conf at its end.
var sysrcDefaultsPaths = []string{
	"/etc/defaults/rc.conf",
	"/etc/defaults/vendor.conf",
}

// sysrcDefaultRcConfFiles is rc_conf_files as /etc/defaults/rc.conf sets it,
// used when the defaults file is missing.
const sysrcDefaultRcConfFiles = "/etc/rc.conf /etc/rc.conf.local"

type mqlSysrcInternal struct {
	// defaultLayout is set when files were discovered rather than passed as
	// a path, so values follows rc_conf_files instead of the given files.
	defaultLayout bool
}

func initSysrc(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' it must be a string")
		}

		files, err := getSortedPathFiles(runtime, path)
		if err != nil {
			return nil, nil, err
		}
		args["files"] = llx.ArrayData(files, types.Resource("file"))
		delete(args, "path")
	}

	return args, nil, nil
}

func (s *mqlSysrc) id() (string, error) {
	if len(s.Files.Data) == 0 {
		return "sysrc", nil
	}
	checksum := checksums.New
	for i := range s.Files.Data {
		path := s.Files.Data[i].(*mqlFile).Path.Data
		checksum = checksum.Add(path)
	}
	return checksum.String(), nil
}

func (s *mqlSysrcEntry) id() (string, error) {
	return s.File.Data + ":" + s.Name.Data, nil
}

// files returns the list of rc.conf configuration files
func (s *mqlSysrc) files() ([]any, error) {
	s.defaultLayout = true

	var allFiles []any
	var errs []error

	for _, path := range sysrcPaths {
		s.collectFile(path, &allFiles, &errs)
	}

	for _, dir := range sysrcDirs {
		s.collectDir(dir, &allFiles, &errs)
	}

	if len(errs) > 0 {
		return allFiles, errors.Join(errs...)
	}

	return allFiles, nil
}

// collectFile adds a single file to the list if it exists
func (s *mqlSysrc) collectFile(path string, allFiles *[]any, errs *[]error) {
	fileRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to create file resource for %s: %w", path, err))
		return
	}
	f := fileRes.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to check if %s exists: %w", path, exists.Error))
		return
	}

	if !exists.Data {
		return
	}

	*allFiles = append(*allFiles, f)
}

// collectDir adds all files from a directory to the list
func (s *mqlSysrc) collectDir(dirPath string, allFiles *[]any, errs *[]error) {
	dirRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(dirPath),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to create file resource for directory %s: %w", dirPath, err))
		return
	}
	dir := dirRes.(*mqlFile)
	dirExists := dir.GetExists()
	if dirExists.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to check if directory %s exists: %w", dirPath, dirExists.Error))
		return
	}

	if !dirExists.Data {
		return
	}

	files, err := CreateResource(s.MqlRuntime, "files.find", map[string]*llx.RawData{
		"from": llx.StringData(dirPath),
		"type": llx.StringData("file"),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to list files in %s: %w", dirPath, err))
		return
	}

	ff := files.(*mqlFilesFind)
	list := ff.GetList()
	if list.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to get file list from %s: %w", dirPath, list.Error))
		return
	}

	for i := range list.Data {
		file := list.Data[i].(*mqlFile)
		*allFiles = append(*allFiles, file)
	}
}

// content aggregates the content from all rc.conf files
func (s *mqlSysrc) content(files []any) (string, error) {
	var res strings.Builder
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		res.WriteString(content.Data)
		res.WriteString("\n")
	}

	if len(errs) > 0 {
		return res.String(), errors.Join(errs...)
	}

	return res.String(), nil
}

// entries parses all rc.conf files and returns key-value entries
func (s *mqlSysrc) entries(files []any) ([]any, error) {
	var allEntries []any
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		entries, err := parseSysrcEntries(s.MqlRuntime, file.Path.Data, content.Data)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to parse %s: %w", file.Path.Data, err))
			continue
		}

		allEntries = append(allEntries, entries...)
	}

	if len(errs) > 0 {
		return allEntries, errors.Join(errs...)
	}

	return allEntries, nil
}

// SysrcEntry represents a parsed rc.conf variable assignment.
type SysrcEntry struct {
	Name  string
	Value string
}

// ParseSysrc parses rc.conf content and returns key-value entries.
// rc.conf files use shell variable assignment syntax: key="value" or key=value,
// optionally followed by a comment. When the same variable is assigned
// multiple times, only the last assignment is kept, matching real sysrc
// semantics. Assignments inside if/case blocks or function bodies are
// skipped, since they only take effect when the shell evaluates them.
func ParseSysrc(content string) []SysrcEntry {
	// Use ordered deduplication: track insertion order but let later values win
	seen := map[string]int{} // name -> index in entries
	var entries []SysrcEntry

	for _, a := range parseSysrcAssignments(content) {
		value, _ := parseShellWord(a.word, nil)
		if idx, ok := seen[a.name]; ok {
			if a.applies(entries[idx].Value, true) {
				// Update existing entry in place (last assignment wins)
				entries[idx].Value = value
			}
		} else {
			seen[a.name] = len(entries)
			entries = append(entries, SysrcEntry{Name: a.name, Value: value})
		}
	}

	return entries
}

// sysrcAssignment is one assignment as written, before its value is evaluated.
type sysrcAssignment struct {
	name string
	// word is the unparsed value, starting right after `=`
	word string
	// cond is the operator of a `: ${name<cond>word}` default: ":=" assigns
	// when name is unset or empty, "=" only when it is unset. Empty for a
	// plain assignment.
	cond string
}

// applies reports whether the assignment takes effect given the variable's
// current value and whether it is set.
func (a sysrcAssignment) applies(current string, set bool) bool {
	switch a.cond {
	case ":=":
		return current == ""
	case "=":
		return !set
	default:
		return true
	}
}

// parseSysrcAssignments returns the top-level variable assignments in
// rc.conf content, in file order.
func parseSysrcAssignments(content string) []sysrcAssignment {
	var res []sysrcAssignment
	depth := 0

	for _, words := range shellStatements(content) {
		delta := sysrcBlockDelta(words)
		depth = max(0, depth+delta)
		if delta != 0 || depth > 0 {
			continue
		}

		// `: ${name:="value"}` sets a default, as /etc/defaults/rc.conf does
		// for _localbase, and `: ${name="value"}` sets one only when unset
		if len(words) > 1 && words[0] == ":" && strings.HasPrefix(words[1], "${") {
			param := words[1]
			end := matchingBrace(param, false)
			n := shellNamePrefix(param[2:])
			if end < 0 || n == 0 {
				continue
			}
			name, rest := param[2:2+n], param[2+n:end]
			cond := ":="
			word, ok := strings.CutPrefix(rest, cond)
			if !ok {
				cond = "="
				word, ok = strings.CutPrefix(rest, cond)
			}
			if !ok {
				continue
			}
			if _, ok := parseShellWord(word, nil); ok {
				res = append(res, sysrcAssignment{name: name, word: word, cond: cond})
			}
			continue
		}

		exported := words[0] == "export" || words[0] == "readonly"
		if exported {
			words = words[1:]
		}
		var assignments []sysrcAssignment
		for _, w := range words {
			name, word, ok := strings.Cut(w, "=")
			if ok && isShellName(name) {
				assignments = append(assignments, sysrcAssignment{name: name, word: word})
				continue
			}
			if !exported {
				// `name=value command` sets the variable for the command only
				assignments = nil
				break
			}
		}
		res = append(res, assignments...)
	}

	return res
}

// shellStatements splits a shell script into its statements, each a list of
// words as written, quotes included. A statement ends at a newline or a `;`
// outside quotes, so a quoted value can span lines. Continued lines are joined
// and comments removed. A quote that is never closed ends its statement at the
// end of the line, and the statement is dropped.
func shellStatements(content string) [][]string {
	var res [][]string
	var words []string
	var word strings.Builder
	inWord := false

	endWord := func() {
		if inWord {
			words = append(words, word.String())
		}
		word.Reset()
		inWord = false
	}
	endStatement := func() {
		endWord()
		if len(words) > 0 {
			res = append(res, words)
		}
		words = nil
	}

	for i := 0; i < len(content); {
		switch c := content[i]; {
		case c == '\n' || c == ';':
			endStatement()
			i++
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
			i++
		case c == '#' && !inWord:
			end := strings.IndexByte(content[i:], '\n')
			if end < 0 {
				end = len(content) - i
			}
			i += end
		default:
			n := shellTokenLen(content[i:], 0, false)
			if n < 0 {
				word.Reset()
				inWord, words = false, nil
				end := strings.IndexByte(content[i:], '\n')
				if end < 0 {
					return res
				}
				i += end
				continue
			}
			token := content[i : i+n]
			i += n
			if token == "\\\n" {
				continue
			}
			if c != '\'' {
				token = strings.ReplaceAll(token, "\\\n", "")
			}
			word.WriteString(token)
			inWord = true
		}
	}
	endStatement()
	return res
}

// maxShellNesting bounds the recursion on a file full of openers that are never
// closed. Real settings nest two or three deep.
const maxShellNesting = 32

// shellTokenLen returns the length of the quoted string, escape, command
// substitution or parameter at the start of s, or 1 when it starts with none
// of them. It returns -1 for one that is not closed, or that is nested deeper
// than maxShellNesting. Inside double quotes an apostrophe is an ordinary
// character.
func shellTokenLen(s string, depth int, quoted bool) int {
	if depth > maxShellNesting {
		return -1
	}
	switch {
	case s[0] == '\\' && len(s) > 1:
		return 2
	case s[0] == '\'' && !quoted:
		if end := strings.IndexByte(s[1:], '\''); end >= 0 {
			return end + 2
		}
		return -1
	case s[0] == '"' || s[0] == '`':
		return shellNestedLen(s, 1, s[0], depth, true)
	case strings.HasPrefix(s, "$("):
		return shellNestedLen(s, 2, ')', depth, false)
	case strings.HasPrefix(s, "${"):
		return shellNestedLen(s, 2, '}', depth, quoted)
	}
	return 1
}

// shellNestedLen returns the length of s up to and including the first end
// that is not part of a nested token, scanning from start, or -1.
func shellNestedLen(s string, start int, end byte, depth int, quoted bool) int {
	for i := start; i < len(s); {
		if s[i] == end {
			return i + 1
		}
		n := shellTokenLen(s[i:], depth+1, quoted)
		if n < 0 {
			return -1
		}
		i += n
	}
	return -1
}

// sysrcBlockDelta returns how many shell compound commands a statement opens,
// less those it closes. Only the forms rc.conf files use are recognized:
// if/fi, case/esac, and braces, which hold a function body.
func sysrcBlockDelta(words []string) int {
	delta := 0
	// whether the next word is in the place of a command, where a brace or a
	// keyword has its meaning
	command := true
	for i, w := range words {
		if !command {
			command = w == "&&" || w == "||"
			continue
		}
		switch w {
		case "then", "else", "do", "!":
		case "{":
			delta++
		case "}":
			delta--
			command = false
		case "if", "case":
			delta++
			command = false
		case "fi", "esac":
			delta--
			command = false
		default:
			switch {
			case strings.HasSuffix(w, "(){"):
				delta++
			case strings.HasSuffix(w, "()"):
				// the body follows
			case i+1 < len(words) && strings.HasPrefix(words[i+1], "()"):
				// name (), read with the next word
			case strings.HasSuffix(w, ")") && !strings.Contains(w, "("):
				// the pattern of a case
			default:
				command = false
			}
		}
	}
	return delta
}

// shellNamePrefix returns the length of the shell variable name at the start
// of s, or 0 if there is none.
func shellNamePrefix(s string) int {
	n := 0
	for n < len(s) && isShellName(s[:n+1]) {
		n++
	}
	return n
}

// matchingBrace returns the index of the `}` closing the `${` at the start of
// s, counting nested `${...}`, or -1 if it is never closed.
func matchingBrace(s string, quoted bool) int {
	return max(shellTokenLen(s, 0, quoted)-1, -1)
}

// isShellName reports whether s is a valid shell variable name.
func isShellName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && c >= '0' && c <= '9':
		default:
			return false
		}
	}
	return true
}

// parseShellWord reads the value of an assignment the way sh reads one word:
// quoted and unquoted runs concatenate until unquoted whitespace or `;`, so
// a trailing comment is not part of the value. With a lookup, `$name` and
// `${name}` outside single quotes expand to the variable's value, along with
// the `${name:-word}` and `${name-word}` forms; without one they stay as
// written. It returns false when a quote is never closed.
func parseShellWord(s string, lookup func(name string) (string, bool)) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', ';':
			return b.String(), true
		case '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return "", false
			}
			b.WriteString(s[i+1 : i+1+end])
			i += end + 1
		case '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				switch {
				case s[j] == '\\' && j+1 < len(s):
					j++
					// elsewhere the backslash is an ordinary character
					if !strings.ContainsRune("$`\"\\\n", rune(s[j])) {
						b.WriteByte('\\')
					}
					b.WriteByte(s[j])
				case s[j] == '$' && lookup != nil:
					j += expandShellParam(&b, s[j:], true, lookup) - 1
				default:
					b.WriteByte(s[j])
				}
			}
			if j >= len(s) {
				return "", false
			}
			i = j
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '$':
			if lookup == nil {
				b.WriteByte(c)
				continue
			}
			i += expandShellParam(&b, s[i:], false, lookup) - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// expandShellParam expands the parameter reference at the start of s, which
// begins with `$`, into b and returns how many bytes of s it consumed. A form
// it does not recognize is written as is.
func expandShellParam(b *strings.Builder, s string, quoted bool, lookup func(name string) (string, bool)) int {
	if strings.HasPrefix(s, "${") {
		end := matchingBrace(s, quoted)
		if end < 0 {
			b.WriteByte('$')
			return 1
		}
		inner := s[2:end]
		n := shellNamePrefix(inner)
		name, op := inner[:n], inner[n:]
		value, set := lookup(name)
		switch {
		case n == 0:
			b.WriteString(s[:end+1])
		case op == "":
			b.WriteString(value)
		case strings.HasPrefix(op, ":-"), strings.HasPrefix(op, ":="):
			if value == "" {
				value = expandDefault(op[2:], quoted, lookup)
			}
			b.WriteString(value)
		case strings.HasPrefix(op, "-"), strings.HasPrefix(op, "="):
			if !set {
				value = expandDefault(op[1:], quoted, lookup)
			}
			b.WriteString(value)
		default:
			b.WriteString(s[:end+1])
		}
		return end + 1
	}

	n := shellNamePrefix(s[1:])
	if n == 0 {
		b.WriteByte('$')
		return 1
	}
	value, _ := lookup(s[1 : n+1])
	b.WriteString(value)
	return n + 1
}

// expandDefault evaluates the word of `${name:-word}`. Inside double quotes the
// word is quoted as well, so blanks and apostrophes in it are kept.
func expandDefault(word string, quoted bool, lookup func(name string) (string, bool)) string {
	if quoted && !strings.Contains(word, `"`) {
		word = `"` + word + `"`
	}
	value, _ := parseShellWord(word, lookup)
	return value
}

// ResolveSysrcValues returns the effective value of every variable the way
// `sysrc -n` computes it (f_sysrc_get and source_rc_confs in FreeBSD): the
// defaults files, then each file in rc_conf_files sourced once, with a second
// pass that picks up files added by a redefined rc_conf_files. When rcConfs
// is non-nil it replaces the rc_conf_files list, as `sysrc -f` does. read
// returns a file's content and whether it exists.
func ResolveSysrcValues(read func(path string) (string, bool, error), rcConfs []string) (map[string]string, error) {
	values := map[string]string{}
	lookup := func(name string) (string, bool) {
		v, ok := values[name]
		return v, ok
	}
	apply := func(path string) (bool, error) {
		content, ok, err := read(path)
		if err != nil || !ok {
			return ok, err
		}
		for _, a := range parseSysrcAssignments(content) {
			if current, set := values[a.name]; !a.applies(current, set) {
				continue
			}
			// The defaults file asks sysctl for _localbase first and falls
			// back to /usr/local. A default that takes a command to work out
			// is unknown here, so it leaves the variable to the next one.
			if a.cond != "" && strings.Contains(a.word, "$(") {
				continue
			}
			values[a.name], _ = parseShellWord(a.word, lookup)
		}
		return true, nil
	}

	for _, path := range sysrcDefaultsPaths {
		if _, err := apply(path); err != nil {
			return nil, err
		}
	}

	// with -f, sysrc reports the defaults value of rc_conf_files unless one
	// of the files redefines it
	defaultsRcConfFiles, hasDefaults := values["rc_conf_files"]
	initial := defaultsRcConfFiles
	switch {
	case rcConfs != nil:
		initial = strings.Join(rcConfs, " ")
	case !hasDefaults:
		// read the stock files, but do not report a value no file sets
		initial = sysrcDefaultRcConfFiles
	}
	values["rc_conf_files"] = initial

	sourced := map[string]bool{}
	for range 2 {
		for path := range strings.FieldsSeq(values["rc_conf_files"]) {
			if sourced[path] {
				continue
			}
			sourced[path] = true
			if _, err := apply(path); err != nil {
				return nil, err
			}
		}
	}

	if values["rc_conf_files"] == initial {
		if hasDefaults {
			values["rc_conf_files"] = defaultsRcConfFiles
		} else {
			delete(values, "rc_conf_files")
		}
	}
	return values, nil
}

// values returns the effective value of every rc.conf variable
func (s *mqlSysrc) values(files []any) (map[string]any, error) {
	var rcConfs []string
	if !s.defaultLayout {
		rcConfs = make([]string, 0, len(files))
		for i := range files {
			rcConfs = append(rcConfs, files[i].(*mqlFile).Path.Data)
		}
	}

	resolved, err := ResolveSysrcValues(s.readFile, rcConfs)
	if err != nil {
		return nil, err
	}

	res := make(map[string]any, len(resolved))
	for k, v := range resolved {
		res[k] = v
	}
	return res, nil
}

// readFile returns a file's content and whether it exists. rc_conf_files is
// read from the target, so anything other than a regular file (a device such
// as /dev/zero, a FIFO) is treated as missing rather than read without end.
func (s *mqlSysrc) readFile(path string) (string, bool, error) {
	fileRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return "", false, err
	}
	f := fileRes.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		return "", false, exists.Error
	}
	if !exists.Data {
		return "", false, nil
	}
	perm := f.GetPermissions()
	if perm.Error != nil {
		return "", false, perm.Error
	}
	if perm.Data == nil || !perm.Data.IsFile.Data {
		log.Debug().Str("path", path).Msg("sysrc> skipping rc.conf path that is not a regular file")
		return "", false, nil
	}
	content := f.GetContent()
	if content.Error != nil {
		return "", false, fmt.Errorf("failed to read %s: %w", path, content.Error)
	}
	return content.Data, true, nil
}

// parseSysrcEntries parses rc.conf content and creates MQL resources for each entry.
func parseSysrcEntries(runtime *plugin.Runtime, filePath string, content string) ([]any, error) {
	parsed := ParseSysrc(content)
	var resources []any

	for _, entry := range parsed {
		resource, err := CreateResource(runtime, "sysrc.entry", map[string]*llx.RawData{
			"name":  llx.StringData(entry.Name),
			"value": llx.StringData(entry.Value),
			"file":  llx.StringData(filePath),
		})
		if err != nil {
			return nil, err
		}

		resources = append(resources, resource.(*mqlSysrcEntry))
	}

	return resources, nil
}
