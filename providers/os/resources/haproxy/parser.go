// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package haproxy parses HAProxy configuration files the way haproxy's
// readcfgfile() (src/cfgparse.c) reads them:
//
//   - Each physical line is one directive. HAProxy has no line
//     continuation: a trailing `\` is an argument of its own.
//   - Leading whitespace is skipped, so indentation carries no meaning. A
//     line whose first word is a section keyword (global, defaults,
//     frontend, backend, listen, resolvers, userlist, peers, mailers,
//     cache, program, ring, http-errors, fcgi-app, crt-store, log-forward,
//     log-profile, traces, acme, namespace_list) starts a new section.
//   - `#` outside quotes starts a comment. `"..."` and `'...'` quote, and a
//     backslash escapes outside single quotes (see splitLine).
//   - Inside double quotes, `$VAR` and `${VAR}` are replaced by the value of
//     an environment variable, when ParseOptions says what the environment
//     is.
//   - `.if`, `.elif`, `.else` and `.endif` (HAProxy 2.4+) keep or drop the
//     lines they enclose, and `.diag`, `.notice`, `.warning` and `.alert`
//     print messages. None of them is a directive.
//   - A line that starts with `[` names a scope for error messages.
//
// Several files (every `-f` argument) are read in order, and each one ends
// the section that was open.
//
// The parser is lenient: it collects non-fatal issues (unbalanced quotes,
// unbalanced conditional blocks, conditions it cannot evaluate) in
// Config.Errors rather than aborting, so callers can extract as much
// structure as possible from imperfect configs.
package haproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxConfigBytes caps the bytes read from a single config file to guard
// against pathological inputs (e.g. a runaway symlink). 10 MiB is well
// above any realistic HAProxy config.
const maxConfigBytes = 10 << 20

// knownSections is the set of section keywords haproxy registers
// (REGISTER_CONFIG_SECTION in its sources, 3.2). A line whose first word is
// one of them starts a new section, whatever its indentation.
var knownSections = map[string]bool{
	"global":         true,
	"defaults":       true,
	"frontend":       true,
	"backend":        true,
	"listen":         true,
	"resolvers":      true,
	"userlist":       true,
	"peers":          true,
	"mailers":        true,
	"cache":          true,
	"program":        true,
	"ring":           true,
	"http-errors":    true,
	"fcgi-app":       true,
	"crt-store":      true,
	"log-forward":    true,
	"log-profile":    true,
	"traces":         true,
	"acme":           true,
	"namespace_list": true,
}

// Section is a parsed top-level block in an HAProxy config.
type Section struct {
	// Type is the section keyword (global, defaults, frontend, backend, ...).
	Type string
	// Name is the section's identifier (e.g. backend name). Empty for the
	// global section, and may be empty for unnamed defaults blocks.
	Name string
	// Inherits is the value of a `from <other>` argument on the section
	// header (HAProxy 2.4+ named-defaults inheritance). Empty if absent.
	Inherits string
	// File is the path of the source file the section was parsed from.
	File string
	// StartLine is the 1-based source line of the section header.
	StartLine int
	// EndLine is the 1-based source line of the last directive in the
	// section (equals StartLine for an empty section).
	EndLine int
	// Directives lists every non-blank, non-comment line inside the section.
	Directives []Directive
	// Raw is the raw text of the section including its header line.
	Raw string
}

// Directive is one parsed line inside a section.
type Directive struct {
	// Name is the first token of the line (e.g. "bind", "server", "option").
	Name string
	// Args are the remaining tokens with quotes unwrapped.
	Args []string
	// Line is the 1-based source line where the directive starts. For
	// directives that span multiple physical lines via trailing `\`, this
	// is the line of the first segment.
	Line int
	// File is the path of the source file containing the directive.
	File string
	// Raw is the raw text of the directive.
	Raw string
	// Dir is the directory a relative file name on this line resolves
	// against, as set by the global `default-path` directive: the
	// directory of the configuration file, its parent, or an origin path.
	// Empty means the directory haproxy was started in. A relative Dir is
	// relative to that directory too.
	Dir string
}

// ParseError describes a non-fatal error encountered while parsing.
type ParseError struct {
	File string
	Line int
	Msg  string
}

func (e ParseError) Error() string {
	if e.File != "" {
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

// Config is the result of parsing one or more HAProxy config files.
type Config struct {
	// Sections holds every section in source order.
	Sections []Section
	// Files lists every file read, in order.
	Files []string
	// Errors collects non-fatal parse errors from every file.
	Errors []ParseError
}

// OpenFunc reads the content of a config file for ParseFiles.
type OpenFunc func(path string) (io.ReadCloser, error)

// Parse parses a single config file's content without knowing anything
// about the haproxy that reads it. The filename is used for error
// reporting and stored on each section/directive; it does not have to
// exist on disk. The returned error wraps any collected ParseErrors; the
// *Config is returned even on error so lenient callers can inspect it.
func Parse(filename string, r io.Reader) (*Config, error) {
	return ParseWithOptions(filename, r, nil)
}

// ParseWithOptions is Parse for a haproxy described by opts.
func ParseWithOptions(filename string, r io.Reader, opts *ParseOptions) (*Config, error) {
	cfg := &Config{Files: []string{filename}}
	p := newFileParser(cfg, opts)
	p.parse(filename, r)
	if len(cfg.Errors) > 0 {
		return cfg, errorList(cfg.Errors)
	}
	return cfg, nil
}

// ParseFiles reads and parses the given files in order, as haproxy reads
// its `-f` arguments. The first file must open: it is the configuration
// asked for, and an error opening it is returned. A later file that does
// not open is recorded in Config.Errors.
func ParseFiles(paths []string, open OpenFunc, opts *ParseOptions) (*Config, error) {
	if open == nil {
		return nil, errors.New("haproxy.ParseFiles: open function is required")
	}
	cfg := &Config{}
	p := newFileParser(cfg, opts)
	for i, path := range paths {
		r, err := open(path)
		if err != nil {
			if i == 0 {
				return cfg, fmt.Errorf("open %s: %w", path, err)
			}
			cfg.Errors = append(cfg.Errors, ParseError{File: path, Msg: err.Error()})
			continue
		}
		cfg.Files = append(cfg.Files, path)
		func() {
			defer r.Close()
			p.parse(path, r)
		}()
	}
	return cfg, nil
}

// fileParser holds what carries over from one file to the next.
type fileParser struct {
	cfg  *Config
	opts *ParseOptions
	cond condEvaluator
	// pathMode and pathOrigin are the last `default-path` setting, which
	// carries over to the following files.
	pathMode   string
	pathOrigin string
	// dir is the directory relative file names resolve against at the
	// current line (see Directive.Dir).
	dir string
	// pathBases are the crt-base, ca-base and key-base settings seen; a
	// second one is fatal to haproxy.
	pathBases map[string]bool
}

// defaultPathDir returns the directory relative file names resolve against
// in file under the current default-path setting, as
// cfg_apply_default_path() in src/cfgparse.c computes it. "" is the
// directory haproxy started in.
func (p *fileParser) defaultPathDir(file string) string {
	slash := strings.LastIndexByte(file, '/')
	switch p.pathMode {
	case "config":
		if slash <= 0 {
			return ""
		}
		return file[:slash]
	case "parent":
		if slash <= 0 {
			return ".."
		}
		return file[:slash] + "/.."
	case "origin":
		return p.pathOrigin
	}
	return ""
}

func newFileParser(cfg *Config, opts *ParseOptions) *fileParser {
	return &fileParser{cfg: cfg, opts: opts, cond: condEvaluator{opts: opts}, pathBases: map[string]bool{}}
}

func (p *fileParser) errorf(file string, line int, format string, args ...any) {
	p.cfg.Errors = append(p.cfg.Errors, ParseError{File: file, Line: line, Msg: fmt.Sprintf(format, args...)})
}

// parse reads one file. A section ends with the file.
func (p *fileParser) parse(filename string, r io.Reader) {
	lines, errs := readLines(r)
	for _, e := range errs {
		e.File = filename
		p.cfg.Errors = append(p.cfg.Errors, e)
	}

	var cur *Section
	flush := func() {
		if cur != nil {
			p.cfg.Sections = append(p.cfg.Sections, *cur)
			cur = nil
		}
	}
	var conds condStack
	ctx := lineContext{opts: p.opts, file: filename}
	// haproxy applies the default-path setting again at the start of
	// every file, relative to that file.
	p.dir = p.defaultPathDir(filename)

	for _, ln := range lines {
		text := strings.TrimLeft(ln.text, " \t\v\f")
		if text == "" {
			continue
		}
		if text[0] == '[' {
			// A scope declaration, `[name]` alone on its line.
			continue
		}

		ctx.line = ln.line
		args, unresolved, perr := splitLine(text, &ctx)
		if perr != "" {
			p.errorf(filename, ln.line, "%s", perr)
		}
		if len(args) == 0 {
			continue
		}
		head := args[0]

		if strings.HasPrefix(head, ".") && p.conditional(filename, ln.line, text, head, args[1:], unresolved, &conds) {
			continue
		}
		if !conds.active() {
			continue
		}

		// `.diag`, `.notice`, `.warning` and `.alert` print a message. An
		// alert stops haproxy, so the configuration does not load.
		switch head {
		case ".alert":
			p.errorf(filename, ln.line, "the configuration stops haproxy here: %s", text)
			continue
		case ".diag", ".notice", ".warning":
			continue
		case "!include", "!includeglob":
			// haproxy has no include directive: it rejects the line as an
			// unknown keyword and does not start. Files are added with -f.
			p.errorf(filename, ln.line, "unknown keyword '%s': haproxy does not start with this configuration", head)
		}

		if knownSections[head] {
			flush()
			s := Section{
				Type:      head,
				File:      filename,
				StartLine: ln.line,
				EndLine:   ln.line,
				Raw:       ln.text,
			}
			// The grammar is: <type> [<name>] [from <other>].
			rest := args[1:]
			if len(rest) > 0 && rest[0] != "from" {
				s.Name = rest[0]
				rest = rest[1:]
			}
			if len(rest) > 1 && rest[0] == "from" {
				s.Inherits = rest[1]
			}
			ctx.section = s.Name
			if ctx.section == "" {
				ctx.section = head
			}
			cur = &s
			continue
		}

		// Text before any section header is not part of a section.
		if cur == nil {
			p.errorf(filename, ln.line, "directive %q outside any section", head)
			continue
		}

		if cur.Type == "global" {
			switch {
			case head == "ssl-server-verify" && len(args) > 1:
				p.cond.serverVerifyNone = args[1] == "none"
			case head == "crt-base" || head == "ca-base" || head == "key-base":
				if p.pathBases[head] {
					p.errorf(filename, ln.line, "'%s' already specified: haproxy does not start with this configuration", head)
				}
				p.pathBases[head] = true
			case head == "default-path" && len(args) > 1:
				switch args[1] {
				case "current", "config", "parent":
					p.pathMode = args[1]
				case "origin":
					if len(args) > 2 {
						p.pathMode, p.pathOrigin = "origin", args[2]
					}
				}
				p.dir = p.defaultPathDir(filename)
			}
		}
		cur.Directives = append(cur.Directives, Directive{
			Name: head,
			Args: args[1:],
			Line: ln.line,
			File: filename,
			Raw:  ln.text,
			Dir:  p.dir,
		})
		cur.EndLine = ln.line
		cur.Raw += "\n" + ln.text
	}
	flush()

	if n := len(conds.levels); n > 0 {
		p.errorf(filename, conds.lines[n-1], "missing .endif for .if")
	}
}

// conditional handles the .if, .elif, .else and .endif lines the way
// readcfgfile() does, and reports whether the line was one of them.
func (p *fileParser) conditional(file string, line int, raw, head string, words []string, unresolved bool, c *condStack) bool {
	top := func() condState { return c.levels[len(c.levels)-1] }
	set := func(s condState) { c.levels[len(c.levels)-1] = s }

	switch head {
	case ".if":
		if len(c.levels) >= maxNestedConds-1 {
			p.errorf(file, line, "too many nested '.if', max is %d", maxNestedConds)
			return true
		}
		c.lines = append(c.lines, line)
		if len(c.levels) > 0 && top().dropping() {
			c.levels = append(c.levels, condIfSkip)
			return true
		}
		if p.evaluate(file, line, raw, head, words, unresolved) {
			c.levels = append(c.levels, condIfTake)
		} else {
			c.levels = append(c.levels, condIfDrop)
		}
	case ".elif":
		if len(c.levels) == 0 {
			p.errorf(file, line, "'.elif' with no matching '.if'")
			return true
		}
		switch {
		case top() == condElseTake || top() == condElseDrop:
			p.errorf(file, line, "'.elif' after '.else' is not permitted")
		case top().branchTaken():
			set(condElifSkip)
		case p.evaluate(file, line, raw, head, words, unresolved):
			set(condElifTake)
		default:
			set(condElifDrop)
		}
	case ".else":
		if len(c.levels) == 0 {
			p.errorf(file, line, "'.else' with no matching '.if'")
			return true
		}
		switch {
		case top() == condElseTake || top() == condElseDrop:
			p.errorf(file, line, "'.else' after '.else' is not permitted")
		case top().branchTaken():
			set(condElseDrop)
		default:
			set(condElseTake)
		}
	case ".endif":
		if len(c.levels) == 0 {
			p.errorf(file, line, "'.endif' with no matching '.if'")
			return true
		}
		c.levels = c.levels[:len(c.levels)-1]
		c.lines = c.lines[:len(c.lines)-1]
	default:
		return false
	}
	return true
}

// evaluate decides whether the branch of a .if or .elif line is taken. A
// condition that cannot be decided, because it depends on a variable,
// version or build feature the scan could not read, is not taken and is
// recorded as an error. Messages quote the line as written, raw, never the
// expanded words, which can hold values of the environment.
func (p *fileParser) evaluate(file string, line int, raw, head string, words []string, unresolved bool) bool {
	raw = strings.TrimSpace(raw)
	if unresolved {
		p.errorf(file, line, "cannot evaluate '%s': the environment haproxy starts with is not known", raw)
		return false
	}
	if p.opts.versionBefore("2.6") && len(words) > 1 {
		// Before haproxy 2.6 the condition is the first word only, and
		// any other word is an error.
		p.errorf(file, line, "unexpected argument %d for '%s' in '%s'", 2, head, raw)
		words = words[:1]
	}
	v, err := p.cond.evalCondition(words)
	if err != nil {
		p.errorf(file, line, "%s in '%s'", err.Error(), raw)
		return false
	}
	if v == triUnknown {
		p.errorf(file, line, "cannot evaluate '%s': it depends on the haproxy version or build, which is not known", raw)
		return false
	}
	return v == triTrue
}

// physicalLine is one line of a file.
type physicalLine struct {
	text string // the line, cut at the first CR or LF
	line int    // 1-based line number
}

// readLines reads r into lines. Like haproxy, it ends a line at a CR.
func readLines(r io.Reader) ([]physicalLine, []ParseError) {
	scanner := bufio.NewScanner(io.LimitReader(r, maxConfigBytes))
	// Allow long lines — HAProxy ACL lists can be lengthy.
	scanner.Buffer(make([]byte, 64*1024), 1<<20)

	var lines []physicalLine
	var errs []ParseError
	n := 0
	for scanner.Scan() {
		n++
		text := scanner.Text()
		if i := strings.IndexByte(text, '\r'); i >= 0 {
			text = text[:i]
		}
		lines = append(lines, physicalLine{text: text, line: n})
	}
	if err := scanner.Err(); err != nil {
		errs = append(errs, ParseError{Line: n, Msg: err.Error()})
	}
	return lines, errs
}

// splitArgs splits s into arguments without expanding variables. See
// splitLine.
func splitArgs(s string) ([]string, int, string) {
	args, _, perr := splitLine(s, nil)
	return args, len(s), perr
}

// splitLine splits one line into its words the way haproxy's tokenizer
// does: parse_line() in src/tools.c (haproxy 2.2 and later,
// https://github.com/haproxy/haproxy/blob/v3.2.0/src/tools.c#L6174) and the
// loop in readcfgfile() in src/cfgparse.c before that
// (https://git.haproxy.org/?p=haproxy-1.8.git;a=blob;f=src/cfgparse.c;hb=v1.8.31#l7350).
//
//   - Unescaped whitespace outside quotes separates arguments.
//   - `#` outside quotes starts a comment.
//   - `"` and `'` open and close quoting anywhere in a word and are
//     removed, so `a"b c"d` is the single argument `ab cd`.
//   - Inside single quotes everything is literal, backslashes included.
//   - Elsewhere a backslash escapes: `\ `, `\\`, `\#`, `\"` and `\'` give
//     the second character, `\t`, `\n` and `\r` give tab, LF and CR, `\xNN`
//     gives the byte NN, and `\$` gives `$` inside double quotes only. Any
//     other backslash is kept as is (`\1` stays `\1`, and `\$` outside
//     double quotes stays `\$`).
//   - Inside double quotes `$NAME` and `${NAME}` give the value of the
//     variable, `${NAME[*]}` splits it into one argument per word, and
//     `${NAME-default}` gives default when NAME is not set. `.FILE`,
//     `.LINE` and `.SECTION` name the current file, line and section. A
//     variable that is not set gives nothing; when it is followed by the
//     closing quote, the quote and the spaces after it are skipped too, so
//     the next word joins the same argument, as in haproxy.
//
// With a nil ctx, or a ctx that doesn't know a variable, the reference is
// kept as written and unresolved is true. perr describes an unterminated
// quote, an invalid `\x` sequence or an invalid variable reference.
func splitLine(s string, ctx *lineContext) (args []string, unresolved bool, perr string) {
	var buf strings.Builder
	var quote byte // '"' or '\'' while inside quotes
	inArg := false
	setErr := func(msg string) {
		if perr == "" {
			perr = msg
		}
	}
	endArg := func() {
		if inArg {
			args = append(args, buf.String())
			buf.Reset()
			inArg = false
		}
	}
	i, n := 0, len(s)
	for i < n {
		c := s[i]
		switch {
		case c == '#' && quote == 0:
			i = n
		case (c == '"' || c == '\'') && (quote == 0 || quote == c):
			inArg = true
			if quote == 0 {
				quote = c
			} else {
				quote = 0
			}
			i++
		case c == '\\' && quote != '\'':
			inArg = true
			b, width, ok := decodeEscape(s[i:], quote == '"')
			if !ok {
				setErr(`invalid or incomplete '\x' sequence`)
			}
			buf.WriteByte(b)
			i += width
		case c == '$' && quote == '"':
			name, wordExpand, def, hasDef, width, verr := readVariable(s[i:])
			if verr != "" {
				setErr(verr)
				buf.WriteString(s[i : i+width])
				inArg = true
				i += width
				continue
			}
			value, state := "", varUnknown
			if ctx != nil {
				value, state = ctx.lookup(name)
			}
			if hasDef && ctx != nil && ctx.opts.versionBefore("2.6") {
				// `${NAME-default}` arrived in haproxy 2.6.
				setErr("unmatched brace in environment variable name")
			}
			if state == varUnset && hasDef {
				value, state = def, varSet
			}
			switch state {
			case varUnknown:
				unresolved = true
				inArg = true
				buf.WriteString(s[i : i+width])
				i += width
			case varSet:
				i += width
				for j := 0; j < len(value); j++ {
					if wordExpand && isSpace(value[j]) {
						endArg()
						continue
					}
					inArg = true
					buf.WriteByte(value[j])
				}
			case varUnset:
				i += width
				if i < n && s[i] == '"' {
					i++
					for i < n && isSpace(s[i]) {
						i++
					}
					quote = 0
				}
			}
		case quote == 0 && isSpace(c):
			endArg()
			i++
		default:
			inArg = true
			buf.WriteByte(c)
			i++
		}
	}
	if quote != 0 {
		return args, unresolved, fmt.Sprintf("unterminated %c quote", quote)
	}
	endArg()
	return args, unresolved, perr
}

// decodeEscape decodes the backslash sequence at the start of s (s[0] is
// the backslash) and returns the byte it stands for and how many bytes of
// s it uses. ok is false for a `\x` without two hex digits, which haproxy
// rejects; the backslash is then kept as a literal.
func decodeEscape(s string, dquote bool) (b byte, width int, ok bool) {
	if len(s) < 2 {
		return '\\', 1, true
	}
	switch s[1] {
	case ' ', '\\', '#', '"', '\'':
		return s[1], 2, true
	case 't':
		return '\t', 2, true
	case 'n':
		return '\n', 2, true
	case 'r':
		return '\r', 2, true
	case '$':
		if dquote {
			return '$', 2, true
		}
	case 'x':
		if len(s) >= 4 {
			hi, okHi := hexVal(s[2])
			lo, okLo := hexVal(s[3])
			if okHi && okLo {
				return hi<<4 | lo, 4, true
			}
		}
		return '\\', 1, false
	}
	return '\\', 1, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// isSpace matches C's isspace(), which haproxy uses to separate arguments.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// errorList aggregates multiple ParseError values into a single error.
type errorList []ParseError

func (l errorList) Error() string {
	switch len(l) {
	case 0:
		return "no errors"
	case 1:
		return l[0].Error()
	}
	return fmt.Sprintf("%d parse errors; first: %s", len(l), l[0])
}

func (l errorList) Errors() []ParseError { return l }
