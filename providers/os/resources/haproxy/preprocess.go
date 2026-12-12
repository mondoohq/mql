// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package haproxy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// This file models what haproxy does to a configuration line before a
// keyword parser sees it: environment variable expansion (parse_line() in
// src/tools.c) and conditional blocks (.if/.elif/.else/.endif, readcfgfile()
// in src/cfgparse.c and src/cfgcond.c, HAProxy 2.4 and later).

// ParseOptions is what the parser knows about the haproxy that reads the
// configuration. Every field may be left empty when it is not known.
type ParseOptions struct {
	// Env looks up a variable of the environment haproxy started with. Nil
	// means the environment is not known: "${VAR}" references then stay in
	// the arguments as written, and conditions that depend on them are not
	// taken.
	Env func(name string) (string, bool)
	// Version is the haproxy version (`haproxy -v`), such as "2.8.5-1".
	Version string
	// Build returns what `haproxy -vv` says about the build. It is called
	// only when a condition needs it, and may return nil.
	Build func() *BuildInfo
}

// varState is what is known about a variable.
type varState int

const (
	varUnset varState = iota
	varSet
	varUnknown
)

// haproxyLogFormatVars are set by haproxy to its default log formats before
// it reads the configuration. Their values depend on the version, so they
// are defined but not expanded.
var haproxyLogFormatVars = map[string]bool{
	"HAPROXY_HTTP_LOG_FMT":     true,
	"HAPROXY_HTTP_CLF_LOG_FMT": true,
	"HAPROXY_HTTPS_LOG_FMT":    true,
	"HAPROXY_TCP_LOG_FMT":      true,
	"HAPROXY_TCP_CLF_LOG_FMT":  true,
}

// RuntimeEnvVars are set by haproxy itself after it has read the
// configuration, or when the master process re-executes itself. They appear
// in the environment of a running haproxy process but are not defined while
// the configuration is read, so they are removed from a process environment
// before it is used as ParseOptions.Env.
var RuntimeEnvVars = []string{
	"HAPROXY_CFGFILES",
	"HAPROXY_CLI",
	"HAPROXY_LOCALPEER",
	"HAPROXY_MASTER_CLI",
	"HAPROXY_MWORKER",
	"HAPROXY_MWORKER_REEXEC",
	"HAPROXY_MWORKER_WAIT_ONLY",
	"HAPROXY_PROCESSES",
}

// lineContext resolves variables while one line is split into arguments.
type lineContext struct {
	opts    *ParseOptions
	file    string
	line    int
	section string
}

func (c *lineContext) lookup(name string) (string, varState) {
	switch name {
	case ".FILE":
		return c.file, varSet
	case ".LINE":
		return strconv.Itoa(c.line), varSet
	case ".SECTION":
		return c.section, varSet
	}
	if haproxyLogFormatVars[name] {
		return "", varUnknown
	}
	if c.opts != nil && c.opts.Version != "" {
		switch name {
		case "HAPROXY_STARTUP_VERSION":
			return c.opts.Version, varSet
		case "HAPROXY_BRANCH":
			// Exported since haproxy 2.8.
			if b := versionBranch(c.opts.Version); b != "" && !c.opts.versionBefore("2.8") {
				return b, varSet
			}
		}
	}
	if c.opts == nil || c.opts.Env == nil {
		return "", varUnknown
	}
	if v, ok := c.opts.Env(name); ok {
		return v, varSet
	}
	return "", varUnset
}

// versionBefore reports whether the haproxy version is known and older
// than v.
func (o *ParseOptions) versionBefore(v string) bool {
	return o != nil && o.Version != "" && CompareVersion(o.Version, v) > 0
}

// versionBranch returns the major.minor branch of a version, which haproxy
// exports as HAPROXY_BRANCH.
func versionBranch(v string) string {
	m := reVersionBranch.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return m[1]
}

var reVersionBranch = regexp.MustCompile(`^([0-9]+\.[0-9]+)`)

// readVariable parses the variable reference at the start of s (s[0] is
// `$`) the way parse_line() does. It returns the variable name, whether it
// was braced, whether `[*]` asked for word expansion, the default value
// (and whether one was given), and how many bytes of s the reference uses.
// An error string describes an invalid name, a bad `[*]` or an unmatched
// brace.
func readVariable(s string) (name string, wordExpand bool, def string, hasDef bool, width int, perr string) {
	i := 1
	brace := false
	if i < len(s) && s[i] == '{' {
		brace = true
		i++
	}
	if i >= len(s) || (!isAlpha(s[i]) && s[i] != '_' && s[i] != '.') {
		return "", false, "", false, i, "invalid variable name"
	}
	start := i
	if s[i] == '.' {
		i++
	}
	for i < len(s) && (isAlnum(s[i]) || s[i] == '_') {
		i++
	}
	name = s[start:i]
	if brace && i < len(s) && s[i] == '[' {
		if !strings.HasPrefix(s[i:], "[*]") {
			return name, false, "", false, i, "invalid word expansion, only [*] is supported"
		}
		wordExpand = true
		i += 3
	}
	if brace {
		if i < len(s) && s[i] == '-' {
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return name, wordExpand, "", false, len(s), "unmatched brace in variable reference"
			}
			def, hasDef = s[i+1:i+end], true
			i += end
		}
		if i >= len(s) || s[i] != '}' {
			return name, wordExpand, def, hasDef, i, "unmatched brace in variable reference"
		}
		i++
	}
	return name, wordExpand, def, hasDef, i, ""
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isAlpha(c) || (c >= '0' && c <= '9') }

// ======================================================================
// Conditional blocks
// ======================================================================

// tri is a three-valued truth value: a condition can be true, false, or
// unknown when it depends on something the scan could not read.
type tri int8

const (
	triFalse tri = iota
	triTrue
	triUnknown
)

func triOf(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

func (t tri) not() tri {
	switch t {
	case triTrue:
		return triFalse
	case triFalse:
		return triTrue
	}
	return triUnknown
}

// condState mirrors haproxy's nested_cond_state for one .if level.
type condState int

const (
	condIfTake condState = iota
	condIfDrop
	condIfSkip
	condElifTake
	condElifDrop
	condElifSkip
	condElseTake
	condElseDrop
)

// dropping reports whether lines inside a block in this state are ignored.
func (s condState) dropping() bool {
	switch s {
	case condIfDrop, condIfSkip, condElifDrop, condElifSkip, condElseDrop:
		return true
	}
	return false
}

// branchTaken reports whether one branch of the block was already taken,
// so later .elif and .else branches are skipped.
func (s condState) branchTaken() bool {
	switch s {
	case condIfTake, condIfSkip, condElifTake, condElifSkip:
		return true
	}
	return false
}

// maxNestedConds is haproxy's MAXNESTEDCONDS.
const maxNestedConds = 128

// condStack tracks the conditional blocks of one file.
type condStack struct {
	levels []condState
	// lines holds the line of each open .if, for the end-of-file error.
	lines []int
}

// active reports whether lines at the current position are used.
func (c *condStack) active() bool {
	return len(c.levels) == 0 || !c.levels[len(c.levels)-1].dropping()
}

// condEvaluator evaluates .if and .elif conditions.
type condEvaluator struct {
	opts  *ParseOptions
	build *BuildInfo
	built bool
	// serverVerifyNone is set once the global section has said
	// `ssl-server-verify none`, which enabled(SERVER-SSL-VERIFY-NONE) reads.
	serverVerifyNone bool
}

func (e *condEvaluator) buildInfo() *BuildInfo {
	if !e.built {
		e.built = true
		if e.opts != nil && e.opts.Build != nil {
			e.build = e.opts.Build()
		}
	}
	return e.build
}

// evalCondition evaluates the words of a .if or .elif line (the keyword
// excluded). haproxy joins them with single spaces into one expression.
func (e *condEvaluator) evalCondition(words []string) (tri, error) {
	text := strings.Join(words, " ")
	if text == "" {
		// haproxy: an empty condition is false.
		return triFalse, nil
	}
	p := condParser{s: text, e: e}
	v, err := p.expr(maxCondRecursion)
	if err != nil {
		return triFalse, err
	}
	p.skipSpaces()
	if p.i < len(p.s) {
		return triFalse, fmt.Errorf("unexpected character '%c' at the end of conditional expression '%s'", p.s[p.i], text)
	}
	return v, nil
}

// maxCondRecursion is haproxy's MAX_CFG_RECURSION.
const maxCondRecursion = 1024

// condParser parses and evaluates a condition expression:
//
//	expr := and ( "||" and )*
//	and  := term ( "&&" term )*
//	term := "!"* ( number | "(" expr ")" | predicate "(" args ")" )
type condParser struct {
	s string
	i int
	e *condEvaluator
}

func (p *condParser) skipSpaces() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *condParser) expr(depth int) (tri, error) {
	if depth <= 0 {
		return triFalse, fmt.Errorf("conditional expression nested too deeply")
	}
	v, err := p.and(depth - 1)
	if err != nil {
		return triFalse, err
	}
	for {
		p.skipSpaces()
		if !strings.HasPrefix(p.s[p.i:], "||") {
			return v, nil
		}
		p.i += 2
		r, err := p.and(depth - 1)
		if err != nil {
			return triFalse, err
		}
		v = triOr(v, r)
	}
}

func (p *condParser) and(depth int) (tri, error) {
	if depth <= 0 {
		return triFalse, fmt.Errorf("conditional expression nested too deeply")
	}
	v, err := p.term(depth - 1)
	if err != nil {
		return triFalse, err
	}
	for {
		p.skipSpaces()
		if !strings.HasPrefix(p.s[p.i:], "&&") {
			return v, nil
		}
		p.i += 2
		r, err := p.term(depth - 1)
		if err != nil {
			return triFalse, err
		}
		v = triAnd(v, r)
	}
}

func triAnd(a, b tri) tri {
	if a == triFalse || b == triFalse {
		return triFalse
	}
	if a == triTrue && b == triTrue {
		return triTrue
	}
	return triUnknown
}

func triOr(a, b tri) tri {
	if a == triTrue || b == triTrue {
		return triTrue
	}
	if a == triFalse && b == triFalse {
		return triFalse
	}
	return triUnknown
}

func (p *condParser) term(depth int) (tri, error) {
	if depth <= 0 {
		return triFalse, fmt.Errorf("conditional expression nested too deeply")
	}
	p.skipSpaces()
	start := p.i
	if p.i >= len(p.s) {
		return triFalse, fmt.Errorf("unparsable conditional expression '%s'", p.s)
	}
	neg := false
	for p.i < len(p.s) && p.s[p.i] == '!' {
		neg = !neg
		p.i++
		p.skipSpaces()
	}

	var v tri
	if n, width, ok := parseCInteger(p.s[p.i:]); ok {
		p.i += width
		v = triOf(n != 0)
	} else if p.i < len(p.s) && p.s[p.i] == '(' {
		p.i++
		inner, err := p.expr(depth - 1)
		if err != nil {
			return triFalse, err
		}
		p.skipSpaces()
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			return triFalse, fmt.Errorf("expected ')' after conditional expression '%s'", p.s[start:])
		}
		p.i++
		v = inner
	} else {
		name := p.s[p.i:]
		if end := strings.IndexAny(name, " ("); end >= 0 {
			name = name[:end]
		}
		nargs, ok := condPredicates[name]
		if !ok || (predicateSince[name] != "" && p.e.opts.versionBefore(predicateSince[name])) {
			return triFalse, fmt.Errorf("unparsable conditional expression '%s'", p.s[start:])
		}
		p.i += len(name)
		args, err := p.predicateArgs(name, nargs)
		if err != nil {
			return triFalse, err
		}
		v = p.e.predicate(name, args)
	}
	if neg {
		v = v.not()
	}
	return v, nil
}

// condPredicates maps each predicate haproxy knows to its argument count.
var condPredicates = map[string]int{
	"defined":                 1,
	"feature":                 1,
	"streq":                   2,
	"strneq":                  2,
	"strstr":                  2,
	"version_atleast":         1,
	"version_before":          1,
	"openssl_version_atleast": 1,
	"openssl_version_before":  1,
	"ssllib_name_startswith":  1,
	"enabled":                 1,
}

// predicateSince holds the haproxy version that added a predicate, for
// those that came after conditional blocks themselves (2.4). Measured with
// the haproxy:2.4, 2.6, 2.8, 3.0 and 3.2 images, 2026-12-11.
var predicateSince = map[string]string{
	"strstr":                  "2.8",
	"openssl_version_atleast": "2.6",
	"openssl_version_before":  "2.6",
	"ssllib_name_startswith":  "2.6",
	"enabled":                 "2.8",
}

// predicateArgs reads a predicate's parenthesized, comma-separated string
// arguments the way make_arg_list() does: quotes are removed, a backslash
// escapes the next character, and spaces are kept (so `streq(a, b)`
// compares "a" with " b").
func (p *condParser) predicateArgs(name string, want int) ([]string, error) {
	if p.i >= len(p.s) || p.s[p.i] != '(' {
		return nil, fmt.Errorf("missing arguments (got 0/%d) for predicate '%s'", want, name)
	}
	p.i++
	var args []string
	var buf strings.Builder
	var quote byte
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case c == '\\' && quote != '\'' && p.i+1 < len(p.s):
			p.i++
			buf.WriteByte(p.s[p.i])
		case quote == 0 && c == ',':
			args = append(args, buf.String())
			buf.Reset()
		case quote == 0 && c == ')':
			p.i++
			args = append(args, buf.String())
			if len(args) != want {
				return nil, fmt.Errorf("predicate '%s' expects %d arguments, got %d", name, want, len(args))
			}
			return args, nil
		default:
			buf.WriteByte(c)
		}
		p.i++
	}
	return nil, fmt.Errorf("missing closing ')' after arguments of predicate '%s'", name)
}

// parseCInteger parses an integer at the start of s the way strtol(s, &end,
// 0) does, and reports whether any digits were consumed.
func parseCInteger(s string) (int64, int, bool) {
	i := 0
	neg := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	base := int64(10)
	switch {
	case strings.HasPrefix(s[i:], "0x") || strings.HasPrefix(s[i:], "0X"):
		if i+2 < len(s) && hexDigit(s[i+2]) >= 0 {
			base = 16
			i += 2
		}
	case strings.HasPrefix(s[i:], "0"):
		base = 8
	}
	start := i
	var n int64
	for i < len(s) {
		d := hexDigit(s[i])
		if d < 0 || int64(d) >= base {
			break
		}
		n = n*base + int64(d)
		i++
	}
	if i == start {
		return 0, 0, false
	}
	if neg {
		n = -n
	}
	return n, i, true
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// predicate evaluates one predicate whose arguments have been read.
func (e *condEvaluator) predicate(name string, args []string) tri {
	switch name {
	case "defined":
		// The arguments of a .if line were already expanded; defined()
		// looks the name up again.
		ctx := lineContext{opts: e.opts}
		_, state := ctx.lookup(args[0])
		switch state {
		case varSet:
			return triTrue
		case varUnset:
			return triFalse
		}
		return triUnknown
	case "streq":
		return triOf(args[0] == args[1])
	case "strneq":
		return triOf(args[0] != args[1])
	case "strstr":
		return triOf(strings.Contains(args[0], args[1]))
	case "version_atleast", "version_before":
		if e.opts == nil || e.opts.Version == "" {
			return triUnknown
		}
		cmp := CompareVersion(e.opts.Version, args[0])
		if name == "version_atleast" {
			return triOf(cmp <= 0)
		}
		return triOf(cmp > 0)
	case "feature":
		b := e.buildInfo()
		if b == nil || b.Features == nil {
			return triUnknown
		}
		return triOf(b.Features[args[0]])
	case "openssl_version_atleast", "openssl_version_before":
		b := e.buildInfo()
		if b == nil {
			return triUnknown
		}
		cmp, ok := b.compareOpenSSLVersion(args[0])
		if !ok {
			return triUnknown
		}
		if name == "openssl_version_atleast" {
			return triOf(cmp <= 0)
		}
		return triOf(cmp > 0)
	case "ssllib_name_startswith":
		b := e.buildInfo()
		if b == nil {
			return triUnknown
		}
		return triOf(b.RunningSSLLibrary != "" && strings.HasPrefix(b.RunningSSLLibrary, args[0]))
	case "enabled":
		if args[0] == "SERVER-SSL-VERIFY-NONE" {
			return triOf(e.serverVerifyNone)
		}
		// The other options depend on the poller and socket support of
		// the running system.
		return triUnknown
	}
	return triUnknown
}

// ======================================================================
// Versions
// ======================================================================

// splitVersion splits a haproxy version string into the seven numbers
// split_version() in src/haproxy.c compares:
//
//	<a>[.<b>[.<c>[.<d>]]][-{dev,pre,rc}<f>][-*][-<g>]
//
// The tag defaults to 3 (release); dev is 1, rc and pre are 2.
func splitVersion(v string) ([7]int64, bool) {
	var out [7]int64
	out[4] = 3
	if v == "" {
		return out, false
	}
	p := v
	for idx := 0; idx < 4; idx++ {
		n, rest := leadingInt(p)
		out[idx] = n
		if rest == "" {
			return out, true
		}
		sep := rest[0]
		p = rest[1:]
		if sep == '-' {
			return splitVersionTag(p, out)
		}
		if sep != '.' || idx == 3 {
			return out, false
		}
	}
	return out, false
}

func splitVersionTag(p string, out [7]int64) ([7]int64, bool) {
	if p != "" && p[0] >= '0' && p[0] <= '9' {
		return splitVersionCommit(p, out)
	}
	switch {
	case strings.HasPrefix(p, "dev"):
		out[4], p = 1, p[3:]
	case strings.HasPrefix(p, "rc"):
		out[4], p = 2, p[2:]
	case strings.HasPrefix(p, "pre"):
		out[4], p = 2, p[3:]
	default:
		return splitVersionCommit(p, out)
	}
	n, rest := leadingInt(p)
	out[5] = n
	if rest == "" {
		return out, true
	}
	if rest[0] != '-' {
		return out, false
	}
	return splitVersionCommit(rest[1:], out)
}

func splitVersionCommit(p string, out [7]int64) ([7]int64, bool) {
	if i := strings.LastIndexByte(p, '-'); i >= 0 {
		p = p[i+1:]
		if p == "" {
			return out, false
		}
	}
	if n, err := strconv.ParseInt(p, 10, 64); err == nil {
		out[6] = n
	}
	return out, true
}

// leadingInt parses the decimal digits at the start of s like strtol does
// (no digits give 0) and returns the rest of s.
func leadingInt(s string) (int64, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, _ := strconv.ParseInt(s[:i], 10, 64)
	return n, s[i:]
}

// CompareVersion compares the running haproxy version with another one, as
// compare_current_version() does: -1 when other is older than current, 0
// when equal, 1 when newer, -2 when current cannot be parsed and -3 when
// other cannot be parsed.
func CompareVersion(current, other string) int {
	loc, ok := splitVersion(current)
	if !ok {
		return -2
	}
	mod, ok := splitVersion(other)
	if !ok {
		return -3
	}
	for i := range loc {
		if mod[i] < loc[i] {
			return -1
		}
		if mod[i] > loc[i] {
			return 1
		}
	}
	return 0
}
