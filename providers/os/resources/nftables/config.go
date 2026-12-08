// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package nftables reads the nftables ruleset files that `nft -f` loads, in
// nft's native syntax, without running nft. It follows include statements
// the way nft resolves them and replays the commands of the files in load
// order (table, chain and rule declarations, flush, delete, insert), so the
// result is the set of tables, chains and rules the files create.
//
// Limits: rules are kept as text with their verdict and comment, not as
// nft's expression tree. Variables from define are substituted globally,
// without nft's block scoping. Commands that address an object by handle
// (`delete rule ... handle 5`, `replace rule`) and rule positions
// (`add rule ... position 5`) are not applied. Named sets, maps, flowtables
// and stateful objects are skipped.
package nftables

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/afero"
)

// DefaultIncludePath is the directory nft searches for an include whose
// name is neither absolute nor starts with ./ or ../, as `nft --help`
// reports it ("Default is: /etc").
const DefaultIncludePath = "/etc"

// maxIncludeDepth is nft's limit on nested includes ("Include nested too
// deeply, max 16 levels").
const maxIncludeDepth = 16

// The files come from the scanned host. The depth limit does not bound a
// glob include repeated at every level, and each define may reference the
// previous one twice, which doubles its size per line, so a hostile file
// could exhaust the scanner's memory. These budgets are far above any real
// ruleset and stop such files with ErrLimitExceeded.
const (
	maxFileLoads     = 1000
	maxStatements    = 100_000
	maxDefineSize    = 64 << 10
	maxDefinesSize   = 1 << 20
	maxStatementSize = 1 << 20
	maxFileSize      = 16 << 20
	maxExpandedSize  = 64 << 20
	maxObjects       = 4096
)

// ErrLimitExceeded is returned when the files exceed a parsing budget.
var ErrLimitExceeded = errors.New("nftables files exceed the parsing limits")

// Config is the ruleset that a set of nftables files creates.
type Config struct {
	// Files are the files read, in the order nft reads them first.
	Files  []string
	Tables []*Table
}

// Table is a table the files declare.
type Table struct {
	Family string
	Name   string
	File   string
	Line   int
	Chains []*Chain

	chainIndex map[string]*Chain
}

// Chain is a chain the files declare. A base chain has a Type and a Hook.
type Chain struct {
	Family string
	Table  string
	Name   string
	Type   string
	Hook   string
	// Priority is the resolved numeric priority. PriorityOK is false when the
	// chain is not a base chain or its priority does not resolve to a number,
	// for example a variable that no define sets.
	Priority   int64
	PriorityOK bool
	// Policy is the policy the files set, empty when they set none.
	Policy string
	File   string
	Line   int
	Rules  []*Rule

	// inserted are the rules of `insert rule`, newest first once reversed;
	// they go before Rules when the load ends.
	inserted []*Rule
}

// IsBase reports whether the chain attaches to a hook.
func (c *Chain) IsBase() bool {
	return c.Type != "" && c.Hook != ""
}

// Rule is a rule in a chain.
type Rule struct {
	// Text is the rule as written, with variables substituted, comments
	// removed and whitespace collapsed.
	Text          string
	Verdict       string
	VerdictTarget string
	Comment       string
	File          string
	Line          int
}

// Options controls how includes are resolved.
type Options struct {
	// IncludePaths are the directories searched for a relative include, in
	// order. Empty means DefaultIncludePath.
	IncludePaths []string
	// WorkDir is the directory an include starting with ./ or ../ resolves
	// against, nft's working directory. Empty means /, which is the working
	// directory of a systemd service.
	WorkDir string
}

// Families are the nftables address families.
var Families = []string{"ip", "ip6", "inet", "arp", "bridge", "netdev"}

// Load reads entry and every file it includes from fsys and returns the
// ruleset they create. It returns an error in the cases where nft refuses to
// load the files at all: the entry file or a non-glob include is missing,
// includes nest deeper than nft allows or loop, and braces do not balance.
func Load(fsys afero.Fs, entry string, opts Options) (*Config, error) {
	if len(opts.IncludePaths) == 0 {
		opts.IncludePaths = []string{DefaultIncludePath}
	}
	if opts.WorkDir == "" {
		opts.WorkDir = "/"
	}
	p := &parser{
		fs:      fsys,
		opts:    opts,
		cfg:     &Config{},
		defines: map[string]string{},
		active:  map[string]bool{},
		seen:    map[string]bool{},

		tableIndex: map[string]*Table{},
	}
	if err := p.loadFile(entry); err != nil {
		return nil, err
	}
	if len(p.stack) > 0 {
		return nil, fmt.Errorf("%s: block opened at line %d is not closed", p.stack[len(p.stack)-1].file, p.stack[len(p.stack)-1].line)
	}
	for _, t := range p.cfg.Tables {
		for _, c := range t.Chains {
			if len(c.inserted) > 0 {
				slices.Reverse(c.inserted)
				c.Rules = append(c.inserted, c.Rules...)
				c.inserted = nil
			}
		}
	}
	return p.cfg, nil
}

type frameKind int

const (
	frameTable frameKind = iota
	frameChain
	// frameSkip is a block this parser does not read: a set, map, flowtable
	// or stateful object.
	frameSkip
)

type frame struct {
	kind  frameKind
	table *Table
	chain *Chain
	file  string
	line  int
}

type parser struct {
	fs      afero.Fs
	opts    Options
	cfg     *Config
	defines map[string]string
	stack   []frame
	depth   int
	active  map[string]bool
	seen    map[string]bool

	loads       int
	statements  int
	definesSize int
	// expanded is the size of all statements after substitution.
	expanded int

	tableIndex map[string]*Table
	objects    int
}

// countStatement charges one statement or block header against the budget.
func (p *parser) countStatement() error {
	p.statements++
	if p.statements > maxStatements {
		return fmt.Errorf("%w: more than %d statements", ErrLimitExceeded, maxStatements)
	}
	return nil
}

// countExpanded charges a statement's size after substitution.
func (p *parser) countExpanded(file string, line, size int) error {
	if size > maxStatementSize {
		return fmt.Errorf("%w: %s:%d: statement longer than %d bytes", ErrLimitExceeded, file, line, maxStatementSize)
	}
	p.expanded += size
	if p.expanded > maxExpandedSize {
		return fmt.Errorf("%w: statements exceed %d bytes after substitution", ErrLimitExceeded, maxExpandedSize)
	}
	return nil
}

func (p *parser) loadFile(name string) error {
	name = path.Clean(name)
	if p.active[name] {
		return fmt.Errorf("include loop: %s includes itself", name)
	}
	if p.depth > maxIncludeDepth {
		return fmt.Errorf("%s: include nested too deeply, nft allows %d levels", name, maxIncludeDepth)
	}
	p.loads++
	if p.loads > maxFileLoads {
		return fmt.Errorf("%w: more than %d file loads", ErrLimitExceeded, maxFileLoads)
	}
	data, err := p.readFile(name)
	if err != nil {
		return err
	}
	if !p.seen[name] {
		p.seen[name] = true
		p.cfg.Files = append(p.cfg.Files, name)
	}
	p.active[name] = true
	p.depth++
	defer func() {
		p.depth--
		delete(p.active, name)
	}()
	return p.scan(name, string(data))
}

// readFile reads a regular file of at most maxFileSize bytes. Anything else,
// such as a FIFO or a device an include points at, is an error rather than
// a read that could block or never end. The mode is checked before the open,
// because opening a FIFO blocks until a writer appears, and again on the
// open file in case the path was swapped in between.
func (p *parser) readFile(name string) ([]byte, error) {
	fi, err := p.fs.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("could not read nftables file %s: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("could not read nftables file %s: not a regular file", name)
	}
	f, err := p.fs.Open(name)
	if err != nil {
		return nil, fmt.Errorf("could not read nftables file %s: %w", name, err)
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return nil, fmt.Errorf("could not read nftables file %s: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("could not read nftables file %s: not a regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("could not read nftables file %s: %w", name, err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrLimitExceeded, name, maxFileSize)
	}
	return data, nil
}

// scan splits a file into statements and block boundaries. A newline or
// semicolon ends a statement, except inside the braces of an expression
// (an anonymous set or verdict map), which may span lines. A brace opens a
// block only after a block header such as `table inet filter` or
// `chain input`.
func (p *parser) scan(file, data string) error {
	var (
		buf       strings.Builder
		hasText   bool
		startLine int
		line      = 1
		exprDepth int
		quoted    bool
		quoteLine int
	)
	emit := func() error {
		s := strings.TrimSpace(buf.String())
		buf.Reset()
		hasText = false
		if s == "" {
			return nil
		}
		return p.statement(file, startLine, s)
	}
	write := func(c byte) {
		if !hasText && c != ' ' && c != '\t' && c != '\r' {
			hasText = true
			startLine = line
		}
		buf.WriteByte(c)
	}

	for i := 0; i < len(data); i++ {
		c := data[i]
		if quoted {
			if c == '\n' {
				return fmt.Errorf("%s:%d: unterminated string", file, quoteLine)
			}
			buf.WriteByte(c)
			if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			write(c)
			quoted = true
			quoteLine = line
		case '#':
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case '\\':
			// a backslash at the end of a line continues the statement
			j := i + 1
			if j < len(data) && data[j] == '\r' {
				j++
			}
			if j < len(data) && data[j] == '\n' {
				buf.WriteByte(' ')
				line++
				i = j
				continue
			}
			write(c)
		case '{':
			if header, ok := p.blockHeader(exprDepth, buf.String()); ok {
				headerLine := startLine
				buf.Reset()
				hasText = false
				if err := p.open(file, headerLine, header); err != nil {
					return err
				}
				continue
			}
			exprDepth++
			write(c)
		case '}':
			if exprDepth > 0 {
				exprDepth--
				write(c)
				continue
			}
			if err := emit(); err != nil {
				return err
			}
			if len(p.stack) == 0 {
				return fmt.Errorf("%s:%d: unexpected '}'", file, line)
			}
			p.stack = p.stack[:len(p.stack)-1]
		case ';':
			if exprDepth > 0 {
				write(c)
				continue
			}
			if err := emit(); err != nil {
				return err
			}
		case '\n':
			if exprDepth > 0 {
				buf.WriteByte(' ')
			} else if err := emit(); err != nil {
				return err
			}
			line++
		default:
			write(c)
		}
	}
	if quoted {
		return fmt.Errorf("%s:%d: unterminated string", file, quoteLine)
	}
	if exprDepth > 0 {
		return fmt.Errorf("%s: file ends inside braces", file)
	}
	return emit()
}

// blockKeywords start the header of a block inside a table, or at the top
// level after add or create.
var blockKeywords = []string{"table", "chain", "set", "map", "flowtable", "counter", "quota", "limit", "secmark", "synproxy", "tunnel"}

// ctObjects are the ct objects declared as blocks: `ct helper ftp { ... }`.
var ctObjects = []string{"helper", "timeout", "expectation"}

func isBlockHeader(toks []string) bool {
	if len(toks) == 0 {
		return false
	}
	if toks[0] == "ct" {
		return len(toks) > 1 && slices.Contains(ctObjects, toks[1])
	}
	return slices.Contains(blockKeywords, toks[0])
}

// blockHeader reports whether a brace after raw opens a block rather than
// an anonymous set or map in an expression, and returns the header with
// variables substituted. Blocks open only at the top level and inside a
// table, so nothing is substituted anywhere else.
func (p *parser) blockHeader(exprDepth int, raw string) (string, bool) {
	if exprDepth > 0 {
		return "", false
	}
	inTable := len(p.stack) > 0 && p.stack[len(p.stack)-1].kind == frameTable
	if len(p.stack) > 0 && !inTable {
		return "", false
	}
	header := strings.TrimSpace(p.substitute(raw))
	toks := fields(header)
	if len(toks) == 0 {
		return "", false
	}
	if inTable {
		return header, isBlockHeader(toks) && toks[0] != "table"
	}
	if toks[0] == "add" || toks[0] == "create" {
		toks = toks[1:]
	}
	return header, isBlockHeader(toks)
}

func (p *parser) push(kind frameKind, t *Table, c *Chain, file string, line int) {
	p.stack = append(p.stack, frame{kind: kind, table: t, chain: c, file: file, line: line})
}

// open applies a block header that blockHeader has already substituted.
func (p *parser) open(file string, line int, header string) error {
	if err := p.countStatement(); err != nil {
		return err
	}
	if err := p.countExpanded(file, line, len(header)); err != nil {
		return err
	}
	toks := fields(header)
	if len(p.stack) == 0 && len(toks) > 0 && (toks[0] == "add" || toks[0] == "create") {
		toks = toks[1:]
	}
	if len(toks) == 0 {
		return fmt.Errorf("%s:%d: block without a header", file, line)
	}
	if len(p.stack) == 0 {
		switch toks[0] {
		case "table":
			family, rest := splitFamily(toks[1:])
			if len(rest) < 1 {
				return fmt.Errorf("%s:%d: table without a name", file, line)
			}
			t, err := p.ensureTable(family, rest[0], file, line)
			if err != nil {
				return err
			}
			p.push(frameTable, t, nil, file, line)
		case "chain":
			family, rest := splitFamily(toks[1:])
			if len(rest) < 2 {
				return fmt.Errorf("%s:%d: chain without a table and name", file, line)
			}
			t, c, err := p.ensureTableChain(family, rest[0], rest[1], file, line)
			if err != nil {
				return err
			}
			p.push(frameChain, t, c, file, line)
		default:
			p.push(frameSkip, nil, nil, file, line)
		}
		return nil
	}

	top := p.stack[len(p.stack)-1]
	if toks[0] == "chain" && len(toks) > 1 {
		c, err := p.ensureChain(top.table, toks[1], file, line)
		if err != nil {
			return err
		}
		p.push(frameChain, top.table, c, file, line)
		return nil
	}
	p.push(frameSkip, nil, nil, file, line)
	return nil
}

func (p *parser) statement(file string, line int, s string) error {
	if err := p.countStatement(); err != nil {
		return err
	}
	toks := fields(s)
	if len(toks) == 0 {
		return nil
	}
	switch toks[0] {
	case "include":
		if len(toks) < 2 {
			return fmt.Errorf("%s:%d: include without a file name", file, line)
		}
		return p.include(file, line, unquote(toks[1]))
	case "define", "redefine":
		name, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(s, toks[0])), "=")
		if !ok {
			return fmt.Errorf("%s:%d: define without a value", file, line)
		}
		return p.define(file, line, strings.TrimSpace(name), strings.TrimSpace(value))
	case "undefine":
		if len(toks) > 1 {
			p.definesSize -= len(p.defines[toks[1]])
			delete(p.defines, toks[1])
		}
		return nil
	}

	s = p.substitute(s)
	if err := p.countExpanded(file, line, len(s)); err != nil {
		return err
	}
	toks = fields(s)
	if len(toks) == 0 {
		// a statement that was only variables expanding to nothing
		return nil
	}
	if len(p.stack) == 0 {
		return p.command(file, line, toks)
	}
	top := p.stack[len(p.stack)-1]
	switch top.kind {
	case frameChain:
		p.chainStatement(top.chain, file, line, s, toks)
	case frameTable:
		// `chain input` without a body declares a regular chain
		if toks[0] == "chain" && len(toks) > 1 {
			if _, err := p.ensureChain(top.table, toks[1], file, line); err != nil {
				return err
			}
		}
	}
	return nil
}

// chainStatement reads a statement in a chain body: the base chain
// specification, the policy, or a rule.
func (p *parser) chainStatement(c *Chain, file string, line int, s string, toks []string) {
	switch toks[0] {
	case "type":
		readChainSpec(c, toks)
	case "policy":
		if len(toks) > 1 {
			c.Policy = toks[1]
		}
	case "comment", "devices", "device", "flags":
	default:
		c.Rules = append(c.Rules, newRule(s, file, line))
	}
}

// readChainSpec reads `type filter hook input priority filter + 20`. A
// netdev chain names its device as well: `type filter hook ingress device
// eth0 priority 0`.
func readChainSpec(c *Chain, toks []string) {
	for i := 0; i+1 < len(toks); i++ {
		switch toks[i] {
		case "type":
			c.Type = toks[i+1]
			i++
		case "hook":
			c.Hook = toks[i+1]
			i++
		case "device":
			i++
		case "priority":
			expr := strings.Join(toks[i+1:], " ")
			c.Priority, c.PriorityOK = ResolvePriority(c.Family, expr)
			return
		}
	}
}

// command applies a top-level command such as `add rule inet filter input
// tcp dport 22 accept` or `flush ruleset`.
func (p *parser) command(file string, line int, toks []string) error {
	verb := toks[0]
	args := toks[1:]
	switch verb {
	case "table", "chain", "rule":
		verb, args = "add", toks
	}
	if len(args) == 0 {
		return nil
	}
	obj := args[0]
	family, rest := splitFamily(args[1:])

	switch verb {
	case "add", "create", "insert":
		switch obj {
		case "table":
			if len(rest) > 0 {
				if _, err := p.ensureTable(family, rest[0], file, line); err != nil {
					return err
				}
			}
		case "chain":
			if len(rest) > 1 {
				if _, _, err := p.ensureTableChain(family, rest[0], rest[1], file, line); err != nil {
					return err
				}
			}
		case "rule":
			if len(rest) < 3 {
				return fmt.Errorf("%s:%d: rule without a table, chain and statement", file, line)
			}
			_, c, err := p.ensureTableChain(family, rest[0], rest[1], file, line)
			if err != nil {
				return err
			}
			r := newRule(ruleBody(rest[2:]), file, line)
			if verb == "insert" {
				c.inserted = append(c.inserted, r)
			} else {
				c.Rules = append(c.Rules, r)
			}
		}
	case "flush":
		switch obj {
		case "ruleset":
			famFilter := ""
			if len(args) > 1 {
				famFilter = args[1]
			}
			p.cfg.Tables = slices.DeleteFunc(p.cfg.Tables, func(t *Table) bool {
				if famFilter == "" || t.Family == famFilter {
					delete(p.tableIndex, tableKey(t.Family, t.Name))
					return true
				}
				return false
			})
		case "table":
			if t := p.findTable(family, rest); t != nil {
				for _, c := range t.Chains {
					c.Rules, c.inserted = nil, nil
				}
			}
		case "chain":
			if c := p.findChain(family, rest); c != nil {
				c.Rules, c.inserted = nil, nil
			}
		}
	case "delete", "destroy":
		switch obj {
		case "table":
			if t := p.findTable(family, rest); t != nil {
				p.cfg.Tables = slices.DeleteFunc(p.cfg.Tables, func(x *Table) bool { return x == t })
				delete(p.tableIndex, tableKey(t.Family, t.Name))
			}
		case "chain":
			if len(rest) > 1 {
				if t := p.findTable(family, rest); t != nil {
					t.Chains = slices.DeleteFunc(t.Chains, func(x *Chain) bool { return x.Name == rest[1] })
					delete(t.chainIndex, rest[1])
				}
			}
		}
	}
	return nil
}

// ruleBody returns the statement of an `add rule` command from the tokens
// after the table and chain names, without a leading position, index or
// handle.
func ruleBody(toks []string) string {
	for len(toks) > 2 && (toks[0] == "position" || toks[0] == "index" || toks[0] == "handle") {
		toks = toks[2:]
	}
	return strings.Join(toks, " ")
}

func tableKey(family, name string) string {
	return family + "\x00" + name
}

func (p *parser) findTable(family string, rest []string) *Table {
	if len(rest) == 0 {
		return nil
	}
	return p.tableIndex[tableKey(family, rest[0])]
}

func (p *parser) findChain(family string, rest []string) *Chain {
	t := p.findTable(family, rest)
	if t == nil || len(rest) < 2 {
		return nil
	}
	return t.chainIndex[rest[1]]
}

func (p *parser) addObject() error {
	p.objects++
	if p.objects > maxObjects {
		return fmt.Errorf("%w: more than %d tables and chains", ErrLimitExceeded, maxObjects)
	}
	return nil
}

func (p *parser) ensureTable(family, name, file string, line int) (*Table, error) {
	if t := p.findTable(family, []string{name}); t != nil {
		return t, nil
	}
	if err := p.addObject(); err != nil {
		return nil, err
	}
	t := &Table{Family: family, Name: name, File: file, Line: line, chainIndex: map[string]*Chain{}}
	p.cfg.Tables = append(p.cfg.Tables, t)
	p.tableIndex[tableKey(family, name)] = t
	return t, nil
}

func (p *parser) ensureChain(t *Table, name, file string, line int) (*Chain, error) {
	if c, ok := t.chainIndex[name]; ok {
		return c, nil
	}
	if err := p.addObject(); err != nil {
		return nil, err
	}
	c := &Chain{Family: t.Family, Table: t.Name, Name: name, File: file, Line: line}
	t.Chains = append(t.Chains, c)
	t.chainIndex[name] = c
	return c, nil
}

// ensureTableChain declares a table and a chain in it.
func (p *parser) ensureTableChain(family, table, chain, file string, line int) (*Table, *Chain, error) {
	t, err := p.ensureTable(family, table, file, line)
	if err != nil {
		return nil, nil, err
	}
	c, err := p.ensureChain(t, chain, file, line)
	return t, c, err
}

// include reads the files an include statement names, the way nft resolves
// them: an absolute name as is, a name starting with ./ or ../ against the
// working directory, any other name in each include path in turn. A glob
// includes its matches in lexical order and may match nothing; a plain name
// that matches no file is an error, on which nft loads nothing.
func (p *parser) include(from string, line int, name string) error {
	var candidates []string
	switch {
	case strings.HasPrefix(name, "/"):
		candidates = []string{name}
	case strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../"):
		candidates = []string{path.Join(p.opts.WorkDir, name)}
	default:
		for _, dir := range p.opts.IncludePaths {
			candidates = append(candidates, path.Join(dir, name))
		}
	}

	if !strings.ContainsAny(name, "*?[") {
		for _, c := range candidates {
			fi, err := p.fs.Stat(c)
			if err != nil || fi.IsDir() {
				continue
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s:%d: include %q: %s is not a regular file", from, line, name, c)
			}
			return p.loadFile(c)
		}
		return fmt.Errorf("%s:%d: include %q: file not found", from, line, name)
	}

	for _, pattern := range candidates {
		matches, err := afero.Glob(p.fs, pattern)
		if err != nil {
			return fmt.Errorf("%s:%d: include %q: %w", from, line, name, err)
		}
		slices.Sort(matches)
		for _, m := range matches {
			// glob(3) without GLOB_PERIOD does not match a leading dot
			if strings.HasPrefix(path.Base(m), ".") && !strings.HasPrefix(path.Base(pattern), ".") {
				continue
			}
			fi, err := p.fs.Stat(m)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return err
			}
			if fi.IsDir() {
				continue
			}
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s:%d: include %q: %s is not a regular file", from, line, name, m)
			}
			if err := p.loadFile(m); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *parser) define(file string, line int, name, value string) error {
	value = p.substitute(value)
	if len(value) > maxDefineSize {
		return fmt.Errorf("%w: %s:%d: define %s is longer than %d bytes", ErrLimitExceeded, file, line, name, maxDefineSize)
	}
	value = collapse(value)
	size := p.definesSize - len(p.defines[name]) + len(value)
	if size > maxDefinesSize {
		return fmt.Errorf("%w: %s:%d: defines exceed %d bytes", ErrLimitExceeded, file, line, maxDefinesSize)
	}
	p.defines[name] = value
	p.definesSize = size
	return nil
}

var variableRef = regexp.MustCompile(`\$([A-Za-z_.][A-Za-z0-9/_.-]*)`)

// substitute replaces $name with the value of its define outside quoted
// strings. An undefined variable stays as written. The result is cut off
// past maxStatementSize, which every caller treats as an error.
func (p *parser) substitute(s string) string {
	if !strings.Contains(s, "$") || len(p.defines) == 0 {
		return s
	}
	var out strings.Builder
	parts := strings.Split(s, `"`)
	for i, part := range parts {
		if i > 0 {
			out.WriteByte('"')
		}
		if i%2 == 1 {
			out.WriteString(part)
			continue
		}
		last := 0
		for _, m := range variableRef.FindAllStringIndex(part, -1) {
			out.WriteString(part[last:m[0]])
			if v, ok := p.defines[part[m[0]+1:m[1]]]; ok {
				out.WriteString(v)
			} else {
				out.WriteString(part[m[0]:m[1]])
			}
			last = m[1]
			if out.Len() > maxStatementSize {
				return out.String()
			}
		}
		out.WriteString(part[last:])
	}
	return out.String()
}

func splitFamily(toks []string) (string, []string) {
	if len(toks) > 0 && slices.Contains(Families, toks[0]) {
		return toks[0], toks[1:]
	}
	return "ip", toks
}

func newRule(s, file string, line int) *Rule {
	r := &Rule{Text: collapse(s), File: file, Line: line}
	toks := tokens(s)
	depth := 0
	for i, t := range toks {
		switch t {
		case "{":
			depth++
			continue
		case "}":
			depth--
			continue
		}
		if depth > 0 {
			continue
		}
		switch t {
		case "accept", "drop", "reject", "return", "continue", "queue":
			r.Verdict, r.VerdictTarget = t, ""
		case "jump", "goto":
			r.Verdict, r.VerdictTarget = t, ""
			if i+1 < len(toks) {
				r.VerdictTarget = toks[i+1]
			}
		case "comment":
			if i+1 < len(toks) {
				r.Comment = unquote(toks[i+1])
			}
		}
	}
	return r
}

// tokens splits s on whitespace outside quoted strings, with braces and
// commas as tokens of their own.
func tokens(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
		case quoted:
			cur.WriteByte(c)
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		case c == '{' || c == '}' || c == ',':
			flush()
			out = append(out, string(c))
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// fields splits s on whitespace outside quoted strings.
func fields(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			quoted = !quoted
		}
		if !quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// collapse joins the fields of s with single spaces.
func collapse(s string) string {
	return strings.Join(fields(s), " ")
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// standardPriorities are the named chain priorities of nft(8), by family.
// The bridge family has its own values.
var standardPriorities = map[string]int64{
	"raw":      -300,
	"mangle":   -150,
	"dstnat":   -100,
	"filter":   0,
	"security": 50,
	"srcnat":   100,
}

var bridgePriorities = map[string]int64{
	"dstnat": -300,
	"filter": -200,
	"out":    100,
	"srcnat": 300,
}

var priorityExpr = regexp.MustCompile(`^([a-z]+|-?\d+)\s*(?:([+-])\s*(\d+))?$`)

// ResolvePriority reads a chain priority: a number, a standard priority
// name, or a name plus or minus an offset (`filter + 20`). ok is false when
// the expression does not resolve, for example an unknown name.
func ResolvePriority(family, expr string) (int64, bool) {
	m := priorityExpr.FindStringSubmatch(strings.TrimSpace(expr))
	if m == nil {
		return 0, false
	}
	var base int64
	if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
		base = n
	} else {
		names := standardPriorities
		if family == "bridge" {
			names = bridgePriorities
		}
		v, ok := names[m[1]]
		if !ok {
			return 0, false
		}
		base = v
	}
	if m[2] != "" {
		off, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return 0, false
		}
		if m[2] == "-" {
			off = -off
		}
		base += off
	}
	return base, true
}

// Launch is what an nft command line loads: the file of -f and the
// directories of -I.
type Launch struct {
	File         string
	IncludePaths []string
}

// LaunchFromArgs reads the -f/--file and -I/--includepath arguments of an
// nft command line (argv without argv[0]).
func LaunchFromArgs(args []string) Launch {
	var l Launch
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "-f" || a == "--file":
			l.File = next()
		case strings.HasPrefix(a, "--file="):
			l.File = strings.TrimPrefix(a, "--file=")
		case a == "-I" || a == "--includepath":
			if d := next(); d != "" {
				l.IncludePaths = append(l.IncludePaths, d)
			}
		case strings.HasPrefix(a, "--includepath="):
			l.IncludePaths = append(l.IncludePaths, strings.TrimPrefix(a, "--includepath="))
		case strings.HasPrefix(a, "-I") && len(a) > 2:
			l.IncludePaths = append(l.IncludePaths, a[2:])
		case strings.HasPrefix(a, "-f") && len(a) > 2 && !strings.HasPrefix(a, "--"):
			l.File = a[2:]
		}
	}
	return l
}
