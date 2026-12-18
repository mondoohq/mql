// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package opensslcnf reads OpenSSL configuration files (openssl.cnf) the way
// OpenSSL's NCONF loader reads them, and resolves the system-wide TLS
// defaults (the ssl_conf module's system_default section) from them.
package opensslcnf

import (
	"path"
	"sort"
	"strings"

	"github.com/spf13/afero"
)

// DefaultSection is the name of the unnamed section at the top of a file.
const DefaultSection = "default"

// maxIncludeDepth bounds nested .include directives, so that a file that
// includes itself through a directory cannot recurse forever.
const maxIncludeDepth = 16

// Value is one name = value assignment in a section.
type Value struct {
	Name  string
	Value string
}

// Section is a named section with its assignments in the order OpenSSL
// keeps them.
type Section struct {
	Name   string
	Values []Value
}

// Get returns the value of name in the section. Names are case-sensitive.
func (s *Section) Get(name string) (string, bool) {
	if s == nil {
		return "", false
	}
	for _, v := range s.Values {
		if v.Name == name {
			return v.Value, true
		}
	}
	return "", false
}

// set adds name = value. As in OpenSSL, a name that is already set loses its
// earlier value and moves to the end of the section.
func (s *Section) set(name, value string) {
	for i, v := range s.Values {
		if v.Name == name {
			s.Values = append(s.Values[:i], s.Values[i+1:]...)
			break
		}
	}
	s.Values = append(s.Values, Value{Name: name, Value: value})
}

// Config is a parsed configuration with its includes expanded.
type Config struct {
	// Sections in the order they first appear. A section opened again later
	// adds to the one already there.
	Sections []*Section
	// Files read, the main file first, then each included file in the order
	// it was included.
	Files []string

	index map[string]*Section
}

// Section returns the named section, or nil.
func (c *Config) Section(name string) *Section {
	return c.index[name]
}

func (c *Config) section(name string) *Section {
	if s, ok := c.index[name]; ok {
		return s
	}
	s := &Section{Name: name}
	c.index[name] = s
	c.Sections = append(c.Sections, s)
	return s
}

// SystemDefault returns the section that holds the system-wide TLS defaults:
// the system_default section of the ssl_conf module that the default
// section's openssl_conf names. It returns nil when the configuration sets
// none, which leaves the defaults compiled into OpenSSL.
func (c *Config) SystemDefault() *Section {
	initName, ok := c.Section(DefaultSection).Get("openssl_conf")
	if !ok {
		return nil
	}
	sslName, ok := c.Section(initName).Get("ssl_conf")
	if !ok {
		return nil
	}
	name, ok := c.Section(sslName).Get("system_default")
	if !ok {
		return nil
	}
	return c.Section(name)
}

// Load reads the configuration file at p from fsys, expanding its includes.
// It returns the error of reading p itself, which wraps fs.ErrNotExist when
// p does not exist. An
// included file that does not exist or cannot be read is skipped, as
// OpenSSL skips it.
func Load(fsys afero.Fs, p string) (*Config, error) {
	data, err := afero.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	c := &Config{index: map[string]*Section{}}
	c.section(DefaultSection)
	st := &loadState{fsys: fsys, cfg: c, section: c.Section(DefaultSection), seen: map[string]bool{}}
	st.seen[p] = true
	c.Files = append(c.Files, p)
	st.parse(string(data), 0)
	return c, nil
}

// Parse reads configuration text that has no includes to follow.
func Parse(content string) *Config {
	c := &Config{index: map[string]*Section{}}
	c.section(DefaultSection)
	st := &loadState{cfg: c, section: c.Section(DefaultSection), seen: map[string]bool{}}
	st.parse(content, 0)
	return c
}

type loadState struct {
	fsys    afero.Fs
	cfg     *Config
	section *Section
	// includeDir is the directory .pragma includedir names, against which a
	// relative .include resolves.
	includeDir string
	seen       map[string]bool
}

func (st *loadState) parse(content string, depth int) {
	for _, line := range logicalLines(content) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}

		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			name := strings.TrimSpace(line[1:end])
			if name == "" {
				continue
			}
			st.section = st.cfg.section(name)
			continue
		}

		if arg, ok := directive(line, ".pragma"); ok {
			st.pragma(unquote(arg))
			continue
		}
		if arg, ok := directive(line, ".include"); ok {
			st.include(unquote(arg), depth)
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			// OpenSSL reports a missing equal sign as an error; the line
			// sets nothing either way.
			continue
		}
		name := strings.TrimSpace(line[:eq])
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		st.section.set(name, unquote(line[eq+1:]))
	}
}

// directive returns the argument of a .include or .pragma line, which may
// separate the keyword from its argument with whitespace, an equal sign, or
// both.
func directive(line, keyword string) (string, bool) {
	if !strings.HasPrefix(line, keyword) {
		return "", false
	}
	rest := line[len(keyword):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t' && rest[0] != '=') {
		return "", false
	}
	rest = strings.TrimLeft(rest, " \t")
	rest = strings.TrimPrefix(rest, "=")
	return rest, true
}

func (st *loadState) pragma(arg string) {
	name, value, ok := strings.Cut(arg, ":")
	if !ok {
		return
	}
	if strings.TrimSpace(name) == "includedir" {
		st.includeDir = strings.TrimSpace(value)
	}
}

func (st *loadState) include(p string, depth int) {
	if st.fsys == nil || p == "" || depth >= maxIncludeDepth {
		return
	}
	if !path.IsAbs(p) {
		// OpenSSL resolves a relative include against the working directory
		// of the program that loads the configuration, unless includedir
		// names a directory. Only the latter can be followed in a scan.
		if st.includeDir == "" {
			return
		}
		p = path.Join(st.includeDir, p)
	}

	info, err := st.fsys.Stat(p)
	if err != nil {
		return
	}
	files := []string{p}
	if info.IsDir() {
		files = includeDirFiles(st.fsys, p)
	}
	for _, f := range files {
		if st.seen[f] {
			continue
		}
		data, err := afero.ReadFile(st.fsys, f)
		if err != nil {
			continue
		}
		st.seen[f] = true
		st.cfg.Files = append(st.cfg.Files, f)
		st.parse(string(data), depth+1)
	}
}

// includeDirFiles lists the files of an included directory that OpenSSL
// reads: those whose names end in .cnf or .conf, in any case. OpenSSL reads
// them in directory order, which no filesystem fixes; they are sorted by
// name here so a scan is repeatable.
func includeDirFiles(fsys afero.Fs, dir string) []string {
	entries, err := afero.ReadDir(fsys, dir)
	if err != nil {
		return nil
	}
	var res []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".cnf") || strings.HasSuffix(lower, ".conf") {
			res = append(res, path.Join(dir, e.Name()))
		}
	}
	sort.Strings(res)
	return res
}

// logicalLines splits content into lines, joining a line that ends in an
// unescaped backslash with the one that follows.
func logicalLines(content string) []string {
	var res []string
	var cur strings.Builder
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		if trailingBackslashes(line)%2 == 1 {
			cur.WriteString(line[:len(line)-1])
			continue
		}
		cur.WriteString(line)
		res = append(res, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		res = append(res, cur.String())
	}
	return res
}

func trailingBackslashes(s string) int {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n
}

// unquote reads a value the way OpenSSL does: surrounding whitespace is
// dropped, a # outside quotes starts a comment, single and double quotes are
// removed, and a backslash escapes the next character (\n, \r, \b and \t
// stand for the control characters). $variable references are kept as
// written.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '#':
			return strings.TrimSpace(out.String())
		case '\\':
			if i+1 < len(s) {
				i++
				out.WriteByte(escape(s[i]))
			}
		case '"', '\'':
			for i++; i < len(s) && s[i] != c; i++ {
				if c == '"' && s[i] == '\\' && i+1 < len(s) {
					i++
					out.WriteByte(escape(s[i]))
					continue
				}
				out.WriteByte(s[i])
			}
		default:
			out.WriteByte(c)
		}
	}
	return strings.TrimSpace(out.String())
}

func escape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 'b':
		return '\b'
	case 't':
		return '\t'
	}
	return c
}

// Command returns the value of an SSL_CONF command among a system_default
// section's values, as a TLS context ends up with it. OpenSSL applies the
// commands in order, so the last one wins. It matches command names without
// regard to case and ignores any prefix up to the last dot, so TLS.MinProtocol
// and DTLS.MinProtocol both set MinProtocol. Curves is OpenSSL's other name
// for Groups. For MinProtocol and MaxProtocol, a DTLS version is skipped: a
// TLS context rejects it and keeps its earlier bound.
func Command(s *Section, cmd string) (string, bool) {
	if s == nil {
		return "", false
	}
	want := canonicalCommand(cmd)
	protocol := want == "minprotocol" || want == "maxprotocol"
	var res string
	found := false
	for _, v := range s.Values {
		name := v.Name
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		if canonicalCommand(name) != want {
			continue
		}
		if protocol && strings.HasPrefix(strings.ToLower(v.Value), "dtls") {
			continue
		}
		res = v.Value
		found = true
	}
	return res, found
}

func canonicalCommand(name string) string {
	name = strings.ToLower(name)
	if name == "curves" {
		return "groups"
	}
	return name
}

// SplitList splits a colon-separated list such as Ciphersuites or
// SignatureAlgorithms into its entries, dropping empty ones.
func SplitList(v string) []string {
	res := []string{}
	for item := range strings.SplitSeq(v, ":") {
		item = strings.TrimSpace(item)
		if item != "" {
			res = append(res, item)
		}
	}
	return res
}

// SplitGroups splits a Groups value into group names. Groups may be arranged
// in tuples separated by / (OpenSSL 3.5), which are flattened. The * marker
// (send a key share) and the ? marker (ignore the group if unknown) are
// removed, so X25519MLKEM768 is listed as such however it is marked. An
// entry that removes a group from DEFAULT keeps its leading -.
func SplitGroups(v string) []string {
	res := []string{}
	for tuple := range strings.SplitSeq(v, "/") {
		for _, item := range SplitList(tuple) {
			item = strings.TrimLeft(item, "*?")
			if item != "" {
				res = append(res, item)
			}
		}
	}
	return res
}

// SplitSignatureAlgorithms splits a SignatureAlgorithms value, removing the
// ? marker (ignore the algorithm if unknown) from each entry.
func SplitSignatureAlgorithms(v string) []string {
	res := []string{}
	for _, item := range SplitList(v) {
		item = strings.TrimLeft(item, "?")
		if item != "" {
			res = append(res, item)
		}
	}
	return res
}
