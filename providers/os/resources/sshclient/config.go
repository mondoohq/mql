// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package sshclient parses OpenSSH client configuration (ssh_config) and
// known_hosts files.
package sshclient

import (
	"errors"
	"path"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/resources/sshd"
)

// Block is a Host or Match block of an ssh_config, or the settings before
// the first block (Kind "").
type Block struct {
	// Kind is "Host", "Match", or "" for settings outside any block.
	Kind string
	// Criteria is the block's argument as written, for example
	// "bastion *.internal" or "host prod exec \"test -f x\"".
	Criteria string
	// Patterns are the host patterns of a Host block.
	Patterns []string
	// Params maps a lowercase keyword to its first value: ssh uses the
	// first value it reads for a setting. The values of a cumulative keyword
	// (see cumulativeKeywords) are all kept (see appendCumulative).
	Params map[string]string
	Path   string
	Line   int
	Range  llx.Range
}

// Config is a parsed client configuration.
type Config struct {
	// Blocks in the order ssh reads them, includes expanded in place.
	Blocks []*Block
	// Files read, the configuration first.
	Files []string
	// IncludeDirs are the directories the Include patterns look in, without
	// glob characters. A file added there later changes what ssh reads.
	IncludeDirs []string
	// ExecLines are the lines that could make ssh run a command when it
	// evaluates the configuration (see mayRunCommand).
	ExecLines []Location
}

// Location is a line of a configuration file.
type Location struct {
	Path string
	Line int
}

type (
	// ContentFunc reads a file.
	ContentFunc func(path string) (string, error)
	// GlobFunc expands an Include pattern to the files it names.
	GlobFunc func(pattern string) ([]string, error)
)

const maxIncludeDepth = 16

// Parse reads the configuration at root and the files it includes. Relative
// Include paths resolve against the directory of the configuration, which is
// ~/.ssh for a user's file and /etc/ssh for the system one, as ssh does; a
// leading ~/ resolves against home, when known.
func Parse(root string, home string, content ContentFunc, glob GlobFunc) (*Config, error) {
	cfg := &Config{}
	win := IsWindowsPath(root)
	p := &parser{cfg: cfg, base: dirOf(root, win), home: home, win: win, content: content, glob: glob, seen: map[string]bool{}}
	p.cur = &Block{Params: map[string]string{}, Path: root, Line: 1, Range: llx.NewRange()}
	cfg.Blocks = append(cfg.Blocks, p.cur)
	if err := p.file(root, 0); err != nil {
		return nil, err
	}
	return cfg, nil
}

type parser struct {
	cfg  *Config
	cur  *Block
	base string
	home string
	// The configuration is on a Windows target: paths use backslashes and drive letters.
	win     bool
	content ContentFunc
	glob    GlobFunc
	seen    map[string]bool
}

func (p *parser) file(file string, depth int) error {
	if depth > maxIncludeDepth {
		return errors.New("ssh_config: Include nested too deeply in " + file)
	}
	if !p.seen[file] {
		p.cfg.Files = append(p.cfg.Files, file)
	}
	p.seen[file] = true

	text, err := p.content(file)
	if err != nil {
		return err
	}
	for i, raw := range strings.Split(text, "\n") {
		l, err := sshd.ParseLine([]rune(strings.TrimRight(raw, "\r")))
		if mayRunCommand(raw, err != nil) {
			p.cfg.ExecLines = append(p.cfg.ExecLines, Location{Path: file, Line: i + 1})
		}
		if err != nil {
			// One unreadable line must not hide the rest of the file.
			continue
		}
		key, args := l.Key(), l.Args()
		if key == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "host", "match":
			kind := "Host"
			if strings.EqualFold(key, "match") {
				kind = "Match"
			}
			b := &Block{Kind: kind, Criteria: args, Params: map[string]string{}, Path: file, Line: i + 1, Range: llx.NewRange().AddLineRange(uint32(i+1), uint32(i+1))}
			if kind == "Host" {
				b.Patterns = strings.Fields(args)
			}
			p.cur = b
			p.cfg.Blocks = append(p.cfg.Blocks, b)
		case "include":
			// An included file's lines continue the current block, as ssh reads
			// them, but a Host or Match block opened inside the included file
			// ends with that file: ssh restores the including file's block
			// after each file it includes (readconf.c), so the lines after the
			// Include line stay in the block they were written in.
			for _, pattern := range strings.Fields(args) {
				resolved := p.resolve(pattern)
				if d := globFreeDir(resolved, p.win); !slices.Contains(p.cfg.IncludeDirs, d) {
					p.cfg.IncludeDirs = append(p.cfg.IncludeDirs, d)
				}
				matches, err := p.glob(resolved)
				if err != nil {
					return err
				}
				for _, m := range matches {
					if p.seen[m] {
						continue
					}
					including := p.cur
					if err := p.file(m, depth+1); err != nil {
						return err
					}
					p.cur = including
				}
			}
		default:
			k := strings.ToLower(key)
			if cumulativeKeywords[k] {
				p.cur.Params[k] = appendCumulative(k, p.cur.Params[k], args)
			} else if _, ok := p.cur.Params[k]; !ok {
				p.cur.Params[k] = args
			}
			if p.cur.Path == file {
				p.cur.Range = p.cur.Range.AddLineRange(uint32(i+1), uint32(i+1))
			}
		}
	}
	return nil
}

// cumulativeKeywords are the ssh_config keywords whose values add up across
// lines instead of the first one winning, per ssh_config(5): "Multiple
// IdentityFile directives will add to the list of identities tried", and the
// same for CertificateFile, the three forwardings and SendEnv.
var cumulativeKeywords = map[string]bool{
	"certificatefile": true,
	"dynamicforward":  true,
	"identityfile":    true,
	"localforward":    true,
	"remoteforward":   true,
	"sendenv":         true,
}

// appendCumulative adds the arguments of one line of a cumulative keyword to
// the values read so far. SendEnv takes several names per line, so its names
// are joined with spaces, the way one SendEnv line lists them: two lines
// "SendEnv LANG" and "SendEnv LC_*" read the same as "SendEnv LANG LC_*". A
// name starting with "-" removes the names it matches that were added before
// (readconf.c, rm_env). The other keywords take one value per line, which
// can contain spaces (LocalForward 8080 127.0.0.1:80), so they are joined
// with commas.
func appendCumulative(keyword string, cur string, args string) string {
	if keyword != "sendenv" {
		if cur == "" {
			return args
		}
		return cur + "," + args
	}
	vals := strings.Fields(cur)
	for _, name := range strings.Fields(args) {
		if pattern, ok := strings.CutPrefix(name, "-"); ok {
			vals = slices.DeleteFunc(vals, func(v string) bool {
				matched, err := path.Match(pattern, v)
				return err == nil && matched
			})
			continue
		}
		vals = append(vals, name)
	}
	return strings.Join(vals, " ")
}

func (p *parser) resolve(pattern string) string {
	switch {
	case strings.HasPrefix(pattern, "~/") && p.home != "":
		return joinPath(p.win, p.home, pattern[2:])
	case p.win && IsWindowsPath(pattern), !p.win && path.IsAbs(pattern):
		return pattern
	default:
		return joinPath(p.win, p.base, pattern)
	}
}

// IsWindowsPath reports whether p is a Windows path: a drive letter (C:\, C:/)
// or a UNC path. The target's paths decide this, not the scanner's OS: a
// Windows host scanned from Linux still has Windows paths.
func IsWindowsPath(p string) bool {
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return strings.HasPrefix(p, `\\`)
}

// globFreeDir returns the directory of an Include pattern, leaving out every
// path element from the first one with a glob character on.
func globFreeDir(pattern string, win bool) string {
	d := dirOf(pattern, win)
	for strings.ContainsAny(d, "*?[") {
		next := dirOf(d, win)
		if next == d {
			break
		}
		d = next
	}
	return d
}

// mayRunCommand reports whether ssh could run a command when it evaluates a
// line: a Match line whose criteria name exec in any form (exec, !exec,
// Exec=..., quoted). It fails closed: any Match line, or a line the parser
// could not read, that contains "exec" in any case counts. ssh skips a line
// whose first non-blank character is #.
func mayRunCommand(raw string, unreadable bool) bool {
	line := strings.TrimLeft(raw, " \t")
	if line == "" || line[0] == '#' {
		return false
	}
	if !strings.Contains(strings.ToLower(line), "exec") {
		return false
	}
	if unreadable {
		return true
	}
	// OpenSSH splits the keyword at whitespace or '=' and strips quotes;
	// any line starting with match, quoted or not, counts.
	return strings.HasPrefix(strings.ToLower(strings.TrimLeft(line, `"`)), "match")
}

func dirOf(p string, win bool) string {
	if !win {
		return path.Dir(p)
	}
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[:i]
	}
	return p
}

func joinPath(win bool, base, rel string) string {
	if !win {
		return path.Join(base, rel)
	}
	return strings.TrimRight(base, `\/`) + `\` + strings.ReplaceAll(strings.TrimLeft(rel, `\/`), "/", `\`)
}

// HomeOf returns the home directory of a user's configuration in <home>/.ssh,
// so an Include of ~/... resolves; empty for any other configuration, such as
// the system-wide one.
func HomeOf(configPath string) string {
	win := IsWindowsPath(configPath)
	dir := dirOf(configPath, win)
	base := dir
	if i := strings.LastIndexAny(dir, `\/`); i >= 0 {
		base = dir[i+1:]
	}
	if base != ".ssh" {
		return ""
	}
	return dirOf(dir, win)
}

// LiteralHosts returns the host names Host blocks name without wildcards or
// negation, in file order and without duplicates.
func (c *Config) LiteralHosts() []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range c.Blocks {
		for _, h := range b.Patterns {
			if h == "" || strings.ContainsAny(h, "*?!") || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// Global returns the settings outside any block.
func (c *Config) Global() map[string]string {
	if len(c.Blocks) == 0 || c.Blocks[0].Kind != "" {
		return map[string]string{}
	}
	return c.Blocks[0].Params
}
