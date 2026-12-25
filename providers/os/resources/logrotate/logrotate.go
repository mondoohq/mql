// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package logrotate parses logrotate configuration files.
//
// The parser follows readConfigFile in logrotate's config.c (logrotate 3.22.0,
// https://github.com/logrotate/logrotate/blob/3.22.0/config.c) for the
// structure of a file:
//
//   - A line whose first non-blank character is a letter holds a keyword
//     (a directive). The keyword is the run of letters, and must be followed
//     by whitespace, "=" or the end of the file.
//   - A line whose first non-blank character is a slash, a double or single
//     quote, or a tilde starts a list of log paths. The list runs up to the
//     next '{', across as many lines as it takes. A line inside the list
//     whose first non-blank character is '#' is a comment; a '#' anywhere
//     else is part of a path.
//     A '}' before the '{', or no '{' before the end of the file, is an error
//     (parseGlobString).
//   - The list is split into paths the way popt's poptParseArgvString does:
//     on whitespace, with single and double quotes grouping and backslash
//     escaping the next character.
//   - After '{' the block's directives follow, on the rest of that line and on
//     the following lines, up to a '}'. Text after that '}' on the same line
//     is ignored (STATE_DEFINITION_END).
//   - prerotate, postrotate, firstaction, lastaction and preremove start a
//     script that ends at the first line whose first word is endscript.
//
// Errors are handled like logrotate does: an error inside a block drops that
// block and skips to the next line starting with '}' (STATE_SKIP_CONFIG); an
// error outside a block stops reading the file, keeping the blocks read
// before it.
package logrotate

import (
	"maps"
	"strings"
)

// Entry represents a single logrotate block for one log path.
// If a block specifies multiple paths, each path gets its own Entry
// with the same config values.
type Entry struct {
	File string
	// LineNumber is the line on which the block's path list starts, the same
	// for every path of the block.
	LineNumber int
	Path       string
	Config     map[string]string
}

// ParseContent parses the content of a logrotate configuration file and
// returns the global directives and per-path entries.
func ParseContent(filePath string, content string) (globalConfig map[string]string, entries []Entry) {
	p := &parser{lines: strings.Split(content, "\n"), idx: -1}
	globalConfig = make(map[string]string)

	for p.nextLine() {
		// A line can hold more than one statement: text after an endscript,
		// or after the '}' of a dropped block, is read again. Those cases
		// continue; every other one breaks to the next line.
		for {
			text := trimBlank(p.rest)
			switch {
			case text == "" || text[0] == '#':
				// blank line or comment

			case isPathStart(text[0]):
				startLine := p.idx + 1
				p.rest = text
				paths, ok := p.pathList()
				if !ok {
					return globalConfig, entries
				}
				conf, ok := p.block()
				if !ok {
					continue
				}
				for _, path := range paths {
					entries = append(entries, Entry{
						File:       filePath,
						LineNumber: startLine,
						Path:       path,
						Config:     copyMap(conf),
					})
				}

			case isAlpha(text[0]):
				key, value, ok := splitKeyword(text)
				if !ok {
					return globalConfig, entries
				}
				if isScriptKeyword(key) {
					if !p.skipScript() {
						return globalConfig, entries
					}
					continue
				}
				// include and tabooext only steer which files are read; file
				// discovery handles them.
				if isFlagKeyword(key) {
					globalConfig[key] = ""
					p.rest = text[len(key):]
					continue
				}
				if key != "include" && key != "tabooext" {
					globalConfig[key] = value
				}

			default:
				// A '}' without a block, or a line that is neither a keyword
				// nor a path.
				return globalConfig, entries
			}
			break
		}
	}

	return globalConfig, entries
}

// parser walks the lines of a file. rest holds the part of the current line
// that has not been read yet.
type parser struct {
	lines []string
	idx   int
	rest  string
}

func (p *parser) nextLine() bool {
	p.idx++
	if p.idx >= len(p.lines) {
		p.idx = len(p.lines)
		p.rest = ""
		return false
	}
	p.rest = p.lines[p.idx]
	return true
}

// pathList reads the log paths that start at p.rest, up to the '{' that opens
// their block, which may be several lines further down. On success p.rest is
// what follows the '{'.
func (p *parser) pathList() ([]string, bool) {
	var list strings.Builder
	line := p.rest
	for {
		for i := 0; i < len(line); i++ {
			switch line[i] {
			case '{':
				p.rest = line[i+1:]
				// Like parseGlobString, drop trailing whitespace first, so a
				// backslash just before the '{' line is a trailing one.
				paths, ok := splitArgv(strings.TrimRight(list.String(), " \t\n\r\v\f"))
				return paths, ok && len(paths) > 0
			case '}':
				return nil, false
			}
			list.WriteByte(line[i])
		}
		list.WriteByte('\n')

		// A following line that starts with '#' is a comment, even between
		// paths.
		for {
			if !p.nextLine() {
				return nil, false
			}
			if t := trimBlank(p.rest); t == "" || t[0] != '#' {
				break
			}
		}
		line = p.rest
	}
}

// block reads the directives of a block, starting at p.rest, through the '}'
// that closes it. It returns false when the block holds an error, in which
// case logrotate drops it; p.rest is then what follows the '}' that ended it.
func (p *parser) block() (map[string]string, bool) {
	conf := make(map[string]string)
	for {
		text := trimBlank(p.rest)
		switch {
		case text == "" || text[0] == '#':
			if !p.nextLine() {
				// logrotate keeps a block that the end of the file leaves open.
				return conf, true
			}

		case text[0] == '}':
			// Anything after the '}' on this line is ignored.
			p.rest = ""
			return conf, true

		case isAlpha(text[0]):
			key, value, ok := splitKeyword(text)
			if !ok {
				p.skipBlock()
				return nil, false
			}
			if isScriptKeyword(key) {
				if !p.skipScript() {
					return nil, false
				}
				continue
			}
			if isFlagKeyword(key) {
				conf[key] = ""
				p.rest = text[len(key):]
				continue
			}
			conf[key] = value
			p.rest = ""

		default:
			// A log path inside a block, or a line that is neither a
			// keyword nor a path.
			p.skipBlock()
			return nil, false
		}
	}
}

// skipBlock skips the rest of a block that holds an error, through the next
// line that has '}' in its first column, as logrotate's STATE_SKIP_CONFIG
// does. Scripts are skipped whole, so a '}' inside one does not end the block.
func (p *parser) skipBlock() {
	for p.nextLine() {
		if after, ok := strings.CutPrefix(p.rest, "}"); ok {
			p.rest = after
			return
		}
		if isScriptKeyword(leadingWord(p.rest)) {
			// Text after endscript is not looked at in a dropped block.
			p.skipScript()
		}
	}
}

// skipScript skips the body of a script, from the line after the one that
// started it through the line whose first word is endscript. p.rest is then
// what follows endscript on that line. It returns false if no endscript
// follows, which logrotate treats as an error in the file.
func (p *parser) skipScript() bool {
	for p.nextLine() {
		line := trimBlank(p.rest)
		if leadingWord(line) == "endscript" {
			p.rest = line[len("endscript"):]
			return true
		}
	}
	return false
}

// splitKeyword splits a directive into its keyword and value. The keyword is
// the run of letters at the start of the line; the value is the rest of the
// line after an optional "=", without a trailing comment. It returns false
// when the keyword runs straight into another character ("rotate5"), which
// logrotate rejects.
func splitKeyword(text string) (key string, value string, ok bool) {
	key = leadingWord(text)
	rest := text[len(key):]
	if rest != "" && !isSpace(rest[0]) && rest[0] != '=' {
		return "", "", false
	}
	rest = trimBlank(rest)
	rest = strings.TrimPrefix(rest, "=")
	if idx := strings.Index(rest, "#"); idx >= 0 {
		rest = rest[:idx]
	}
	return key, strings.TrimSpace(rest), true
}

// splitArgv splits a list of log paths the way popt's poptParseArgvString
// does (popt 1.19, src/poptparse.c): whitespace separates paths, single and
// double quotes group, and a backslash escapes the next character. Inside
// quotes a backslash only escapes the quote character. It returns false for
// a trailing backslash, which popt rejects.
func splitArgv(s string) ([]string, bool) {
	var (
		args  []string
		cur   strings.Builder
		quote byte
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			if c == '\\' {
				i++
				if i >= len(s) {
					return nil, false
				}
				if s[i] != quote {
					cur.WriteByte('\\')
				}
			}
			cur.WriteByte(s[i])
		case isSpace(c):
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '\\':
			i++
			if i >= len(s) {
				return nil, false
			}
			cur.WriteByte(s[i])
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args, true
}

// leadingWord returns the run of letters at the start of s, after blanks.
func leadingWord(s string) string {
	s = trimBlank(s)
	i := 0
	for i < len(s) && isAlpha(s[i]) {
		i++
	}
	return s[:i]
}

func isScriptKeyword(key string) bool {
	switch key {
	case "prerotate", "postrotate", "firstaction", "lastaction", "preremove":
		return true
	}
	return false
}

// isFlagKeyword reports whether a directive takes no argument. readConfigFile
// (logrotate 3.22, config.c) reads on right after it, so another directive or
// the '}' that closes the block may follow on the same line, as in
// `/var/log/x { daily missingok }`. Every other directive takes the rest of
// its line.
func isFlagKeyword(key string) bool {
	switch key {
	case "compress", "nocompress", "delaycompress", "nodelaycompress",
		"shred", "noshred", "allowhardlink", "noallowhardlink",
		"sharedscripts", "nosharedscripts", "copytruncate", "nocopytruncate",
		"renamecopy", "norenamecopy", "copy", "nocopy", "ifempty", "notifempty",
		"dateext", "nodateext", "dateyesterday", "datehourago", "noolddir",
		"mailfirst", "maillast", "nomail", "nocreate", "nocreateolddir",
		"hourly", "daily", "monthly", "yearly",
		"missingok", "nomissingok", "ignoreduplicates":
		return true
	}
	return false
}

// isPathStart reports whether c starts a list of log paths.
func isPathStart(c byte) bool {
	return c == '/' || c == '"' || c == '\'' || c == '~'
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// trimBlank drops leading blanks. '\r' is dropped as well, so a file with
// CRLF line endings still parses.
func trimBlank(s string) string {
	return strings.TrimLeft(s, " \t\r")
}

func copyMap(m map[string]string) map[string]string {
	cp := make(map[string]string, len(m))
	maps.Copy(cp, m)
	return cp
}
