// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	iofs "io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
)

// phpValue is the value of a constant or variable wp-config.php sets: a
// literal the file spells out, or code that only PHP can evaluate.
type phpValue struct {
	known bool
	value any    // bool, int64, float64, string or nil, when known
	code  string // the expression, when not known
}

// truthy is PHP's (bool) cast of a literal.
func (v phpValue) truthy() bool {
	switch x := v.value.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != "" && x != "0"
	}
	return false
}

// wpConfig is what a read of wp-config.php found. Only what the file spells
// out at its top level is known: a constant defined inside a condition, or
// one the file sets from code, is not.
type wpConfig struct {
	file        string
	constants   map[string]phpValue
	tablePrefix *phpValue
	// dynamic says why constants the file does not define may still be
	// defined when the site runs, such as an eval or an include. Empty when
	// the file defines everything it sets.
	dynamic string
}

// errNoWPConfig is the value of the wp-config.php fields when the file is not
// where WordPress looks for it.
var errNoWPConfig error = llx.NotFound(errors.New("no wp-config.php in the WordPress directory or the one above it"))

// readWPConfig finds and reads wp-config.php as WordPress does: in the
// WordPress directory, or in the directory above when that one holds no
// WordPress of its own.
func readWPConfig(fs afero.Fs, root string) (*wpConfig, error) {
	candidates := []string{path.Join(root, "wp-config.php")}
	parent := path.Dir(path.Clean(root))
	if ok, _ := afero.Exists(fs, path.Join(parent, "wp-settings.php")); !ok {
		candidates = append(candidates, path.Join(parent, "wp-config.php"))
	}
	for _, file := range candidates {
		data, err := afero.ReadFile(fs, file)
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		if err != nil {
			// A wp-config.php the scan may not read is there all the same.
			return nil, unreadable(err)
		}
		cfg := parseWPConfig(string(data))
		cfg.file = file
		return cfg, nil
	}
	return nil, errNoWPConfig
}

type tokenKind int

const (
	tokIdent tokenKind = iota
	tokVariable
	tokString
	tokNumber
	tokPunct
	tokCode // something only PHP can evaluate, such as an interpolated string or a heredoc
)

type token struct {
	kind tokenKind
	text string // the source text
	str  string // the value of a string literal
}

// lexPHP splits PHP source into tokens, dropping comments, whitespace and
// the text outside <?php ... ?>.
func lexPHP(src string) []token {
	var out []token
	i, n := 0, len(src)
	inPHP := false
	for i < n {
		if !inPHP {
			j := strings.Index(src[i:], "<?php")
			if j < 0 {
				return out
			}
			i += j + len("<?php")
			inPHP = true
			continue
		}
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "?>"):
			i += 2
			inPHP = false
			// A closing tag ends a statement.
			out = append(out, token{kind: tokPunct, text: ";"})
		case c == '#' || strings.HasPrefix(src[i:], "//"):
			for i < n && src[i] != '\n' && !strings.HasPrefix(src[i:], "?>") {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return out
			}
			i += 2 + j + 2
		case c == '\'':
			s, end := singleQuoted(src, i)
			out = append(out, token{kind: tokString, text: src[i:end], str: s})
			i = end
		case c == '"':
			s, end, plain := doubleQuoted(src, i)
			if plain {
				out = append(out, token{kind: tokString, text: src[i:end], str: s})
			} else {
				out = append(out, token{kind: tokCode, text: src[i:end]})
			}
			i = end
		case strings.HasPrefix(src[i:], "<<<"):
			end := heredocEnd(src, i)
			out = append(out, token{kind: tokCode, text: src[i:end]})
			i = end
		case c == '$':
			j := i + 1
			for j < n && isIdentByte(src[j]) {
				j++
			}
			out = append(out, token{kind: tokVariable, text: src[i:j]})
			if j == i+1 {
				j++ // $$ or ${: variable variables
			}
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < n && (isIdentByte(src[j]) || src[j] == '.') {
				j++
			}
			out = append(out, token{kind: tokNumber, text: src[i:j]})
			i = j
		case isIdentByte(c) || c == '\\':
			j := i
			for j < n && (isIdentByte(src[j]) || src[j] == '\\') {
				j++
			}
			out = append(out, token{kind: tokIdent, text: src[i:j]})
			i = j
		default:
			out = append(out, token{kind: tokPunct, text: string(c)})
			i++
		}
	}
	return out
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// singleQuoted reads a single-quoted string, where only \' and \\ are
// escapes.
func singleQuoted(src string, start int) (string, int) {
	var b strings.Builder
	for i := start + 1; i < len(src); i++ {
		switch {
		case src[i] == '\\' && i+1 < len(src) && (src[i+1] == '\'' || src[i+1] == '\\'):
			b.WriteByte(src[i+1])
			i++
		case src[i] == '\'':
			return b.String(), i + 1
		default:
			b.WriteByte(src[i])
		}
	}
	return b.String(), len(src)
}

// doubleQuoted reads a double-quoted string. plain is false when it
// interpolates a variable or uses an escape other than the common ones, so
// only PHP knows its value.
func doubleQuoted(src string, start int) (string, int, bool) {
	var b strings.Builder
	plain := true
	for i := start + 1; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			switch src[i+1] {
			case '"', '\\', '$':
				b.WriteByte(src[i+1])
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				plain = false
			}
			i++
		case c == '$' || c == '{' && i+1 < len(src) && src[i+1] == '$':
			plain = false
			b.WriteByte(c)
		case c == '"':
			return b.String(), i + 1, plain
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), len(src), plain
}

// heredocEnd finds the end of a heredoc or nowdoc that starts at start.
func heredocEnd(src string, start int) int {
	line := strings.IndexByte(src[start:], '\n')
	if line < 0 {
		return len(src)
	}
	label := strings.Trim(strings.TrimSpace(src[start+3:start+line]), `'"`)
	rest := start + line + 1
	for rest < len(src) {
		next := strings.IndexByte(src[rest:], '\n')
		end := len(src)
		if next >= 0 {
			end = rest + next
		}
		// Since PHP 7.3 the closing label may be indented and followed by
		// code, as in `EOT );`, but not by another label character: a line
		// starting with EOTable does not close EOT.
		body := strings.TrimLeft(src[rest:end], " \t")
		if strings.HasPrefix(body, label) && (len(body) == len(label) || !isLabelByte(body[len(label)])) {
			return end - len(body) + len(label)
		}
		if next < 0 {
			break
		}
		rest = end + 1
	}
	return len(src)
}

// isLabelByte reports whether c can be part of a PHP label: a letter, a digit,
// an underscore or a byte of a multi-byte character.
func isLabelByte(c byte) bool {
	return c == '_' || c >= 0x80 || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// literal reads a value made of one literal token, or of a minus and a
// number. Anything else is code.
func literal(toks []token) phpValue {
	code := joinTokens(toks)
	if len(toks) == 2 && toks[0].text == "-" && toks[1].kind == tokNumber {
		v := literal(toks[1:])
		switch x := v.value.(type) {
		case int64:
			return phpValue{known: true, value: -x}
		case float64:
			return phpValue{known: true, value: -x}
		}
		return phpValue{code: code}
	}
	if len(toks) != 1 {
		return phpValue{code: code}
	}
	t := toks[0]
	switch t.kind {
	case tokString:
		return phpValue{known: true, value: t.str}
	case tokNumber:
		if n, err := strconv.ParseInt(strings.ReplaceAll(t.text, "_", ""), 0, 64); err == nil {
			return phpValue{known: true, value: n}
		}
		if f, err := strconv.ParseFloat(strings.ReplaceAll(t.text, "_", ""), 64); err == nil {
			return phpValue{known: true, value: f}
		}
	case tokIdent:
		switch strings.ToLower(t.text) {
		case "true":
			return phpValue{known: true, value: true}
		case "false":
			return phpValue{known: true, value: false}
		case "null":
			return phpValue{known: true, value: nil}
		}
	}
	return phpValue{code: code}
}

func joinTokens(toks []token) string {
	parts := make([]string, len(toks))
	for i, t := range toks {
		parts[i] = t.text
	}
	return strings.Join(parts, " ")
}

// splitArgs splits the tokens between a call's parentheses at its top-level
// commas.
func splitArgs(toks []token) [][]token {
	var out [][]token
	depth, start := 0, 0
	for i, t := range toks {
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 && t.kind == tokPunct {
				out = append(out, toks[start:i])
				start = i + 1
			}
		}
	}
	return append(out, toks[start:])
}

// closing returns the index of the parenthesis that closes the one at open.
func closing(toks []token, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		if toks[i].kind != tokPunct {
			continue
		}
		switch toks[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks) - 1
}

// isWPSettings reports whether the statement tokens are the require of
// wp-settings.php that ends every wp-config.php.
func isWPSettings(stmt []token) bool {
	var b strings.Builder
	for _, t := range stmt {
		if t.kind == tokString {
			b.WriteString("'" + t.str + "'")
			continue
		}
		if t.text == "(" || t.text == ")" {
			continue
		}
		b.WriteString(t.text)
	}
	s := b.String()
	return s == "ABSPATH.'wp-settings.php'" || s == "ABSPATH.'/wp-settings.php'"
}

// parseWPConfig reads the constants and the table prefix wp-config.php sets.
func parseWPConfig(src string) *wpConfig {
	cfg := &wpConfig{constants: map[string]phpValue{}}
	toks := lexPHP(src)
	depth := 0
	// atStart is true where a new top-level statement starts: after ; { or }
	// and at the start of the file. A statement that follows the ) of an if
	// without braces does not start there, so it counts as conditional.
	atStart := true
	conditional := map[string]bool{}
	// A block opened by if ( ! defined( 'X' ) ) defines X only when nothing
	// else did: its define of X is a default, not a condition.
	defaults := map[string]phpValue{}
	guard, guardDepth := "", -1
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		unconditional := depth == 0 && atStart
		atStart = false

		switch {
		case t.kind == tokPunct && t.text == "{":
			depth++
			atStart = true
			continue
		case t.kind == tokPunct && t.text == "}":
			if depth > 0 {
				depth--
			}
			if depth == guardDepth {
				guard, guardDepth = "", -1
			}
			atStart = true
			continue
		case t.kind == tokIdent && strings.EqualFold(t.text, "if") && unconditional:
			if name, open, ok := notDefinedGuard(toks, i); ok {
				guard, guardDepth = name, depth
				i = open - 1
				continue
			}
		case t.kind == tokPunct && t.text == ";":
			atStart = true
			continue
		case t.kind == tokIdent && strings.EqualFold(t.text, "else"):
			continue
		}

		if t.kind == tokIdent {
			name := strings.ToLower(t.text)
			switch name {
			case "eval", "extract", "parse_ini_file":
				if cfg.dynamic == "" {
					cfg.dynamic = "runs " + name + "()"
				}
			case "include", "include_once", "require", "require_once":
				end := i + 1
				for end < len(toks) && toks[end].text != ";" {
					end++
				}
				if !isWPSettings(toks[i+1:min(end, len(toks))]) && cfg.dynamic == "" {
					cfg.dynamic = "includes another file (" + name + " " + joinTokens(toks[i+1:min(end, len(toks))]) + ")"
				}
			case "define":
				if i+1 >= len(toks) || toks[i+1].text != "(" {
					continue
				}
				end := closing(toks, i+1)
				args := splitArgs(toks[i+2 : end])
				i = end
				if len(args) < 2 || len(args[0]) != 1 || args[0][0].kind != tokString {
					if cfg.dynamic == "" {
						cfg.dynamic = "defines a constant whose name is code (" + joinTokens(args[0]) + ")"
					}
					continue
				}
				constName := args[0][0].str
				if constName == guard && depth == guardDepth+1 {
					defaults[constName] = literal(args[1])
					continue
				}
				if !unconditional {
					conditional[constName] = true
					continue
				}
				cfg.constants[constName] = literal(args[1])
			case "const":
				// const NAME = value;
				if !unconditional || i+2 >= len(toks) || toks[i+1].kind != tokIdent || toks[i+2].text != "=" {
					continue
				}
				end := i + 3
				for end < len(toks) && toks[end].text != ";" {
					end++
				}
				cfg.constants[toks[i+1].text] = literal(toks[i+3 : min(end, len(toks))])
				i = end - 1
			}
			continue
		}

		if t.kind == tokVariable && t.text == "$table_prefix" && unconditional && i+1 < len(toks) && toks[i+1].text == "=" {
			end := i + 2
			for end < len(toks) && toks[end].text != ";" {
				end++
			}
			v := literal(toks[i+2 : min(end, len(toks))])
			cfg.tablePrefix = &v
			i = end - 1
		}
	}
	for name, v := range defaults {
		if _, ok := cfg.constants[name]; !ok {
			cfg.constants[name] = v
		}
	}
	// A constant defined only under a condition has a value only PHP knows.
	for name := range conditional {
		if _, ok := cfg.constants[name]; !ok {
			cfg.constants[name] = phpValue{code: "a define() under a condition"}
		}
	}
	return cfg
}

// constant returns a constant's literal value. defined is false when the
// file does not define it; the error says why the value is unknown.
func (c *wpConfig) constant(name string) (v phpValue, defined bool, err error) {
	v, ok := c.constants[name]
	if !ok {
		if c.dynamic != "" {
			return v, false, fmt.Errorf("%s does not define %s, but it %s, so the site may define it when it runs", c.file, name, c.dynamic)
		}
		return v, false, nil
	}
	if !v.known {
		return v, true, fmt.Errorf("%s sets %s from code (%s), which only PHP can evaluate", c.file, name, v.code)
	}
	return v, true, nil
}

// flag is whether a constant is defined and truthy, as WordPress tests most
// of its constants.
func (c *wpConfig) flag(name string) (bool, error) {
	v, defined, err := c.constant(name)
	if err != nil {
		return false, err
	}
	return defined && v.truthy(), nil
}

func boolResult(v bool, err error) Field {
	if err != nil {
		return Field{Err: err}
	}
	return Field{Value: v}
}

// authKeyNames are the keys and salts wp-config.php defines.
var authKeyNames = []string{
	"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
	"AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT",
}

const keyPlaceholder = "put your unique phrase here"

// authKeysSet is whether all 8 keys and salts are defined, non-empty, not
// the sample placeholder, and pairwise distinct. One the file sets to a bad
// value decides it; one it sets from code leaves it unknown.
func (c *wpConfig) authKeysSet() Field {
	seen := map[string]bool{}
	var unknown error
	for _, name := range authKeyNames {
		v, defined, err := c.constant(name)
		switch {
		case err != nil:
			if unknown == nil {
				unknown = err
			}
			continue
		case !defined:
			return Field{Value: false}
		}
		s, ok := v.value.(string)
		if !ok {
			s = fmt.Sprint(v.value)
		}
		if strings.TrimSpace(s) == "" || s == keyPlaceholder || seen[s] {
			return Field{Value: false}
		}
		seen[s] = true
	}
	if unknown != nil {
		return Field{Err: unknown}
	}
	return Field{Value: true}
}

// fields returns the wordpress fields wp-config.php decides, computed as
// WordPress computes them.
func (c *wpConfig) fields() map[string]Field {
	out := map[string]Field{}

	debug, debugErr := c.flag("WP_DEBUG")
	out["debugEnabled"] = boolResult(debug, debugErr)
	out["debugDisplayEnabled"] = c.debugDisplay(debug, debugErr)
	out["debugLogEnabled"] = boolResult(c.flag("WP_DEBUG_LOG"))
	out["scriptDebugEnabled"] = boolResult(c.flag("SCRIPT_DEBUG"))

	noMods, modsErr := c.flag("DISALLOW_FILE_MODS")
	out["fileModsEnabled"] = boolResult(!noMods, modsErr)
	switch {
	case modsErr == nil && noMods:
		// DISALLOW_FILE_MODS turns the editor off as well.
		out["fileEditorEnabled"] = Field{Value: false}
	case modsErr != nil:
		out["fileEditorEnabled"] = Field{Err: modsErr}
	default:
		noEdit, err := c.flag("DISALLOW_FILE_EDIT")
		out["fileEditorEnabled"] = boolResult(!noEdit, err)
	}
	out["forceSslAdminEnabled"] = boolResult(c.flag("FORCE_SSL_ADMIN"))
	out["authKeysSet"] = c.authKeysSet()

	switch {
	case c.tablePrefix == nil:
		out["tablePrefix"] = Field{Err: fmt.Errorf("%s sets no $table_prefix at its top level", c.file)}
	case !c.tablePrefix.known:
		out["tablePrefix"] = Field{Err: fmt.Errorf("%s sets $table_prefix from code (%s), which only PHP can evaluate", c.file, c.tablePrefix.code)}
	default:
		out["tablePrefix"] = Field{Value: fmt.Sprint(c.tablePrefix.value)}
	}

	v, defined, err := c.constant("WP_AUTO_UPDATE_CORE")
	switch {
	case err != nil:
		out["coreAutoUpdate"] = Field{Err: err}
	case !defined:
		out["coreAutoUpdate"] = Field{Value: "minor"}
	default:
		switch x := v.value.(type) {
		case bool:
			out["coreAutoUpdate"] = Field{Value: strconv.FormatBool(x)}
		default:
			out["coreAutoUpdate"] = Field{Value: fmt.Sprint(x)}
		}
	}
	return out
}

// debugDisplay is whether WordPress shows debug output: WP_DEBUG on and
// WP_DEBUG_DISPLAY not set to false (it defaults to true).
func (c *wpConfig) debugDisplay(debug bool, debugErr error) Field {
	if debugErr != nil {
		return Field{Err: debugErr}
	}
	if !debug {
		return Field{Value: false}
	}
	v, defined, err := c.constant("WP_DEBUG_DISPLAY")
	if err != nil {
		return Field{Err: err}
	}
	return Field{Value: !defined || v.truthy()}
}

// displayOverride is the display_errors value WordPress sets with ini_set
// when it starts, if it sets one: on with WP_DEBUG and WP_DEBUG_DISPLAY, off
// with WP_DEBUG and a WP_DEBUG_DISPLAY that is false but not null.
func (c *wpConfig) displayOverride() (value, set bool, err error) {
	debug, err := c.flag("WP_DEBUG")
	if err != nil || !debug {
		return false, false, err
	}
	v, defined, err := c.constant("WP_DEBUG_DISPLAY")
	switch {
	case err != nil:
		return false, false, err
	case !defined || v.truthy():
		return true, true, nil
	case v.value == nil:
		return false, false, nil
	}
	return false, true, nil
}

// notDefinedGuard matches if ( ! defined( 'X' ) ) { at toks[i] and returns X
// and the index of the {.
func notDefinedGuard(toks []token, i int) (string, int, bool) {
	want := []string{"if", "(", "!", "defined", "(", "", ")", ")", "{"}
	if i+len(want) > len(toks) {
		return "", 0, false
	}
	for k, w := range want {
		t := toks[i+k]
		if w == "" {
			if t.kind != tokString {
				return "", 0, false
			}
			continue
		}
		if !strings.EqualFold(t.text, w) {
			return "", 0, false
		}
	}
	return toks[i+5].str, i + 8, true
}
