// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path"
	"regexp"
	"strings"
)

// dnfValueFlags are the options of dnf 4 (dnf-4.14.0, `dnf --help` on Rocky
// Linux 9) and dnf 5 (dnf5-5.2.17, `dnf --help` on Fedora 41) that take a
// value. yum is dnf 4 on EL 8 and later and shares the yum 3 short options.
var dnfValueFlags = shellFlagSet(
	"-c", "--config", "--installroot", "--releasever", "--releasever-major", "--releasever-minor",
	"--setopt", "--setvar", "-R", "--randomwait", "-d", "--debuglevel", "-e", "--errorlevel",
	"--rpmverbosity", "--repo", "--repoid", "--enablerepo", "--disablerepo", "--enable-repo",
	"--disable-repo", "--enableplugin", "--disableplugin", "--enable-plugin", "--disable-plugin",
	"-x", "--exclude", "--excludepkgs", "--disableexcludes", "--disableexcludepkgs",
	"--repofrompath", "--color", "--destdir", "--downloaddir", "--comment", "--advisory",
	"--advisories", "--bz", "--bzs", "--cve", "--cves", "--sec-severity", "--secseverity",
	"--forcearch", "--dump-repo-config",
)

// aptValueFlags are the apt and apt-get options that take a value (apt 2.6.2,
// apt-private/private-cmndline.cc and apt-get(8)).
var aptValueFlags = shellFlagSet(
	"-o", "--option", "-c", "--config-file", "-t", "--target-release", "--default-release",
	"-a", "--host-architecture", "-P", "--build-profiles",
)

// shellValueFlags lists, per program, the options that may appear before the
// subcommand and take their value as the next argument. Options with an
// optional value (`--backup[=CONTROL]`) only accept it joined with `=`, so
// they are left out. Programs not listed here are treated as having no
// value-taking options.
var shellValueFlags = map[string]map[string]bool{
	// zypper 1.14.94, `zypper --help` in registry.suse.com/bci/bci-base:15.6
	"zypper": shellFlagSet(
		"-c", "--config", "--userdata", "-s", "--table-style", "-D", "--reposd-dir",
		"-C", "--cache-dir", "--raw-cache-dir", "--solv-cache-dir", "--pkg-cache-dir",
		"-p", "--plus-repo", "--plus-content", "--releasever", "-R", "--root", "--installroot",
	),
	"apt":     aptValueFlags,
	"apt-get": aptValueFlags,
	"dnf":     dnfValueFlags,
	"dnf5":    dnfValueFlags,
	"yum":     dnfValueFlags,
	// microdnf-3.9.1, `microdnf --help` on UBI 9 minimal
	"microdnf": shellFlagSet(
		"--config", "--disablerepo", "--disableplugin", "--enablerepo", "--enableplugin",
		"--installroot", "--releasever", "--setopt",
	),
	// apk-tools 2.14.13 (Alpine 3.21) and 3.0.11 (Alpine edge), global
	// options from `apk add --help`
	"apk": shellFlagSet(
		"-p", "--root", "-X", "--repository", "--arch", "--cache-dir", "--cache-max-age",
		"--keys-dir", "--progress-fd", "--repositories-file", "--repository-config",
		"--preupgrade-depends", "--timeout", "--wait", "--uvol-manager",
	),
	// GNU coreutils 9.1 install, `install --help`
	"install": shellFlagSet(
		"-g", "--group", "-m", "--mode", "-o", "--owner", "-S", "--suffix",
		"-t", "--target-directory", "--strip-program",
	),
	// git 2.56.1, global options in git(1) that take a separate value
	"git": shellFlagSet(
		"-C", "-c", "--config-env", "--git-dir", "--work-tree", "--namespace",
	),
}

// shellReservedPrefixes are the shell reserved words that can start a
// command without being the program: the program follows them
// (`then apt-get install`, `! grep -q x`).
var shellReservedPrefixes = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "while": true, "until": true,
	"do": true, "!": true, "{": true, "time": true,
}

// shellCompoundEnds are the reserved words that close a compound command.
// They run nothing themselves.
var shellCompoundEnds = map[string]bool{
	"fi": true, "done": true, "esac": true, "}": true,
}

// shellLoopHeaders are the reserved words whose command is a loop or case
// header (`for p in a b`), which names no program.
var shellLoopHeaders = map[string]bool{
	"for": true, "case": true, "select": true,
}

// shellTestCommands evaluate a condition (`[ -f x ]`, `[[ ... ]]`,
// `test -f x`) and run nothing, so they are not reported as commands. The
// command after `&&` or `||` still is.
var shellTestCommands = map[string]bool{
	"[": true, "[[": true, "test": true,
}

// shellSyntax is how a shell-form command is tokenized.
type shellSyntax int

const (
	// shellPOSIX is sh and its relatives: a backslash escapes
	shellPOSIX shellSyntax = iota
	// shellWindows is cmd or PowerShell: a backslash is a path character
	shellWindows
	// shellEither is a Windows-style Dockerfile (backtick escape) without a
	// SHELL: the default shell is cmd on a Windows image and sh on Linux
	shellEither
)

// isWindowsShell reports whether a SHELL instruction selects cmd or
// PowerShell, where a backslash is a path separator and not an escape.
func isWindowsShell(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	name := strings.ToLower(path.Base(strings.ReplaceAll(argv[0], `\`, "/")))
	switch strings.TrimSuffix(name, ".exe") {
	case "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

// shellNoSubcommand lists programs whose arguments never name a subcommand.
// `set -euo pipefail` sets shell options and `set -- a b` positional
// parameters.
var shellNoSubcommand = map[string]bool{
	"set": true,
}

func shellFlagSet(flags ...string) map[string]bool {
	m := make(map[string]bool, len(flags))
	for _, f := range flags {
		m[f] = true
	}
	return m
}

// shellSubcommand returns the first argument of a command that is neither an
// option nor the value of an option, for example `install` for
// `zypper -n --installroot /target install bash`.
func shellSubcommand(binary string, args []string) string {
	name := path.Base(binary)
	if shellNoSubcommand[name] {
		return ""
	}
	valueFlags := shellValueFlags[name]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a
		}
		if shellFlagTakesNextArg(valueFlags, a) {
			i++
		}
	}
	return ""
}

// shellFlagTakesNextArg reports whether the option a consumes the argument
// after it. `--opt=value` carries its value. In a cluster of short options
// (`-yR`), an option that takes a value uses the rest of the cluster (`-ofoo`)
// or, when it is the last letter, the next argument.
func shellFlagTakesNextArg(valueFlags map[string]bool, a string) bool {
	if len(valueFlags) == 0 || a == "-" || a == "--" {
		return false
	}
	if strings.HasPrefix(a, "--") {
		return !strings.Contains(a, "=") && valueFlags[a]
	}
	letters := a[1:]
	for j := 0; j < len(letters); j++ {
		if valueFlags["-"+letters[j:j+1]] {
			return j == len(letters)-1
		}
	}
	return false
}

// shellToken is a single lexed token from a shell script. Operator tokens
// (&&, ||, ;, |, &, newline) separate commands; everything else is a word.
type shellToken struct {
	text string
	op   bool
}

// lexShell tokenizes a shell command line into words and operators. It honors
// single quotes (literal), double quotes (with backslash escapes for " \ $ `),
// backslash escapes, line continuations, and `#` comments. It is intentionally
// lightweight: it does not interpret subshells, command substitutions, or
// redirections, treating their characters as ordinary word content; the `&`
// after an unquoted `>` or `<` (`2>&1`, `>&2`) stays part of the word. `&>` is
// a background job followed by a redirection in POSIX sh, so its `&`
// separates commands. With windows set, a backslash is an ordinary
// character, as in cmd and PowerShell.
func lexShell(s string, windows bool) []shellToken {
	var toks []shellToken
	var buf strings.Builder
	wordInProgress := false
	// redirectEnd is set while the word ends in an unquoted > or <
	redirectEnd := false

	flush := func() {
		if wordInProgress {
			toks = append(toks, shellToken{text: buf.String()})
			buf.Reset()
			wordInProgress = false
		}
		redirectEnd = false
	}

	runes := []rune(s)
	n := len(runes)
	for i := 0; i < n; {
		c := runes[i]
		switch c {
		case ' ', '\t', '\r':
			flush()
			i++
		case '\n', ';':
			flush()
			toks = append(toks, shellToken{text: string(c), op: true})
			i++
		case '&':
			// `2>&1` and `>&2` duplicate a file descriptor, they don't
			// separate commands
			if redirectEnd && i+1 < n && runes[i+1] != '&' {
				buf.WriteRune(c)
				redirectEnd = false
				i++
				continue
			}
			flush()
			if i+1 < n && runes[i+1] == '&' {
				toks = append(toks, shellToken{text: "&&", op: true})
				i += 2
			} else {
				toks = append(toks, shellToken{text: "&", op: true})
				i++
			}
		case '|':
			// `>|` overrides noclobber, it is not a pipe
			if redirectEnd && strings.HasSuffix(buf.String(), ">") {
				buf.WriteRune(c)
				redirectEnd = false
				i++
				continue
			}
			flush()
			if i+1 < n && runes[i+1] == '|' {
				toks = append(toks, shellToken{text: "||", op: true})
				i += 2
			} else {
				toks = append(toks, shellToken{text: "|", op: true})
				i++
			}
		case '#':
			if wordInProgress {
				buf.WriteRune(c)
				i++
				continue
			}
			// a comment runs to the end of the line; the newline itself is
			// left for the next iteration to emit as a command separator
			for i < n && runes[i] != '\n' {
				i++
			}
		case '\'':
			wordInProgress = true
			redirectEnd = false
			i++
			for i < n && runes[i] != '\'' {
				buf.WriteRune(runes[i])
				i++
			}
			if i < n {
				i++ // closing quote
			}
		case '"':
			wordInProgress = true
			redirectEnd = false
			i++
			for i < n && runes[i] != '"' {
				if runes[i] == '\\' && i+1 < n && !windows {
					nxt := runes[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' {
						buf.WriteRune(nxt)
						i += 2
						continue
					}
				}
				buf.WriteRune(runes[i])
				i++
			}
			if i < n {
				i++ // closing quote
			}
		case '\\':
			redirectEnd = false
			if windows {
				wordInProgress = true
				buf.WriteRune(c)
				i++
				continue
			}
			if i+1 < n {
				if runes[i+1] == '\n' {
					i += 2 // line continuation
					continue
				}
				wordInProgress = true
				buf.WriteRune(runes[i+1])
				i += 2
			} else {
				i++
			}
		default:
			wordInProgress = true
			buf.WriteRune(c)
			redirectEnd = c == '>' || c == '<'
			i++
		}
	}
	flush()
	return toks
}

var shellEnvAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// stripEnvAssignments removes leading VAR=value tokens (e.g. the
// `DEBIAN_FRONTEND=noninteractive` prefix on `apt-get install`) so the first
// remaining token is the executable. It stops at the first non-assignment.
func stripEnvAssignments(argv []string) []string {
	i := 0
	for i < len(argv) && shellEnvAssignment.MatchString(argv[i]) {
		i++
	}
	return argv[i:]
}

// shellRedirection matches a word that is a redirection, with its target
// joined (`>/dev/null`, `2>>log`) or as the next word (`>`, `2>`).
var shellRedirection = func() *regexp.Regexp {
	re := regexp.MustCompile(`^[0-9]*(>>|>&|>\||<<-?|<&|<>|>|<)`)
	re.Longest()
	return re
}()

// stripReservedPrefixes removes the reserved words, environment assignments
// and redirections in front of a command's program (`then DEBIAN_FRONTEND=x
// apt-get install`, `>/dev/null curl ...`).
func stripReservedPrefixes(argv []string) []string {
	for {
		stripped := stripEnvAssignments(argv)
		if len(stripped) > 0 && shellReservedPrefixes[stripped[0]] {
			stripped = stripped[1:]
		} else if len(stripped) > 0 && shellRedirection.MatchString(stripped[0]) {
			if m := shellRedirection.FindString(stripped[0]); m == stripped[0] && len(stripped) > 1 {
				stripped = stripped[2:] // the target is the next word
			} else {
				stripped = stripped[1:]
			}
		}
		if len(stripped) == len(argv) {
			return stripped
		}
		argv = stripped
	}
}

// parseShellCommands splits a shell script into individual commands on the
// top-level operators &&, ||, ;, |, & and newlines, then returns the argv of
// each command with any leading environment assignments and reserved words
// removed. Empty commands, the ends of compound commands (`fi`, `done`), loop
// headers (`for p in a b`), and case statement headers and patterns
// (`case "$arch" in`, `amd64|arm64)`) are dropped.
func parseShellCommands(script string) [][]string {
	return parseShellCommandsFor(script, shellPOSIX)
}

// parseShellCommandsFor is parseShellCommands with the given tokenization.
// For shellEither the script is read both ways: the Windows reading, plus
// every command that only the POSIX reading finds, so neither shell's
// quoting can hide a command or its arguments.
func parseShellCommandsFor(script string, syntax shellSyntax) [][]string {
	switch syntax {
	case shellWindows:
		return parseShellTokens(script, true)
	case shellEither:
		cmds := parseShellTokens(script, true)
		seen := map[string]bool{}
		for _, c := range cmds {
			seen[strings.Join(c, "\x00")] = true
		}
		for _, c := range parseShellTokens(script, false) {
			if key := strings.Join(c, "\x00"); !seen[key] {
				seen[key] = true
				cmds = append(cmds, c)
			}
		}
		return cmds
	default:
		return parseShellTokens(script, false)
	}
}

func parseShellTokens(script string, windows bool) [][]string {
	toks := lexShell(script, windows)

	var cmds [][]string
	var cur []string
	push := func() {
		argv := stripReservedPrefixes(cur)
		if len(argv) > 0 && !shellCompoundEnds[argv[0]] && !shellLoopHeaders[argv[0]] && !shellTestCommands[argv[0]] {
			cmds = append(cmds, argv)
		}
		cur = nil
	}

	// case statements: after `case WORD in`, the words up to a closing `)` are
	// a pattern, where `|` separates alternatives instead of piping; a pattern
	// follows `in` and every `;;`, until `esac`
	caseDepth := 0
	inCaseHeader := false
	expectPattern := false
	lastSemicolon := false
	// pattern holds the words skipped as a case pattern; if no `)` ends it,
	// they are reported as a command after all
	var pattern []string
	for _, t := range toks {
		if expectPattern {
			switch {
			case t.op:
			case t.text == "esac":
				caseDepth--
				expectPattern = false
				pattern = nil
			default:
				// the shell ends the pattern at the first `)`, and what
				// follows in the same word starts the command
				if _, rest, ok := strings.Cut(t.text, ")"); ok {
					expectPattern = false
					pattern = nil
					if rest != "" {
						cur = append(cur, rest)
					}
				} else {
					pattern = append(pattern, t.text)
				}
			}
			continue
		}
		if t.op {
			if t.text == ";" && lastSemicolon && caseDepth > 0 {
				push()
				expectPattern = true
				lastSemicolon = false
				continue
			}
			lastSemicolon = t.text == ";"
			if !inCaseHeader {
				push()
			}
			continue
		}
		lastSemicolon = false
		if inCaseHeader {
			if t.text == "in" {
				inCaseHeader = false
				caseDepth++
				expectPattern = true
			}
			continue
		}
		if len(stripReservedPrefixes(cur)) == 0 {
			if t.text == "case" {
				cur = nil
				inCaseHeader = true
				continue
			}
			if t.text == "esac" && caseDepth > 0 {
				caseDepth--
				cur = nil
				continue
			}
		}
		cur = append(cur, t.text)
	}
	if expectPattern && len(pattern) > 0 {
		cur = append(cur, pattern...)
	}
	push()

	return cmds
}
