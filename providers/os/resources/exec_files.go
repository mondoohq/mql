// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path"
	"regexp"
	"strings"
)

// execWord is one word of a command line after quote removal. literal is
// false when the word is expanded before the command runs: by the shell (a
// variable, a command substitution, a glob, a brace expansion or a leading
// tilde outside single quotes) or by systemd (a variable or a specifier).
type execWord struct {
	text    string
	literal bool
}

// execContext is where a command runs, as far as the command line tells.
type execContext struct {
	// cwd is the current directory, empty when it is not known
	cwd string
	// path is the PATH a bare command name is looked up in, nil when it is
	// not known
	path []string
	// depth counts nested command lines (sh -c 'sh -c ...')
	depth int
}

// execMaxDepth bounds nesting; nothing real nests deeply.
const execMaxDepth = 8

// execResolver finds the files a command line executes: the program of each
// command and, where the program is a wrapper or an interpreter it knows,
// what that runs. It never guesses. A word the shell or systemd expands, a
// relative path from an unknown directory, a shell builtin, an option form
// it does not know and a bare name found in no PATH directory contribute
// nothing, so the result is a lower bound.
//
// An absolute path is reported whether or not a file is there. A bare name
// is reported in the first PATH directory that holds an executable of that
// name.
type execResolver struct {
	// lookup reports whether an executable file exists at a path
	lookup func(string) (bool, error)
}

// execFileSet collects paths once each, in the order they were found.
type execFileSet struct {
	list []string
	seen map[string]bool
}

func (s *execFileSet) add(p string) {
	if p == "" || s.seen[p] {
		return
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen[p] = true
	s.list = append(s.list, p)
}

// shellLineFiles returns the files a shell command line executes.
func (r execResolver) shellLineFiles(line string, ctx execContext) ([]string, error) {
	out := &execFileSet{}
	if err := r.shellLine(out, line, ctx); err != nil {
		return nil, err
	}
	return out.list, nil
}

// argvFiles returns the files a command given as words executes, for a
// command that no shell interprets.
func (r execResolver) argvFiles(commands [][]execWord, ctx execContext) ([]string, error) {
	out := &execFileSet{}
	for _, words := range commands {
		if err := r.argv(out, words, ctx); err != nil {
			return nil, err
		}
	}
	return out.list, nil
}

// shellNoFileWords are words that start a command the shell runs itself:
// reserved words and builtins. A command starting with one runs no file of
// its own.
var shellNoFileWords = map[string]bool{
	"[": true, "[[": true, "]]": true, "case": true, "esac": true, "for": true,
	"function": true, "in": true, "select": true,

	".": true, ":": true, "alias": true, "bg": true, "bind": true,
	"break": true, "builtin": true, "caller": true, "cd": true,
	"command": true, "compgen": true, "complete": true, "continue": true,
	"coproc": true, "declare": true, "dirs": true, "disown": true,
	"echo": true, "enable": true, "eval": true, "exec": true, "exit": true,
	"export": true, "false": true, "fc": true, "fg": true, "getopts": true,
	"hash": true, "help": true, "history": true, "jobs": true, "kill": true,
	"let": true, "local": true, "logout": true, "mapfile": true, "popd": true,
	"printf": true, "pushd": true, "pwd": true, "read": true,
	"readarray": true, "readonly": true, "return": true, "set": true,
	"shift": true, "shopt": true, "source": true, "suspend": true,
	"test": true, "times": true, "trap": true, "true": true, "type": true,
	"typeset": true, "ulimit": true, "umask": true, "unalias": true,
	"unset": true, "wait": true,
}

// shellPrefixWords are reserved words a command follows: the command after
// one still runs.
var shellPrefixWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "while": true,
	"until": true, "do": true, "!": true, "time": true, "fi": true,
	"done": true,
}

// shellNames are the shells whose `-c <command>` and `<script>` forms are
// followed.
var shellNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "zsh": true,
}

// reShellAssignment matches the name part of a NAME=value word.
var reShellAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// shellLine adds the files of every command of a shell command line. It
// follows the current directory through `cd` and the PATH through
// assignments, each only as far as it is certain.
func (r execResolver) shellLine(out *execFileSet, line string, ctx execContext) error {
	if ctx.depth > execMaxDepth {
		return nil
	}
	ctx.depth++
	commands, ok := splitShellCommands(line)
	if !ok {
		return nil
	}

	type scope struct {
		cwd       string
		path      []string
		chainOnly bool
	}
	var subshells []scope
	// chainOnly: cwd comes from a cd that may not have run, so it holds for
	// the commands joined to it with && only
	chainOnly := false
	groups := 0
	inCondition := false
	prevOp := ""

	for _, c := range commands {
		words := c.words
		op := c.op
		if chainOnly && prevOp != "&&" {
			ctx.cwd, chainOnly = "", false
		}
		before := prevOp
		prevOp = op

		switch {
		case inCondition:
			// the words of [[ ... ]] are not commands
			if hasLiteralWord(words, "]]") {
				inCondition = false
			}
			words = nil
		default:
			for len(words) > 0 && words[0].literal {
				w := words[0].text
				if w == "{" {
					groups++
				} else if w == "}" {
					groups = max(groups-1, 0)
				} else if !shellPrefixWords[w] {
					break
				}
				words = words[1:]
			}
		}

		if len(words) > 0 && words[0].literal {
			switch words[0].text {
			case "case", "function", "select":
				// what follows is not a list of simple commands
				return nil
			case "[[":
				inCondition = !hasLiteralWord(words, "]]")
				words = nil
			}
		}

		if len(words) > 0 {
			conditional := (before != "" && before != ";") || groups > 0 || len(subshells) > 0
			var err error
			ctx, chainOnly, err = r.shellCommand(out, words, op, conditional, ctx, chainOnly)
			if err != nil {
				return err
			}
		}

		switch op {
		case "(":
			subshells = append(subshells, scope{ctx.cwd, ctx.path, chainOnly})
		case ")":
			if n := len(subshells); n > 0 {
				ctx.cwd, ctx.path, chainOnly = subshells[n-1].cwd, subshells[n-1].path, subshells[n-1].chainOnly
				subshells = subshells[:n-1]
			}
		}
	}
	return nil
}

func hasLiteralWord(words []execWord, text string) bool {
	for _, w := range words {
		if w.literal && w.text == text {
			return true
		}
	}
	return false
}

// shellCommand adds the files of one simple command and returns the context
// the next command runs in. op is the operator after the command;
// conditional says the command may not run at all.
func (r execResolver) shellCommand(out *execFileSet, words []execWord, op string, conditional bool, ctx execContext, chainOnly bool) (execContext, bool, error) {
	// NAME=value words before the command only set its environment
	cmdCtx := ctx
	pathSet := false
	for len(words) > 0 && reShellAssignment.MatchString(words[0].text) {
		if v, isPath := strings.CutPrefix(words[0].text, "PATH="); isPath {
			cmdCtx.path, pathSet = assignedSearchPath(v, words[0].literal), true
		}
		words = words[1:]
	}
	if len(words) == 0 {
		// an assignment on its own lasts for the rest of the line
		if pathSet {
			ctx.path = cmdCtx.path
			if conditional {
				ctx.path = nil
			}
		}
		return ctx, chainOnly, nil
	}
	if !words[0].literal {
		return ctx, chainOnly, nil
	}

	switch name := words[0].text; name {
	case "cd":
		dir := ""
		if len(words) == 2 && words[1].literal && words[1].text != "-" {
			dir = joinKnownDir(ctx.cwd, words[1].text)
		}
		switch {
		case dir == "":
			return withCwd(ctx, ""), false, nil
		case op == "&&":
			// the next command runs only when cd succeeded
			return withCwd(ctx, dir), conditional, nil
		case op == ";" && !conditional:
			return withCwd(ctx, dir), false, nil
		}
		return withCwd(ctx, ""), false, nil
	case "export":
		for _, w := range words[1:] {
			if v, isPath := strings.CutPrefix(w.text, "PATH="); isPath {
				ctx.path = assignedSearchPath(v, w.literal && !conditional)
			}
		}
		return ctx, chainOnly, nil
	case ".", "source":
		if len(words) > 1 {
			out.add(scriptPath(words[1], cmdCtx.cwd))
		}
		return ctx, chainOnly, nil
	case "exec", "command":
		rest := words[1:]
		// with an option, or with nothing to run, it runs no file
		if len(rest) == 0 || !rest[0].literal || strings.HasPrefix(rest[0].text, "-") || shellNoFileWords[rest[0].text] {
			return ctx, chainOnly, nil
		}
		return ctx, chainOnly, r.argv(out, rest, cmdCtx)
	default:
		if shellNoFileWords[name] {
			return ctx, chainOnly, nil
		}
	}
	return ctx, chainOnly, r.argv(out, words, cmdCtx)
}

func withCwd(ctx execContext, cwd string) execContext {
	ctx.cwd = cwd
	return ctx
}

// assignedSearchPath is the PATH an assignment sets, unknown when its value
// is not literal.
func assignedSearchPath(value string, literal bool) []string {
	if !literal || value == "" {
		return nil
	}
	return splitSearchPath(value)
}

// splitSearchPath splits a PATH value. An empty element stands for the
// current directory.
func splitSearchPath(value string) []string {
	dirs := strings.Split(value, ":")
	for i, d := range dirs {
		if d == "" {
			dirs[i] = "."
		}
	}
	return dirs
}

// joinKnownDir places a path: an absolute one as written, a relative one in
// cwd when that is known, and "" otherwise.
func joinKnownDir(cwd string, p string) string {
	switch {
	case p == "":
		return ""
	case path.IsAbs(p):
		return path.Clean(p)
	case cwd != "":
		return path.Join(cwd, p)
	}
	return ""
}

// argv adds the program a command runs and, for a wrapper or interpreter,
// what the program runs in turn.
func (r execResolver) argv(out *execFileSet, words []execWord, ctx execContext) error {
	if ctx.depth > execMaxDepth || len(words) == 0 || !words[0].literal || words[0].text == "" {
		return nil
	}
	ctx.depth++
	name := words[0].text
	file, err := r.locate(name, ctx)
	if err != nil {
		return err
	}
	out.add(file)

	args := words[1:]
	base := path.Base(name)
	switch {
	case base == "run-parts":
		out.add(runPartsDir(args, ctx.cwd))
	case shellNames[base]:
		return r.shellArguments(out, args, ctx)
	case base == "su" || base == "runuser":
		// the command runs in the target user's login environment
		if line, ok := suCommand(args); ok {
			ctx.cwd, ctx.path = "", nil
			return r.shellLine(out, line, ctx)
		}
	case base == "flock":
		rest, ctx, ok := execWrappers[base].command(args, ctx)
		if !ok {
			return nil
		}
		if len(rest) >= 2 && rest[0].literal && rest[0].text == "-c" {
			if rest[1].literal {
				return r.shellLine(out, rest[1].text, ctx)
			}
			return nil
		}
		return r.argv(out, rest, ctx)
	default:
		if script, ok := interpreterScript(base, args, ctx.cwd); ok {
			out.add(script)
			return nil
		}
		if w, ok := execWrappers[base]; ok {
			if rest, ctx, ok := w.command(args, ctx); ok {
				return r.argv(out, rest, ctx)
			}
		}
	}
	return nil
}

// locate returns the file a command name runs: an absolute path as given, a
// relative path from the current directory when that is known, and a bare
// name from the first PATH directory that holds it. Anything else is "".
func (r execResolver) locate(name string, ctx execContext) (string, error) {
	if strings.Contains(name, "/") {
		return joinKnownDir(ctx.cwd, name), nil
	}
	for _, dir := range ctx.path {
		if !path.IsAbs(dir) {
			// a relative PATH entry depends on the directory the command
			// starts in; the file it would find cannot be told
			return "", nil
		}
		candidate := path.Join(dir, name)
		ok, err := r.lookup(candidate)
		if err != nil {
			return "", err
		}
		if ok {
			return candidate, nil
		}
	}
	return "", nil
}

// shellArguments follows the arguments of a shell: `-c <command>` into the
// command line, and a script path to the script. Any other form adds nothing.
func (r execResolver) shellArguments(out *execFileSet, args []execWord, ctx execContext) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.literal {
			return nil
		}
		if a.text == "--" {
			if i+1 < len(args) {
				out.add(scriptPath(args[i+1], ctx.cwd))
			}
			return nil
		}
		if strings.HasPrefix(a.text, "-") && len(a.text) > 1 {
			flags := a.text[1:]
			// -o and -O take an argument and long options vary by shell: not
			// followed
			if strings.ContainsAny(flags, "oO-") {
				return nil
			}
			if strings.Contains(flags, "c") {
				if i+1 >= len(args) || !args[i+1].literal {
					return nil
				}
				// a login or interactive shell reads its startup files,
				// which usually set PATH
				if strings.ContainsAny(flags, "li") {
					ctx.path = nil
				}
				return r.shellLine(out, args[i+1].text, ctx)
			}
			// with -s the commands come from standard input and the words
			// after it are their arguments
			if strings.Contains(flags, "s") {
				return nil
			}
			continue
		}
		if strings.HasPrefix(a.text, "+") {
			return nil
		}
		out.add(scriptPath(a, ctx.cwd))
		return nil
	}
	return nil
}

// scriptPath returns the script a shell is given, when it is a literal path
// that is absolute or relative to a known directory.
func scriptPath(w execWord, cwd string) string {
	if !w.literal {
		return ""
	}
	// a bare name is looked up in the current directory and, by bash, in
	// PATH: not followed
	if !strings.Contains(w.text, "/") {
		return ""
	}
	return joinKnownDir(cwd, w.text)
}

// reInterpreter matches the script interpreters whose script argument is
// followed, with the version suffix distributions install them under.
var reInterpreter = regexp.MustCompile(`^(python|perl|ruby|php|node|nodejs)[0-9.]*$`)

// interpreterFlags are the options without a value that may precede the
// script, by interpreter.
var interpreterFlags = map[string]map[string]bool{
	"python": {"-u": true, "-B": true, "-E": true, "-s": true, "-S": true, "-O": true, "-OO": true, "-I": true, "-b": true, "-q": true, "-v": true},
	"perl":   {"-w": true, "-T": true, "-t": true},
	"ruby":   {"-w": true},
	"php":    {"-q": true},
	"node":   {},
	"nodejs": {},
}

// interpreterScript returns the script a script interpreter is given. ok is
// false when base is not an interpreter; the script is "" when the arguments
// name none that can be placed (inline code, a module, an unknown option).
// An interpreter reads a script named without a directory from the current
// directory.
func interpreterScript(base string, args []execWord, cwd string) (script string, ok bool) {
	m := reInterpreter.FindStringSubmatch(base)
	if m == nil {
		return "", false
	}
	flags := interpreterFlags[m[1]]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.literal {
			return "", true
		}
		switch {
		case flags[a.text]:
			continue
		case a.text == "--" || (m[1] == "php" && a.text == "-f"):
			if i+1 < len(args) && args[i+1].literal {
				return joinKnownDir(cwd, args[i+1].text), true
			}
			return "", true
		case strings.HasPrefix(a.text, "-"):
			return "", true
		}
		return joinKnownDir(cwd, a.text), true
	}
	return "", true
}

// execWrapper describes the command line of a program that runs another:
// options, then the command.
type execWrapper struct {
	// flags are the options without a value
	flags []string
	// valueFlags are the options whose value is the next word, attached to a
	// short option, or after "=" on a long one
	valueFlags []string
	// positional is the number of words between the options and the command
	positional int
	// assignments: NAME=value words may precede the command
	assignments bool
	// numeric: -<number> is an option (nice -10)
	numeric bool
	// ownPath: the program looks the command up in a PATH of its own
	ownPath bool
}

// execWrappers are the wrappers whose command is followed. An option that
// is not listed, such as one that changes the directory or hands the command
// to a shell, stops the following.
var execWrappers = map[string]execWrapper{
	"env": {
		flags:       []string{"-i", "--ignore-environment", "-0", "--null", "-v", "--debug"},
		valueFlags:  []string{"-u", "--unset"},
		assignments: true,
	},
	"nice":    {valueFlags: []string{"-n", "--adjustment"}, numeric: true},
	"ionice":  {flags: []string{"-t", "--ignore"}, valueFlags: []string{"-c", "--class", "-n", "--classdata"}},
	"nohup":   {},
	"chronic": {flags: []string{"-v", "-e"}},
	"setsid":  {flags: []string{"-c", "--ctty", "-f", "--fork", "-w", "--wait"}},
	"timeout": {
		flags:      []string{"--preserve-status", "--foreground", "-v", "--verbose"},
		valueFlags: []string{"-s", "--signal", "-k", "--kill-after"},
		positional: 1,
	},
	"systemd-cat": {
		valueFlags: []string{"-t", "--identifier", "-p", "--priority", "--stderr-priority", "--level-prefix"},
	},
	"flock": {
		flags: []string{
			"-s", "--shared", "-x", "-e", "--exclusive", "-u", "--unlock", "-n", "--nb", "--nonblock",
			"-o", "--close", "-F", "--no-fork", "--verbose",
		},
		valueFlags: []string{"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"},
		positional: 1,
	},
	"sudo": {
		flags: []string{
			"-n", "--non-interactive", "-E", "--preserve-env", "-H", "--set-home", "-b", "--background",
			"-k", "--reset-timestamp", "-S", "--stdin", "-P", "--preserve-groups", "-A", "--askpass",
		},
		valueFlags: []string{
			"-u", "--user", "-g", "--group", "-p", "--prompt", "-r", "--role", "-t", "--type",
			"-T", "--command-timeout", "-C", "--close-from", "-h", "--host",
		},
		assignments: true,
		// sudo looks the command up in its secure_path when one is set
		ownPath: true,
	},
}

func (w execWrapper) has(list []string, opt string) bool {
	for _, o := range list {
		if o == opt {
			return true
		}
	}
	return false
}

// command returns the command a wrapper runs and the context it runs in. ok
// is false when the arguments are not in a form the wrapper is known to
// take.
func (w execWrapper) command(args []execWord, ctx execContext) ([]execWord, execContext, bool) {
	i := 0
options:
	for i < len(args) {
		t := args[i].text
		if !strings.HasPrefix(t, "-") || t == "-" {
			break
		}
		if !args[i].literal {
			return nil, ctx, false
		}
		switch {
		case t == "--":
			i++
			break options
		case w.has(w.flags, t):
			i++
		case w.has(w.valueFlags, t):
			i += 2
		case strings.HasPrefix(t, "--"):
			name, _, hasValue := strings.Cut(t, "=")
			if !hasValue || !w.has(w.valueFlags, name) {
				return nil, ctx, false
			}
			i++
		case w.numeric && isAllDigits(t[1:]):
			i++
		default:
			// a cluster of short options, the last of which may take a value
			i++
			for j := 1; j < len(t); j++ {
				opt := "-" + t[j:j+1]
				if w.has(w.flags, opt) {
					continue
				}
				if !w.has(w.valueFlags, opt) {
					return nil, ctx, false
				}
				if j == len(t)-1 {
					i++
				}
				break
			}
		}
	}
	if w.assignments {
		for i < len(args) && reShellAssignment.MatchString(args[i].text) {
			if v, isPath := strings.CutPrefix(args[i].text, "PATH="); isPath {
				ctx.path = assignedSearchPath(v, args[i].literal)
			}
			i++
		}
	}
	i += w.positional
	if i >= len(args) {
		return nil, ctx, false
	}
	if w.ownPath {
		ctx.path = nil
	}
	return args[i:], ctx, true
}

// suFlags and suValueFlags are the options of su and runuser, without and
// with a value.
var (
	suFlags = map[string]bool{
		"-": true, "-l": true, "--login": true, "-m": true, "-p": true, "--preserve-environment": true,
		"-f": true, "--fast": true, "-P": true, "--pty": true,
	}
	suValueFlags = map[string]bool{
		"-s": true, "--shell": true, "-g": true, "--group": true, "-G": true, "--supp-group": true,
		"-w": true, "--whitelist-environment": true, "-u": true, "--user": true,
	}
)

// suCommand returns the command line `su -c <command>` hands to the user's
// shell. ok is false when there is none or an option is not known.
func suCommand(args []execWord) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.literal {
			return "", false
		}
		switch {
		case a.text == "-c" || a.text == "--command":
			if i+1 < len(args) && args[i+1].literal {
				return args[i+1].text, true
			}
			return "", false
		case strings.HasPrefix(a.text, "--command="):
			return strings.TrimPrefix(a.text, "--command="), true
		case suValueFlags[a.text]:
			i++
		case suFlags[a.text] || !strings.HasPrefix(a.text, "-"):
		default:
			return "", false
		}
	}
	return "", false
}

// runPartsOptionsWithArgument are the run-parts options whose argument is a
// separate word.
var runPartsOptionsWithArgument = map[string]bool{
	"-a": true, "--arg": true, "-u": true, "--umask": true,
	"--regex": true, "--ignore-suffixes": true,
}

// runPartsDir returns the directory a run-parts command runs the files of,
// or "" when it runs none (--test, --list) or the directory is not a literal
// path that can be placed.
func runPartsDir(args []execWord, cwd string) string {
	var dirs []execWord
	options := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !options:
			dirs = append(dirs, a)
		case !a.literal && strings.HasPrefix(a.text, "-"):
			return ""
		case a.text == "--":
			options = false
		case a.text == "--test" || a.text == "--list":
			return ""
		case runPartsOptionsWithArgument[a.text]:
			i++
		case strings.HasPrefix(a.text, "-") && len(a.text) > 1:
		default:
			dirs = append(dirs, a)
		}
	}
	if len(dirs) != 1 || !dirs[0].literal {
		return ""
	}
	return joinKnownDir(cwd, dirs[0].text)
}

// shellCommand is one simple command of a shell command line: its words and
// the operator that ends it ("&&", "||", ";", "|", "&", "(", ")" or "" at the
// end of the line).
type shellCommand struct {
	words []execWord
	op    string
}

// splitShellCommands splits a shell command line into its simple commands.
// Redirections are dropped. A command and a process substitution are kept as
// part of the word they are in, which they make not literal. ok is false
// when the line cannot be split with confidence: its quoting or a
// substitution is not closed, or a "(" follows a word (a function
// definition or an extended glob).
func splitShellCommands(s string) (commands []shellCommand, ok bool) {
	var words []execWord
	var b strings.Builder
	literal, inWord, dropNext, bracket, brace := true, false, false, false, false
	flush := func() {
		if inWord {
			text := b.String()
			// "[" alone is the test builtin, "x[ab]" a glob
			if bracket && strings.Contains(text, "]") {
				literal = false
			}
			// "{" and "{}" are words, "{a,b}" is a brace expansion
			if brace && text != "{" && text != "{}" {
				literal = false
			}
			if !dropNext {
				words = append(words, execWord{text: text, literal: literal})
			}
			dropNext = false
		}
		b.Reset()
		literal, inWord, bracket, brace = true, false, false, false
	}
	end := func(op string) {
		flush()
		dropNext = false
		commands = append(commands, shellCommand{words: words, op: op})
		words = nil
	}
	redirect := func(i int) (int, bool) {
		// a file descriptor number before the operator is part of it
		if inWord && literal && isAllDigits(b.String()) {
			b.Reset()
			inWord = false
		}
		flush()
		for i < len(s) && strings.IndexByte("<>&|-", s[i]) >= 0 {
			i++
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		// <(...) and >(...) run a command of their own
		if i < len(s) && s[i] == '(' {
			return i, false
		}
		// the next word is the redirection's target
		dropNext = true
		return i, true
	}

	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case ' ', '\t':
			flush()
			i++
		case '\n', ';':
			end(";")
			i++
			if c == ';' && i < len(s) && s[i] == ';' {
				i++
			}
		case '&':
			switch {
			case i+1 < len(s) && s[i+1] == '&':
				end("&&")
				i += 2
			case i+1 < len(s) && s[i+1] == '>':
				var fine bool
				if i, fine = redirect(i); !fine {
					return nil, false
				}
			default:
				end("&")
				i++
			}
		case '|':
			switch {
			case i+1 < len(s) && s[i+1] == '|':
				end("||")
				i += 2
			case i+1 < len(s) && s[i+1] == '&':
				end("|")
				i += 2
			default:
				end("|")
				i++
			}
		case '(':
			if inWord || len(words) > 0 {
				return nil, false
			}
			end("(")
			i++
		case ')':
			end(")")
			i++
		case '<', '>':
			var fine bool
			if i, fine = redirect(i); !fine {
				return nil, false
			}
		case '#':
			if !inWord {
				end("")
				return commands, true
			}
			b.WriteByte(c)
			i++
		case '\'':
			closing := strings.IndexByte(s[i+1:], '\'')
			if closing < 0 {
				return nil, false
			}
			b.WriteString(s[i+1 : i+1+closing])
			inWord = true
			i += closing + 2
		case '"':
			i++
			closed := false
			for i < len(s) {
				d := s[i]
				if d == '"' {
					closed = true
					i++
					break
				}
				if d == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
					if s[i+1] != '\n' {
						b.WriteByte(s[i+1])
					}
					i += 2
					continue
				}
				if d == '$' || d == '`' {
					literal = false
					after, fine := skipShellSubstitution(s, i)
					if !fine {
						return nil, false
					}
					b.WriteString(s[i:after])
					i = after
					continue
				}
				b.WriteByte(d)
				i++
			}
			if !closed {
				return nil, false
			}
			inWord = true
		case '\\':
			if i+1 < len(s) {
				if s[i+1] != '\n' {
					b.WriteByte(s[i+1])
					inWord = true
				}
				i += 2
			} else {
				i++
			}
		case '$', '`':
			literal = false
			after, fine := skipShellSubstitution(s, i)
			if !fine {
				return nil, false
			}
			b.WriteString(s[i:after])
			inWord = true
			i = after
		case '*', '?':
			literal = false
			b.WriteByte(c)
			inWord = true
			i++
		case '[':
			bracket = true
			b.WriteByte(c)
			inWord = true
			i++
		case '{':
			brace = true
			b.WriteByte(c)
			inWord = true
			i++
		case '~':
			if !inWord {
				literal = false
			}
			b.WriteByte(c)
			inWord = true
			i++
		default:
			b.WriteByte(c)
			inWord = true
			i++
		}
	}
	end("")
	return commands, true
}

// skipShellSubstitution returns the index after the expansion that starts at
// s[i], which is "$" or "`": a $(...) or `...` command substitution, a ${...}
// parameter expansion, or the "$" alone. Expansions, backquotes and quoted
// strings nested inside are skipped whole, so a ")" or "}" in them does not
// close the outer one: `$(echo ${v:-)})` ends at its last ")". As in the
// shell, a ${...} ends at its first "}" outside a nested expansion or quote,
// so `${v:-}}` leaves the second "}" as a literal. ok is false when it is not
// closed.
func skipShellSubstitution(s string, i int) (after int, ok bool) {
	if s[i] == '`' {
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '\\':
				j++
			case '`':
				return j + 1, true
			}
		}
		return 0, false
	}
	if i+1 >= len(s) {
		return i + 1, true
	}
	var opener, closer byte
	switch s[i+1] {
	case '{':
		opener, closer = '{', '}'
	case '(':
		opener, closer = '(', ')'
	default:
		return i + 1, true
	}
	depth := 1
	for j := i + 2; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '\'':
			closing := strings.IndexByte(s[j+1:], '\'')
			if closing < 0 {
				return 0, false
			}
			j += closing + 1
		case '"':
			end, fine := skipDoubleQuoted(s, j)
			if !fine {
				return 0, false
			}
			j = end
		case '$', '`':
			end, fine := skipShellSubstitution(s, j)
			if !fine {
				return 0, false
			}
			j = end - 1
		case opener:
			// A ${...} has no nested braces of its own outside an expansion;
			// only $(...) counts parentheses, for subshells and $((...)).
			if opener == '(' {
				depth++
			}
		case closer:
			depth--
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return 0, false
}

// skipDoubleQuoted returns the index of the quote that closes the
// double-quoted string starting at s[i], skipping escapes and the expansions
// nested in it. ok is false when it is not closed.
func skipDoubleQuoted(s string, i int) (end int, ok bool) {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '$', '`':
			after, fine := skipShellSubstitution(s, j)
			if !fine {
				return 0, false
			}
			j = after - 1
		case '"':
			return j, true
		}
	}
	return 0, false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
