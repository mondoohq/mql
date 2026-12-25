// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sudoers

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// AliasRegex matches alias definitions (User_Alias, Host_Alias, Cmnd_Alias, Runas_Alias)
	AliasRegex = regexp.MustCompile(`^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\s+(\w+)\s*=\s*(.+)$`)
	// DefaultsRegex matches Defaults lines
	DefaultsRegex = regexp.MustCompile(`^Defaults\b`)
	// IncludeRegex matches @include and #include directives (sudo 1.9.1+)
	IncludeRegex = regexp.MustCompile(`^[@#]include\s+(.+)$`)
	// IncludedirRegex matches @includedir and #includedir directives (sudo 1.9.1+)
	IncludedirRegex = regexp.MustCompile(`^[@#]includedir\s+(.+)$`)
	// TagRegex matches sudo tags (NOPASSWD, SETENV, etc.)
	TagRegex = regexp.MustCompile(`\b(` + tagNames + `)\s*:\s*`)
)

const tagNames = `NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT`

// UserSpec represents a user specification entry in sudoers. A line that
// gives several host specs separated by ':' (`alice ALL = /bin/ls : web1 =
// /bin/df`) yields one UserSpec per host spec; they share File, LineNumber
// and Users, and Index is the host spec's position in the line.
type UserSpec struct {
	File        string
	LineNumber  int
	Index       int
	Users       []string
	Hosts       []string
	RunasUsers  []string
	RunasGroups []string
	Tags        []string
	Commands    []string
}

// Default represents one setting of a Defaults line in sudoers. A line that
// sets several parameters (`Defaults env_reset, timestamp_timeout=15`) yields
// one Default per parameter; they share File, LineNumber and Raw, and Index is
// the setting's position in the line's list.
type Default struct {
	File       string
	LineNumber int
	Index      int
	Raw        string
	Scope      string
	Target     string
	Parameter  string
	Value      string
	Operation  string
	Negated    bool
}

// Alias represents an alias definition in sudoers. A line that defines
// several aliases separated by ':' (`User_Alias A = alice : B = bob`) yields
// one Alias per definition, and Index is its position in the line.
type Alias struct {
	File       string
	LineNumber int
	Index      int
	Type       string
	Name       string
	Members    []string
}

// ParseUserSpecs parses user specification entries from sudoers content
func ParseUserSpecs(filePath string, content string) []UserSpec {
	var entries []UserSpec
	lines := strings.Split(content, "\n")

	// Track line continuations
	var continuedLine string
	var continuedLineNum int

	for lineNum, line := range lines {
		actualLineNum := lineNum + 1

		// Handle line continuations
		if strings.HasSuffix(strings.TrimSpace(line), "\\") {
			if continuedLine == "" {
				continuedLineNum = actualLineNum
			}
			continuedLine += strings.TrimSuffix(strings.TrimSpace(line), "\\") + " "
			continue
		}

		// If we were continuing a line, append this final part
		if continuedLine != "" {
			line = continuedLine + line
			actualLineNum = continuedLineNum
			continuedLine = ""
		}

		// Skip empty lines and comments, including one after an entry
		line = StripComment(line)
		if line == "" {
			continue
		}

		// Skip include directives
		if IncludeRegex.MatchString(line) || IncludedirRegex.MatchString(line) {
			continue
		}

		// Parse the line
		parsed := parseLine(line)
		if parsed == nil || parsed.entryType != "user_spec" {
			continue
		}

		// The host specs after the first, each with its own runas specs and
		// tags; the users are those the line starts with.
		specs := []*parsedLine{parsed}
		for _, hostSpec := range splitEntries(line)[1:] {
			if p := parseHostSpec(hostSpec); p != nil {
				p.users = parsed.users
				specs = append(specs, p)
			}
		}

		for i, p := range specs {
			entries = append(entries, UserSpec{
				File:        filePath,
				LineNumber:  actualLineNum,
				Index:       i,
				Users:       p.users,
				Hosts:       p.hosts,
				RunasUsers:  p.runasUsers,
				RunasGroups: p.runasGroups,
				Tags:        p.tags,
				Commands:    p.commands,
			})
		}
	}

	return entries
}

// ParseDefaults parses Defaults entries from sudoers content
func ParseDefaults(filePath string, content string) []Default {
	var defaults []Default
	lines := strings.Split(content, "\n")

	// Track line continuations
	var continuedLine string
	var continuedLineNum int

	for lineNum, line := range lines {
		actualLineNum := lineNum + 1

		// Handle line continuations
		if strings.HasSuffix(strings.TrimSpace(line), "\\") {
			if continuedLine == "" {
				continuedLineNum = actualLineNum
			}
			continuedLine += strings.TrimSuffix(strings.TrimSpace(line), "\\") + " "
			continue
		}

		// If we were continuing a line, append this final part
		if continuedLine != "" {
			line = continuedLine + line
			actualLineNum = continuedLineNum
			continuedLine = ""
		}

		// Skip empty lines and comments, including one after an entry
		line = StripComment(line)
		if line == "" {
			continue
		}

		// Only process Defaults lines
		if !DefaultsRegex.MatchString(line) {
			continue
		}

		// One Defaults line sets every item of its comma-separated list
		scope, target, settings := ParseDefaultsEntries(line)
		for i, setting := range settings {
			defaults = append(defaults, Default{
				File:       filePath,
				LineNumber: actualLineNum,
				Index:      i,
				Raw:        line,
				Scope:      scope,
				Target:     target,
				Parameter:  setting.Parameter,
				Value:      setting.Value,
				Operation:  setting.Operation,
				Negated:    setting.Negated,
			})
		}
	}

	return defaults
}

// ParseAliases parses alias definitions from sudoers content
func ParseAliases(filePath string, content string) []Alias {
	var aliases []Alias
	lines := strings.Split(content, "\n")

	// Track line continuations
	var continuedLine string
	var continuedLineNum int

	for lineNum, line := range lines {
		actualLineNum := lineNum + 1

		// Handle line continuations
		if strings.HasSuffix(strings.TrimSpace(line), "\\") {
			if continuedLine == "" {
				continuedLineNum = actualLineNum
			}
			continuedLine += strings.TrimSuffix(strings.TrimSpace(line), "\\") + " "
			continue
		}

		// If we were continuing a line, append this final part
		if continuedLine != "" {
			line = continuedLine + line
			actualLineNum = continuedLineNum
			continuedLine = ""
		}

		// Skip empty lines and comments, including one after an entry
		line = StripComment(line)
		if line == "" {
			continue
		}

		// Check for alias definitions
		matches := AliasRegex.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		aliasType := matches[1] // User_Alias, Host_Alias, etc.

		// Convert alias type to lowercase without "_Alias" suffix
		typeStr := strings.ToLower(strings.TrimSuffix(aliasType, "_Alias"))

		// One line can define several aliases of its type, separated by ':'
		index := 0
		for _, spec := range splitEntries(line[len(aliasType):]) {
			aliasName, aliasValue, ok := strings.Cut(spec, "=")
			aliasName = strings.TrimSpace(aliasName)
			if !ok || aliasName == "" {
				continue
			}

			// Commands stay as written: their escapes (`\,`) are part of the
			// command line sudoers documents.
			members := splitCmndSpecs(aliasValue)
			if typeStr != "cmnd" {
				members = splitNames(aliasValue)
			}

			aliases = append(aliases, Alias{
				File:       filePath,
				LineNumber: actualLineNum,
				Index:      index,
				Type:       typeStr,
				Name:       aliasName,
				Members:    members,
			})
			index++
		}
	}

	return aliases
}

// DefaultSetting is one item of a Defaults line's parameter list.
type DefaultSetting struct {
	Parameter string
	Value     string
	// Operation is "=", "+=", "-=", or "" for a flag.
	Operation string
	Negated   bool
}

// ParseDefaultsLine parses a Defaults line and returns the components of its
// first setting. Use ParseDefaultsEntries to read every setting of the line.
// Returns: scope, target, parameter, value, operation, negated
func ParseDefaultsLine(line string) (string, string, string, string, string, bool) {
	scope, target, settings := ParseDefaultsEntries(line)
	if len(settings) == 0 {
		return scope, target, "", "", "", false
	}
	first := settings[0]
	return scope, target, first.Parameter, first.Value, first.Operation, first.Negated
}

// ParseDefaultsEntries parses a Defaults line as sudoers(5) defines it:
//
//	Default_Entry ::= Default_Type Parameter_List
//	Default_Type  ::= 'Defaults' | 'Defaults' '@' Host_List |
//	                  'Defaults' ':' User_List | 'Defaults' '!' Cmnd_List |
//	                  'Defaults' '>' Runas_List
//	Parameter_List ::= Parameter | Parameter ',' Parameter_List
//	Parameter     ::= Parameter '=' Value | Parameter '+=' Value |
//	                  Parameter '-=' Value | '!'* Parameter
//
// It returns the scope (global, user, host, command or runas), the scope's
// target list as written ("alice,bob"), and one DefaultSetting per item of
// the parameter list. Commas inside a double-quoted value or escaped with a
// backslash belong to the value.
func ParseDefaultsEntries(line string) (string, string, []DefaultSetting) {
	// Strip "Defaults" prefix. A scope specifier follows it directly
	// ("Defaults!/usr/bin/su"); after whitespace, "!" negates a global
	// parameter ("Defaults !authenticate").
	line = strings.TrimPrefix(line, "Defaults")

	scope := "global"
	target := ""

	// Check for scope specifiers
	if len(line) > 0 {
		switch line[0] {
		case ':': // User-specific
			scope = "user"
		case '@': // Host-specific
			scope = "host"
		case '>': // Runas-specific
			scope = "runas"
		case '!': // Command-specific
			scope = "command"
		}
		if scope != "global" {
			target, line = splitDefaultsTarget(line[1:])
		}
	}

	var settings []DefaultSetting
	for _, item := range splitDefaultsList(line) {
		if setting, ok := parseDefaultSetting(item); ok {
			settings = append(settings, setting)
		}
	}
	return scope, target, settings
}

// splitDefaultsTarget splits the target list of a scoped Defaults line from
// its parameter list. The list ends at the first whitespace that is not next
// to a comma, so "alice, bob !lecture" has the target "alice,bob".
func splitDefaultsTarget(s string) (string, string) {
	var items []string
	rest := s
	for {
		item, after := splitOnWhitespace(rest)
		after = strings.TrimLeft(after, " \t")
		// "alice ,bob": the comma starts the remainder
		for strings.HasPrefix(after, ",") {
			item += ","
			after = strings.TrimLeft(after[1:], " \t")
		}
		items = append(items, item)
		rest = after
		if !strings.HasSuffix(item, ",") || rest == "" {
			break
		}
	}
	return strings.Join(items, ""), rest
}

// splitDefaultsList splits a Defaults parameter list on the commas that
// separate its items. A comma inside double quotes or escaped with a
// backslash is part of a value.
func splitDefaultsList(s string) []string {
	var items []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
		case c == '"':
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ',' && !inQuote:
			items = append(items, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	items = append(items, cur.String())

	res := items[:0]
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			res = append(res, item)
		}
	}
	return res
}

// parseDefaultSetting parses one item of a Defaults parameter list:
// `flag`, `!flag`, `name=value`, `name+=value` or `name-=value`, with
// optional whitespace around the operator.
func parseDefaultSetting(item string) (DefaultSetting, bool) {
	var res DefaultSetting

	// sudo accepts repeated negation; each '!' toggles it
	for strings.HasPrefix(item, "!") {
		res.Negated = !res.Negated
		item = strings.TrimLeft(item[1:], " \t")
	}

	// The parameter name ends at the operator. Names are letters, digits and
	// underscores, so the first '=' (with an optional '+' or '-' before it)
	// is the operator, and an '=' in the value stays in the value.
	if idx := strings.IndexByte(item, '='); idx != -1 {
		name := item[:idx]
		res.Operation = "="
		if strings.HasSuffix(name, "+") {
			res.Operation = "+="
			name = name[:len(name)-1]
		} else if strings.HasSuffix(name, "-") {
			res.Operation = "-="
			name = name[:len(name)-1]
		}
		res.Parameter = strings.TrimSpace(name)
		res.Value = unquoteDefaultValue(strings.TrimSpace(item[idx+1:]))
	} else {
		res.Parameter = strings.TrimSpace(item)
	}

	return res, res.Parameter != ""
}

// unquoteDefaultValue removes the double quotes around a value and the
// backslashes that escape a character in it ("a\,b" is "a,b").
func unquoteDefaultValue(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if !strings.Contains(v, "\\") {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// splitOnWhitespace splits s at the first space or tab and returns the leading
// token plus the remainder with its leading whitespace removed. Sudoers accepts
// either separator between a scoped Defaults target and its parameter.
func splitOnWhitespace(s string) (string, string) {
	idx := strings.IndexAny(s, " \t")
	if idx == -1 {
		return s, ""
	}
	return s[:idx], strings.TrimLeft(s[idx:], " \t")
}

// parsedLine represents a parsed line from a sudoers file (internal use)
type parsedLine struct {
	entryType   string
	users       []string
	hosts       []string
	runasUsers  []string
	runasGroups []string
	tags        []string
	commands    []string
}

// parseLine parses a single line from a sudoers file
func parseLine(line string) *parsedLine {
	// Filter out comments; #1000 is a numeric uid, not a comment
	line = StripComment(line)
	if line == "" {
		return nil
	}

	// Filter out empty lines
	if strings.TrimSpace(line) == "" {
		return nil
	}

	// Check for Defaults entries
	if DefaultsRegex.MatchString(line) {
		return &parsedLine{
			entryType: "defaults",
		}
	}

	// Check for alias definitions
	if AliasRegex.MatchString(line) {
		return &parsedLine{
			entryType: "alias",
		}
	}

	// Check for include directives
	if IncludeRegex.MatchString(line) || IncludedirRegex.MatchString(line) {
		return &parsedLine{
			entryType: "include",
		}
	}

	// Parse user specification
	// Format: user host=(runasuser:runasgroup) tag: command
	result := &parsedLine{
		entryType: "user_spec",
	}

	// Only the first host spec; see splitEntries for the others
	line = splitEntries(line)[0]

	// The first `=` separates the "user host" portion from the command
	// specification. Whitespace around it is optional, so both
	// `bob ALL=(root) /bin/ls` and `bob ALL = (root) /bin/ls` are valid; the
	// user and host lists never contain an `=`.
	eq := strings.Index(line, "=")
	if eq == -1 {
		return nil
	}
	userHost := strings.TrimSpace(line[:eq])
	remaining := strings.TrimSpace(line[eq+1:])

	// Split the "user host" portion into the user and host lists
	tokens := smartSplit(userHost)
	if len(tokens) < 2 {
		return nil
	}

	// Find the boundary between user list and host list
	var userEndIndex int
	for i, token := range slices.Backward(tokens) {
		token := strings.TrimSpace(token)
		if strings.HasSuffix(token, ",") {
			continue
		}
		if i > 0 && strings.HasSuffix(strings.TrimSpace(tokens[i-1]), ",") {
			continue
		}
		if i < len(tokens)-1 {
			userEndIndex = i
			break
		}
		userEndIndex = i - 1
		break
	}

	if userEndIndex < 0 {
		return nil
	}

	// Split into user and host parts
	userTokens := tokens[:userEndIndex+1]
	hostTokens := tokens[userEndIndex+1:]

	// Join and parse
	userPart := strings.Join(userTokens, " ")
	result.users = splitNames(userPart)

	hostPart := strings.Join(hostTokens, " ")
	result.hosts = splitNames(hostPart)

	// Extract tags and commands from remaining
	extractTagsAndCommands(result, remaining)
	return result
}

// parseHostSpec parses one `Host_List = Cmnd_Spec_List` that follows a ':'
// in a user specification. The users are left for the caller to fill in.
func parseHostSpec(spec string) *parsedLine {
	hosts, cmnds, ok := strings.Cut(spec, "=")
	if !ok {
		return nil
	}
	result := &parsedLine{
		entryType: "user_spec",
		hosts:     splitNames(hosts),
	}
	extractTagsAndCommands(result, strings.TrimSpace(cmnds))
	return result
}

// splitEntries splits a user specification or alias line on the ':' that
// separates its entries, as sudoers(5) defines them:
//
//	User_Spec ::= User_List Host_List '=' Cmnd_Spec_List \
//	              (':' Host_List '=' Cmnd_Spec_List)*
//	Alias     ::= 'User_Alias' User_Alias_Spec (':' User_Alias_Spec)* | ...
//
// A ':' does not separate entries when it is escaped (`\:`), quoted, inside
// a runas spec such as `(root:wheel)`, ends a tag (`NOPASSWD:`) or digest
// (`sha256:`), starts a non-Unix group (`%:admins`), or is part of an IPv6
// address or prefix. A line without a separator is returned whole.
func splitEntries(line string) []string {
	var res []string
	start := 0
	depth := 0
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\':
			i++ // the escaped character is literal
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == ':' && depth == 0 && isEntrySeparator(line, i):
			res = append(res, line[start:i])
			start = i + 1
		}
	}
	return append(res, line[start:])
}

// colonWords are the words a ':' ends without separating entries: the tags
// and the digest algorithms of a Cmnd_Spec.
var colonWords = func() map[string]bool {
	res := map[string]bool{"sha224": true, "sha256": true, "sha384": true, "sha512": true}
	for _, tag := range strings.Split(tagNames, "|") {
		res[tag] = true
	}
	return res
}()

// isEntrySeparator reports whether the unquoted ':' at line[i], outside
// parentheses, separates two entries; see splitEntries.
func isEntrySeparator(line string, i int) bool {
	if i > 0 && line[i-1] == '%' {
		return false
	}

	// the word before the ':', blanks allowed in between (`NOPASSWD :`)
	end := i
	for end > 0 && (line[end-1] == ' ' || line[end-1] == '\t') {
		end--
	}
	begin := end
	for begin > 0 && isWordChar(line[begin-1]) {
		begin--
	}
	if colonWords[line[begin:end]] {
		return false
	}

	// an IPv6 address such as fe80::1 or 2001:db8::/32
	begin = i
	for begin > 0 && isIPv6Char(line[begin-1]) {
		begin--
	}
	end = i + 1
	for end < len(line) && isIPv6Char(line[end]) {
		end++
	}
	addr := line[begin:end]
	if strings.Contains(addr, "/") {
		if p, err := netip.ParsePrefix(addr); err == nil && p.Addr().Is6() {
			return false
		}
	} else if a, err := netip.ParseAddr(addr); err == nil && a.Is6() {
		return false
	}
	return true
}

func isWordChar(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIPv6Char(c byte) bool {
	return c == ':' || c == '.' || c == '/' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// tagPrefixRegex matches one tag at the start of a command spec.
var tagPrefixRegex = regexp.MustCompile(`^(` + tagNames + `)\s*:\s*`)

// optionPrefixRegex matches one Option_Spec at the start of a command spec,
// such as `CWD=/tmp` or `TIMEOUT=1h30m`. A value may be double-quoted.
var optionPrefixRegex = regexp.MustCompile(`^(?:CWD|CHROOT|TIMEOUT|NOTBEFORE|NOTAFTER|ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)\s*=\s*(?:"(?:[^"\\]|\\.)*"|\S+)\s*`)

// digestPrefixRegex matches one Digest_Spec at the start of a command spec,
// such as `sha256:<base64 or hex digest>`. In a Digest_List
// (`sha224:...,sha512:... /bin/ls`) the comma splits the list into items, so
// the digests before the last one form an item without a command.
var digestPrefixRegex = regexp.MustCompile(`^sha(?:224|256|384|512)\s*:\s*[^\s,]+\s*`)

// extractTagsAndCommands parses the comma-separated Cmnd_Spec list after the
// `=` of a user specification. Each item may start with its own runas spec
// and tags, which apply to that command and the ones after it:
//
//	(ALL:ALL) NOPASSWD: /bin/date, PASSWD: /bin/hostname, (operator) /bin/ls
//
// Option specs (`CWD=/tmp`, `TIMEOUT=10m`, ...) and digests
// (`sha256:<digest>`) in front of a command are not part of the command and
// are dropped.
//
// The list is split on unquoted commas first, so a tag or runas spec in a
// later item never swallows the commands before it. Runas users, groups and
// tags from all items are collected in order of appearance, without
// duplicates.
func extractTagsAndCommands(result *parsedLine, remaining string) {
	for _, item := range splitCmndSpecs(remaining) {
		for {
			item = strings.TrimSpace(item)
			if strings.HasPrefix(item, "(") {
				end := strings.Index(item, ")")
				if end == -1 {
					break
				}
				users, groups := parseRunasSpec(item[1:end])
				if result.runasUsers == nil {
					result.runasUsers = users
					result.runasGroups = groups
				} else {
					result.runasUsers = appendUnique(result.runasUsers, users...)
					result.runasGroups = appendUnique(result.runasGroups, groups...)
				}
				item = item[end+1:]
				continue
			}
			if m := tagPrefixRegex.FindStringSubmatchIndex(item); m != nil {
				result.tags = appendUnique(result.tags, item[m[2]:m[3]])
				item = item[m[1]:]
				continue
			}
			if m := optionPrefixRegex.FindStringIndex(item); m != nil {
				item = item[m[1]:]
				continue
			}
			if m := digestPrefixRegex.FindStringIndex(item); m != nil {
				item = item[m[1]:]
				continue
			}
			break
		}
		if item != "" {
			result.commands = append(result.commands, item)
		}
	}
}

// parseRunasSpec parses the inside of a `(users:groups)` runas spec. Without a
// colon only users are given and groups stay nil.
func parseRunasSpec(spec string) ([]string, []string) {
	if parts := splitUnquoted(spec, ':'); len(parts) > 1 {
		return splitNames(parts[0]), splitNames(strings.Join(parts[1:], ":"))
	}
	return splitNames(spec), nil
}

func appendUnique(list []string, items ...string) []string {
	for _, item := range items {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}

// splitCmndSpecs splits a Cmnd_Spec list on commas that are not quoted,
// escaped, or inside a leading runas spec such as `(root, daemon)`.
func splitCmndSpecs(s string) []string {
	var items []string
	var current strings.Builder
	inQuote := false
	inRunas := false
	escaped := false

	for _, ch := range s {
		if escaped {
			current.WriteRune(ch)
			escaped = false
			continue
		}

		switch {
		case ch == '\\':
			escaped = true
		case ch == '"':
			inQuote = !inQuote
		case ch == '(' && !inQuote && strings.TrimSpace(current.String()) == "":
			inRunas = true
		case ch == ')' && inRunas:
			inRunas = false
		case ch == ',' && !inQuote && !inRunas:
			if item := strings.TrimSpace(current.String()); item != "" {
				items = append(items, item)
			}
			current.Reset()
			continue
		}
		current.WriteRune(ch)
	}

	if item := strings.TrimSpace(current.String()); item != "" {
		items = append(items, item)
	}
	return items
}

// smartSplit splits a string on runs of spaces or tabs but respects quoted
// strings. Distribution-shipped sudoers files separate the user, host and
// command fields with tabs, so splitting on spaces alone drops every rule.
func smartSplit(s string) []string {
	var parts []string
	var current strings.Builder
	inQuote := false
	escaped := false

	for _, ch := range s {
		if escaped {
			current.WriteRune(ch)
			escaped = false
			continue
		}

		if ch == '\\' {
			escaped = true
			current.WriteRune(ch)
			continue
		}

		if ch == '"' {
			inQuote = !inQuote
			current.WriteRune(ch)
			continue
		}

		if (ch == ' ' || ch == '\t') && !inQuote {
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
			continue
		}

		current.WriteRune(ch)
	}

	if current.Len() > 0 {
		parts = append(parts, current.String())
	}

	return parts
}

// SplitCommands splits command specifications by comma (exported for testing)
func SplitCommands(s string) []string {
	var commands []string
	var current strings.Builder
	inQuote := false
	escaped := false

	for _, ch := range s {
		if escaped {
			current.WriteRune(ch)
			escaped = false
			continue
		}

		if ch == '\\' {
			escaped = true
			current.WriteRune(ch)
			continue
		}

		if ch == '"' {
			inQuote = !inQuote
			current.WriteRune(ch)
			continue
		}

		if ch == ',' && !inQuote {
			if current.Len() > 0 {
				commands = append(commands, strings.TrimSpace(current.String()))
				current.Reset()
			}
			continue
		}

		current.WriteRune(ch)
	}

	if current.Len() > 0 {
		commands = append(commands, strings.TrimSpace(current.String()))
	}

	return commands
}

// splitNames splits a comma-separated list of users, groups or hosts into the
// names sudo compares with, so `"%domain admins", dom\ user` gives
// `%domain admins` and `dom user`. Empty items are dropped.
func splitNames(s string) []string {
	parts := splitUnquoted(s, ',')
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if name := unescapeName(strings.TrimSpace(part)); name != "" {
			result = append(result, name)
		}
	}
	return result
}

// splitUnquoted splits s at each sep that is neither inside double quotes nor
// escaped with a backslash.
func splitUnquoted(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '"':
			inQuote = !inQuote
		case s[i] == sep && !inQuote:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// unescapeName drops the quotes and backslashes of a name the way sudo's lexer
// does (fill_txt and the INSTR state in toke.l). Outside double quotes a
// backslash is dropped and the next character kept, and `\x41` is the
// character with that hex code. Inside double quotes only `\"` is an escape.
func unescapeName(s string) string {
	if !strings.ContainsAny(s, `"\`) {
		return s
	}
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			continue
		case c == '\\' && i+1 < len(s) && (!inQuote || s[i+1] == '"'):
			i++
			c = s[i]
			if c == 'x' && i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					c = byte(v)
					i += 2
				}
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// SmartSplit is exported for testing
func SmartSplit(s string) []string {
	return smartSplit(s)
}

// ParseLine is exported for testing
func ParseLine(line string) *parsedLine {
	return parseLine(line)
}

// ParsedLine provides access to internal parsedLine fields for testing
type ParsedLine struct {
	EntryType   string
	Users       []string
	Hosts       []string
	RunasUsers  []string
	RunasGroups []string
	Tags        []string
	Commands    []string
}

// ToParsedLine converts internal parsedLine to exported ParsedLine for testing
func ToParsedLine(p *parsedLine) *ParsedLine {
	if p == nil {
		return nil
	}
	return &ParsedLine{
		EntryType:   p.entryType,
		Users:       p.users,
		Hosts:       p.hosts,
		RunasUsers:  p.runasUsers,
		RunasGroups: p.runasGroups,
		Tags:        p.tags,
		Commands:    p.commands,
	}
}
