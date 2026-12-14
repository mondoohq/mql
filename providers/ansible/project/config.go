// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"os"
	"strings"
)

// Config is a parsed ansible.cfg. Sections holds the full INI contents; the
// typed fields surface high-signal security settings with Ansible's documented
// defaults applied.
type Config struct {
	Path            string
	Sections        map[string]map[string]any
	HostKeyChecking bool
	Become          bool
	BecomeUser      string
}

// loadConfig parses an ansible.cfg file. Returns nil when the file is absent.
func loadConfig(path string) *Config {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	cfg := &Config{
		Path:     path,
		Sections: parseINI(data),
		// host_key_checking defaults to true when unset.
		HostKeyChecking: true,
	}

	// The ssh connection plugin reads host_key_checking from [defaults] and
	// then [ssh_connection]; the last section that sets it wins.
	for _, section := range []string{"defaults", "ssh_connection"} {
		if v, ok := boolValue(cfg.Sections[section]["host_key_checking"]); ok {
			cfg.HostKeyChecking = v
		}
	}
	cfg.HostKeyChecking = effectiveHostKeyChecking(cfg.HostKeyChecking, cfg.Sections["ssh_connection"])
	if esc, ok := cfg.Sections["privilege_escalation"]; ok {
		if v, ok := boolValue(esc["become"]); ok {
			cfg.Become = v
		}
		if u, ok := esc["become_user"].(string); ok {
			cfg.BecomeUser = u
		}
	}
	return cfg
}

// parseINI parses an INI document the way Python's configparser reads
// ansible.cfg: [section] headers, options separated from their value by the
// first `=` or `:`, option names lower-cased (section names keep their case),
// and a line indented deeper than its option continuing that option's value.
// Values are kept as strings. A `;` preceded by whitespace starts an inline
// comment.
func parseINI(data []byte) map[string]map[string]any {
	sections := map[string]map[string]any{}
	current := "default"
	sections[current] = map[string]any{}

	option := ""
	optionIndent := 0
	for raw := range strings.SplitSeq(string(data), "\n") {
		raw = strings.TrimRight(raw, "\r")
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if option != "" && indent > optionIndent {
			prev, _ := sections[current][option].(string)
			sections[current][option] = prev + "\n" + stripInlineComment(line)
			continue
		}
		option = ""
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]"))
			if _, ok := sections[current]; !ok {
				sections[current] = map[string]any{}
			}
			continue
		}
		idx := strings.IndexAny(line, "=:")
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		if key == "" {
			continue
		}
		sections[current][key] = stripInlineComment(strings.TrimSpace(line[idx+1:]))
		option, optionIndent = key, indent
	}

	// Drop the synthetic default section when nothing preceded the first header.
	if len(sections["default"]) == 0 {
		delete(sections, "default")
	}
	return sections
}

// stripInlineComment removes a trailing `;` comment from an INI value. As in
// Python's configparser, the `;` only starts a comment when whitespace
// precedes it.
func stripInlineComment(v string) string {
	for i := 1; i < len(v); i++ {
		if v[i] == ';' && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}

// boolValue converts a setting the way Ansible converts boolean config
// options (non-strict): the true spellings give true, any other value gives
// false. The second result is false when the setting is absent.
func boolValue(v any) (bool, bool) {
	s, ok := v.(string)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "on", "1", "true", "t":
		return true, true
	}
	return false, true
}

// effectiveHostKeyChecking decides whether ssh verifies host keys once the
// ssh connection plugin's arguments are applied. Ansible builds the ssh
// command line as ssh_args, then `-o StrictHostKeyChecking=no` when
// host_key_checking is off, then ssh_common_args and ssh_extra_args. ssh keeps
// the first value it sees for an option, so the first StrictHostKeyChecking
// on that command line decides:
//   - `no` or `off` disables verification;
//   - `accept-new` still refuses a changed key, so it counts as enabled,
//     unless UserKnownHostsFile is /dev/null: then every host is new and
//     every key is accepted;
//   - anything else, or no option at all (ssh asks), counts as enabled.
//
// ANSIBLE_HOST_KEY_CHECKING and ANSIBLE_SSH_ARGS can override these settings
// at run time; they are not part of the project and are not read here.
func effectiveHostKeyChecking(hostKeyChecking bool, sshSection map[string]any) bool {
	var args []string
	if s, ok := sshSection["ssh_args"].(string); ok {
		args = append(args, splitShellArgs(s)...)
	}
	if !hostKeyChecking {
		args = append(args, "-o", "StrictHostKeyChecking=no")
	}
	for _, key := range []string{"ssh_common_args", "ssh_extra_args"} {
		if s, ok := sshSection[key].(string); ok {
			args = append(args, splitShellArgs(s)...)
		}
	}

	opts := sshOptions(args)
	switch strings.ToLower(opts["stricthostkeychecking"]) {
	case "no", "off":
		return false
	case "accept-new":
		return opts["userknownhostsfile"] != "/dev/null"
	}
	return true
}

// sshOptions collects the `-o Key=Value` options from an ssh argument list,
// keyed by lower-cased option name. The first value of an option wins, as in
// ssh. Both `-o Key=Value` and `-oKey=Value` are recognized, and the value may
// be separated by `=` or whitespace.
func sshOptions(args []string) map[string]string {
	opts := map[string]string{}
	for i := 0; i < len(args); i++ {
		var opt string
		switch {
		case args[i] == "-o" && i+1 < len(args):
			i++
			opt = args[i]
		case strings.HasPrefix(args[i], "-o") && len(args[i]) > 2:
			opt = args[i][2:]
		default:
			continue
		}
		opt = strings.TrimSpace(opt)
		idx := strings.IndexAny(opt, "= \t")
		if idx < 0 {
			continue
		}
		key := strings.ToLower(opt[:idx])
		val := strings.TrimSpace(strings.TrimLeft(opt[idx:], "= \t"))
		if _, seen := opts[key]; !seen {
			opts[key] = val
		}
	}
	return opts
}

// splitShellArgs splits a command-line string into arguments the way a POSIX
// shell does for plain words and single- or double-quoted strings, which is
// how Ansible splits ssh_args (shlex).
func splitShellArgs(s string) []string {
	return shlexSplit(s, false)
}

// shlexSplit splits s like Python's shlex.split in POSIX mode: whitespace
// separates words, single quotes are literal, double quotes allow a backslash
// before `"` or `\`, and outside quotes a backslash escapes the next
// character. With comments, a `#` outside quotes ends the line.
func shlexSplit(s string, comments bool) []string {
	var args []string
	var cur strings.Builder
	inArg := false
	var quote rune
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			if quote == '"' && r != '"' && r != '\\' {
				cur.WriteRune('\\')
			}
			cur.WriteRune(r)
			escaped = false
		case quote == '\'':
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			switch r {
			case '"':
				quote = 0
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
		case r == '\\':
			escaped = true
			inArg = true
		case r == '\'' || r == '"':
			quote = r
			inArg = true
		case comments && r == '#':
			if inArg {
				args = append(args, cur.String())
			}
			return args
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}
