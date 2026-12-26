// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package shellhistory decodes the history files that interactive shells write.
package shellhistory

import (
	"bytes"
	"strconv"
	"strings"
	"time"
)

// Command is one entry of a history file. Text is as entered, so it can hold
// secrets: mask it before it leaves the provider.
type Command struct {
	Text string
	// Time is zero when the shell did not record it.
	Time time.Time
}

// Source is a history file at the location a shell uses by default.
type Source struct {
	Shell string
	// Path relative to the home directory.
	Path  string
	Parse func(data []byte) []Command
}

// Sources are the default locations. zsh has no built-in default: .zsh_history
// is set by macOS, distributions and common frameworks, .histfile by the setup
// that zsh offers a new user.
var Sources = []Source{
	{"bash", ".bash_history", ParseBash},
	{"zsh", ".zsh_history", ParseZsh},
	{"zsh", ".histfile", ParseZsh},
	{"fish", ".local/share/fish/fish_history", ParseFish},
	{"ksh", ".sh_history", ParseKsh},
	{"ash", ".ash_history", ParseLines},
}

// Tail drops what is left of the entry that was cut when only the end of a file
// was read.
func Tail(data []byte) []byte {
	if _, rest, ok := bytes.Cut(data, []byte("\n")); ok {
		return rest
	}
	return nil
}

func appendCommand(res []Command, text string, at time.Time) []Command {
	if strings.TrimSpace(text) == "" {
		return res
	}
	return append(res, Command{Text: strings.ToValidUTF8(text, "\uFFFD"), Time: at})
}

func lines(data []byte) []string {
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// ParseLines reads one command per line.
func ParseLines(data []byte) []Command {
	var res []Command
	for _, line := range lines(data) {
		res = appendCommand(res, line, time.Time{})
	}
	return res
}

// epoch parses seconds since 1970.
func epoch(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}

// ParseBash reads .bash_history. With HISTTIMEFORMAT set, a line "#<epoch>"
// precedes every command. Like bash, take the lines up to the next time as one
// command when the file starts with a time; otherwise a command that spans
// lines cannot be told from several commands.
func ParseBash(data []byte) []Command {
	var res []Command
	var at time.Time
	var pending []string
	multiline := false
	flush := func() {
		if len(pending) > 0 {
			res = appendCommand(res, strings.Join(pending, "\n"), at)
			pending, at = nil, time.Time{}
		}
	}
	for i, line := range lines(data) {
		if digits, ok := strings.CutPrefix(line, "#"); ok {
			if t, ok := epoch(digits); ok {
				flush()
				at = t
				multiline = multiline || i == 0
				continue
			}
		}
		pending = append(pending, line)
		if !multiline {
			flush()
		}
	}
	flush()
	return res
}

// zshMeta marks a byte that zsh stores XORed with 32.
const zshMeta = 0x83

func zshUnmeta(data []byte) []byte {
	if bytes.IndexByte(data, zshMeta) < 0 {
		return data
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == zshMeta && i+1 < len(data) {
			i++
			out = append(out, data[i]^32)
			continue
		}
		out = append(out, data[i])
	}
	return out
}

// ParseZsh reads a zsh history file. With EXTENDED_HISTORY an entry is
// ": <epoch>:<seconds>;<command>". A newline inside a command follows a
// backslash.
func ParseZsh(data []byte) []Command {
	var res []Command
	var pending []string
	for _, line := range lines(data) {
		if cut, ok := strings.CutSuffix(line, `\`); ok {
			pending = append(pending, cut)
			continue
		}
		res = appendZsh(res, append(pending, line))
		pending = nil
	}
	if pending != nil {
		res = appendZsh(res, pending)
	}
	return res
}

func appendZsh(res []Command, entry []string) []Command {
	text := strings.Join(entry, "\n")
	var at time.Time
	if rest, ok := strings.CutPrefix(text, ": "); ok {
		if meta, command, ok := strings.Cut(rest, ";"); ok {
			if start, _, ok := strings.Cut(meta, ":"); ok {
				if t, ok := epoch(strings.TrimSpace(start)); ok {
					text, at = command, t
				}
			}
		}
	}
	return appendCommand(res, string(zshUnmeta([]byte(text))), at)
}

var fishUnescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n")

// ParseFish reads fish_history: "- cmd: <command>" followed by
// "  when: <epoch>", with newlines and backslashes of the command escaped. The
// file looks like YAML and is not.
func ParseFish(data []byte) []Command {
	var res []Command
	var text string
	var at time.Time
	flush := func() {
		res = appendCommand(res, text, at)
		text, at = "", time.Time{}
	}
	for _, line := range lines(data) {
		if cmd, ok := strings.CutPrefix(line, "- cmd: "); ok {
			flush()
			text = fishUnescape.Replace(cmd)
		} else if when, ok := strings.CutPrefix(line, "  when: "); ok {
			at, _ = epoch(when)
		}
	}
	flush()
	return res
}

// ParseKsh reads .sh_history. ksh88 and ksh93 write a binary file: a two byte
// header, then commands that end in a newline and one or two NUL bytes, with a
// six byte marker (0x82 0x00, number, 0x00) now and then. Other shells that use
// this name write lines.
func ParseKsh(data []byte) []Command {
	if len(data) > 1 && data[0] == 0x81 && data[1] <= 1 {
		data = data[2:]
	} else if bytes.IndexByte(data, 0) < 0 {
		return ParseLines(data)
	}
	var res []Command
	for len(data) > 0 {
		if data[0] == 0 {
			data = data[1:]
			continue
		}
		if len(data) >= 6 && data[0] == 0x82 && data[1] == 0 {
			data = data[6:]
			continue
		}
		entry, rest, _ := bytes.Cut(data, []byte{0})
		res = appendCommand(res, strings.TrimSuffix(string(entry), "\n"), time.Time{})
		data = rest
	}
	return res
}
