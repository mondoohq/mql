// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package local

import (
	"encoding/base64"
	"path/filepath"
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/powershell"
	"golang.org/x/text/encoding/unicode"
)

// commandName is the program a command ran, for diagnostics counters: the
// executable's base name, or for a shell the first word of the command it was
// given. A PowerShell run is named by the cmdlet that does its work and, when
// it queries WMI, the class it queries, such as powershell/get-ciminstance/
// win32_product: every Windows command is PowerShell, and a counter that only
// said "powershell" could not tell a cheap script from an expensive one.
//
// The name is reduced to short, plain tokens, so diagnostics never carry a
// command's arguments, which can hold paths or values a support bundle should
// not.
func commandName(program, usercmd string) string {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(program, `\`, "/")))
	if isPowershell(base) {
		return powershellCommandName(program, usercmd)
	}
	word := program
	if isShellName(base) {
		fields := strings.Fields(usercmd)
		// Skip variable assignments: LANG=C rpm -qa runs rpm.
		for len(fields) > 1 && strings.Contains(fields[0], "=") && !strings.ContainsAny(fields[0], `/\`) {
			fields = fields[1:]
		}
		if len(fields) > 0 {
			word = fields[0]
			if isShellKeyword(word) {
				// A loop or a conditional: no single program to name.
				return "shell-script"
			}
		}
	}
	return plainToken(strings.TrimSuffix(strings.ToLower(filepath.Base(strings.ReplaceAll(word, `\`, "/"))), ".exe"))
}

func plainToken(word string) string {
	word = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return -1
		}
	}, word)
	if len(word) > 40 {
		word = word[:40]
	}
	if word == "" {
		return "other"
	}
	return word
}

// isShellName reports whether a program is a shell that runs a command line,
// in which case the command's own first word says more than the shell does.
func isShellName(base string) bool {
	switch strings.TrimSuffix(base, ".exe") {
	case "sh", "bash", "dash", "zsh", "ash", "cmd":
		return true
	}
	return false
}

func isShellKeyword(word string) bool {
	switch word {
	case "for", "while", "until", "if", "case", "{", "(", "[", "[[", "!", "test", "set", "export", "cd", "eval":
		return true
	}
	return false
}

var (
	cmdletPattern = regexp.MustCompile(`\b([A-Z][a-z]+-[A-Z][A-Za-z0-9]+)\b`)
	wmiPattern    = regexp.MustCompile(`(?i)\b((?:Win32|MSFT|CIM)_[A-Za-z0-9_]+)\b`)
)

// plumbingCmdlets shape a script's output or set it up; they are not what a
// script is for.
var plumbingCmdlets = map[string]bool{
	"add-member": true, "add-type": true, "convertfrom-json": true, "convertto-json": true,
	"convertto-csv": true, "convertto-xml": true, "export-clixml": true,
	"foreach-object": true, "format-list": true, "format-table": true, "group-object": true,
	"join-path": true, "measure-object": true, "new-object": true, "out-file": true,
	"out-null": true, "out-string": true, "select-object": true, "set-strictmode": true,
	"sort-object": true, "split-path": true, "where-object": true, "write-error": true,
	"write-host": true, "write-output": true, "write-verbose": true, "write-warning": true,
	"get-date": true, "get-member": true, "get-variable": true, "set-variable": true,
	"new-variable": true, "test-path": true,
}

func powershellCommandName(program, usercmd string) string {
	script := usercmd
	if argv, ok := powershell.SplitInvocation(usercmd); ok {
		script = ""
		for i := 1; i+1 < len(argv); i++ {
			switch strings.ToLower(argv[i]) {
			case "-encodedcommand":
				script = decodePowershell(argv[i+1])
			case "-c", "-command":
				script = argv[i+1]
			}
		}
	}

	name := "powershell"
	for _, m := range cmdletPattern.FindAllString(script, -1) {
		if c := strings.ToLower(m); !plumbingCmdlets[c] {
			name += "/" + plainToken(c)
			break
		}
	}
	if m := wmiPattern.FindString(script); m != "" {
		name += "/" + plainToken(m)
	}
	return name
}

// decodePowershell reverses powershell.ToBase64String: base64 of UTF-16LE.
func decodePowershell(enc string) string {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	out, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(raw)
	if err != nil {
		return ""
	}
	return string(out)
}
