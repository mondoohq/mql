// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/coreos/go-systemd/unit"
	"github.com/spf13/afero"
)

// SystemdExecWord is one word of a command line a unit runs, unquoted and
// unescaped. Literal is false when systemd replaces part of it before the
// command runs: a "$" variable or a "%" specifier.
type SystemdExecWord struct {
	Text    string
	Literal bool
}

// SystemdExec is what a unit's files say about the commands it runs.
type SystemdExec struct {
	// Commands are the command lines of the unit's Exec settings, in the
	// order a unit runs them, without the prefixes that change how a command
	// runs. A command systemd hands to a shell (the "|" prefix) is left out.
	Commands [][]SystemdExecWord
	// SearchPath is ExecSearchPath, the directories a bare program name is
	// looked up in. Nil when the unit does not set it.
	SearchPath []string
}

// systemdExecSettings are the settings that start a program, in the order a
// unit runs them. ExecStopPre exists on socket units only.
var systemdExecSettings = []string{
	"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost",
	"ExecReload", "ExecStopPre", "ExecStop", "ExecStopPost",
}

// ReadSystemdExec reads the commands a unit runs from its unit file and
// drop-ins, given in the order systemd applies them. An empty assignment
// resets the lines of that setting before it. A file that is not there is
// skipped; a file that cannot be read or parsed is an error.
func ReadSystemdExec(fs afero.Fs, files []string) (*SystemdExec, error) {
	lines := map[string][]string{}
	res := &SystemdExec{}
	for _, file := range files {
		opts, err := readSystemdUnitOptions(fs, file)
		if err != nil {
			return nil, err
		}
		for _, opt := range opts {
			if opt.Section != "Service" && opt.Section != "Socket" {
				continue
			}
			// a line ending in a backslash continues on the next one, joined
			// with a space
			value := strings.TrimSpace(strings.ReplaceAll(opt.Value, "\\\n", " "))
			if opt.Name == "ExecSearchPath" {
				if value == "" {
					res.SearchPath = nil
					continue
				}
				for _, dir := range strings.Split(value, ":") {
					if dir != "" {
						res.SearchPath = append(res.SearchPath, dir)
					}
				}
				continue
			}
			if !strings.HasPrefix(opt.Name, "Exec") {
				continue
			}
			if value == "" {
				delete(lines, opt.Name)
				continue
			}
			lines[opt.Name] = append(lines[opt.Name], value)
		}
	}

	for _, setting := range systemdExecSettings {
		for _, value := range lines[setting] {
			res.Commands = append(res.Commands, systemdExecCommands(value)...)
		}
	}
	return res, nil
}

// readSystemdUnitOptions parses one unit file. A file that does not exist
// has no options.
func readSystemdUnitOptions(fs afero.Fs, file string) ([]*unit.UnitOption, error) {
	f, err := fs.Open(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", file, err)
	}
	defer f.Close()

	opts, err := deserializeSystemdUnit(f)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("cannot read %s: %w", file, err)
		}
		return nil, fmt.Errorf("cannot parse %s: %w", file, errors.Join(ErrSystemdUnitMalformed, err))
	}
	return opts, nil
}

// deserializeSystemdUnit parses a unit file. systemd drops a comment line
// wherever it stands: one that ends in a backslash does not continue on the
// next line, and one inside a continued setting does not end the setting.
func deserializeSystemdUnit(r io.Reader) ([]*unit.UnitOption, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for line := range strings.SplitSeq(string(data), "\n") {
		if t := strings.TrimLeft(line, " \t"); strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return unit.Deserialize(strings.NewReader(b.String()))
}

// ErrSystemdUnitMalformed marks a unit file that could not be parsed.
var ErrSystemdUnitMalformed = errors.New("malformed unit file")

// systemdExecCommands splits the value of an Exec setting into its command
// lines, which a ";" word separates, and removes the prefix characters of
// each: "@", "-", ":", "+", "!" and "!!" change how the program runs, not
// which one it is. With "@" the second word is argv[0], not an argument. A
// line with an open quote is one systemd refuses, and gives nothing.
func systemdExecCommands(value string) [][]SystemdExecWord {
	words, closed := splitSystemdCommandWords(value)
	if !closed {
		return nil
	}
	var out [][]SystemdExecWord
	var current []systemdWord
	flush := func() {
		if cmd := systemdExecCommand(current); len(cmd) > 0 {
			out = append(out, cmd)
		}
		current = nil
	}
	for _, w := range words {
		if w.bare && w.text == ";" {
			flush()
			continue
		}
		current = append(current, w)
	}
	flush()
	return out
}

func systemdExecCommand(words []systemdWord) []SystemdExecWord {
	if len(words) == 0 {
		return nil
	}
	if words[0].bare {
		program := strings.TrimLeft(words[0].text, "@-:+!|")
		prefix := words[0].text[:len(words[0].text)-len(program)]
		if strings.Contains(prefix, "|") || program == "" {
			return nil
		}
		words = append([]systemdWord{{text: program, bare: true}}, words[1:]...)
		if strings.Contains(prefix, "@") && len(words) > 1 {
			words = append(words[:1:1], words[2:]...)
		}
	}
	out := make([]SystemdExecWord, 0, len(words))
	for _, w := range words {
		// "$$" and "%%" are how a unit writes a literal "$" and "%"
		rest := strings.ReplaceAll(strings.ReplaceAll(w.text, "$$", ""), "%%", "")
		if strings.ContainsAny(rest, "$%") {
			out = append(out, SystemdExecWord{Text: w.text})
			continue
		}
		text := strings.ReplaceAll(strings.ReplaceAll(w.text, "$$", "$"), "%%", "%")
		out = append(out, SystemdExecWord{Text: text, Literal: true})
	}
	return out
}
