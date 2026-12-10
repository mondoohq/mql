// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshclient

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// EffectiveHost is the host name ssh -G resolves the configuration for. No
// Host or Match block names it on its own, so the settings outside any block,
// `Host *` blocks and ssh's built-in defaults apply. The .invalid top-level
// domain never resolves (RFC 6761), so canonicalization cannot reach DNS.
const EffectiveHost = "mql-effective-config.invalid"

// ParseEffective parses the configuration ssh -G prints: one lowercase
// keyword and its value per line. A keyword printed once per value, such as
// identityfile or sendenv, keeps its values joined with commas.
func ParseEffective(output string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		key = strings.ToLower(key)
		value = strings.TrimSpace(value)
		if prev, ok := res[key]; ok && prev != "" && value != "" {
			value = prev + "," + value
		}
		res[key] = value
	}
	return res
}

const readingConfigPrefix = "Reading configuration data "

// FilesRead returns the configuration files ssh -v reports reading, in the
// order it read them and without repeats. ssh logs each one as
//
//	debug1: Reading configuration data /etc/ssh/ssh_config
//
// including the files Include lines name.
func FilesRead(stderr string) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimRight(line, "\r")
		i := strings.Index(line, readingConfigPrefix)
		if i < 0 || !strings.HasPrefix(line, "debug") {
			continue
		}
		p := strings.TrimSpace(line[i+len(readingConfigPrefix):])
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// SameFiles reports which files only one side has: the files ssh read that
// the configuration does not include, and the configuration's files ssh did
// not read. ssh -F resolves a relative or ~ Include against the home of the
// user running it, not the configuration's owner, so the two can differ.
// Windows paths compare without case and with either slash.
func SameFiles(parsed []string, read []string, win bool) (onlyRead []string, onlyParsed []string) {
	norm := func(p string) string {
		if win {
			return strings.ToLower(strings.ReplaceAll(p, "/", `\`))
		}
		return p
	}
	inParsed := map[string]bool{}
	for _, p := range parsed {
		inParsed[norm(p)] = true
	}
	inRead := map[string]bool{}
	for _, p := range read {
		inRead[norm(p)] = true
		if !inParsed[norm(p)] {
			onlyRead = append(onlyRead, p)
		}
	}
	for _, p := range parsed {
		if !inRead[norm(p)] {
			onlyParsed = append(onlyParsed, p)
		}
	}
	return onlyRead, onlyParsed
}

// EffectiveCommand returns the ssh -G command for the configuration at path,
// with -v so ssh reports the files it reads. An empty path reads no
// configuration file (-F none), as ssh runs without a system configuration.
func EffectiveCommand(path string, win bool, shellEscape func(string) string) (string, error) {
	cmd := "ssh -G -v -F "
	switch {
	case path == "":
		cmd += "none"
	case win:
		// WinRM runs commands under cmd.exe and a local scan under
		// PowerShell. Both strip double quotes; inside them cmd.exe still
		// expands %VAR% and PowerShell expands $var, $(...) and backticks.
		if strings.ContainsAny(path, "\"%$`") {
			return "", fmt.Errorf("cannot run ssh -G for %q: the path contains a character the Windows shell would expand", path)
		}
		cmd += `"` + path + `"`
	default:
		cmd += shellEscape(path)
	}
	return cmd + " " + EffectiveHost, nil
}

// StatFunc returns the owner and mode of a path on the target.
type StatFunc func(path string) (uid int64, mode fs.FileMode, err error)

// CheckOnlyWritableBy returns an error unless every path and every
// directory above it is owned by root or uid and writable by neither group
// nor others. The configuration is checked before ssh -G reads it again; a
// file another user can change in between could add a Match exec block
// after the check, so ssh -G only runs on files no one else can write.
func CheckOnlyWritableBy(paths []string, uid int64, stat StatFunc) error {
	checked := map[string]bool{}
	for _, p := range paths {
		for cur := path.Clean(p); !checked[cur]; cur = path.Dir(cur) {
			checked[cur] = true
			owner, mode, err := stat(cur)
			if err != nil {
				return fmt.Errorf("cannot check who can write %s: %w", cur, err)
			}
			if owner != 0 && owner != uid {
				return fmt.Errorf("%s is owned by uid %d, who could change it before ssh -G reads it", cur, owner)
			}
			if mode.Perm()&0o022 != 0 {
				return fmt.Errorf("%s is writable by its group or others (mode %s), who could change it before ssh -G reads it", cur, mode.Perm())
			}
			if cur == "/" || cur == "." {
				break
			}
		}
	}
	return nil
}
