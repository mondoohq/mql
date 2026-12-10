// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package solarisadmin parses the output of Oracle Solaris administration
// commands (ipadm, auditconfig, coreadm), the KEY=value files read
// through defread(3C), such as /etc/default/login, and the user_attr(5)
// database files.
package solarisadmin

import (
	"bufio"
	"math"
	"strings"
)

// Defaults is a KEY=value file as defread(3C) reads it.
type Defaults struct {
	// Keys lists the keys in the order they first appear.
	Keys   []string
	values map[string]string
	fold   bool
}

// ParseDefaults reads a KEY=value file the way defread(3C) does: a setting
// is a line that starts with the key followed directly by "=", the value is
// the rest of the line with one pair of surrounding quotes removed, and the
// first line that sets a key wins. Lines starting with # are comments. With
// foldCase, keys compare case-insensitively, as policy.conf(5) specifies.
func ParseDefaults(content string, foldCase bool) *Defaults {
	d := &Defaults{values: map[string]string{}, fold: foldCase}
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), math.MaxInt)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsAny(key, " \t") {
			continue
		}
		if foldCase {
			key = strings.ToUpper(key)
		}
		if _, seen := d.values[key]; seen {
			continue
		}
		d.values[key] = stripQuotes(value)
		d.Keys = append(d.Keys, key)
	}
	return d
}

// stripQuotes removes one pair of matching single or double quotes around v.
func stripQuotes(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// Get returns the value of key and whether the file sets it.
func (d *Defaults) Get(key string) (string, bool) {
	if d.fold {
		key = strings.ToUpper(key)
	}
	v, ok := d.values[key]
	return v, ok
}

// Map returns every setting of the file.
func (d *Defaults) Map() map[string]string {
	res := make(map[string]string, len(d.values))
	for k, v := range d.values {
		res[k] = v
	}
	return res
}

// SplitList splits a comma-separated value into its trimmed, non-empty
// items, as policy.conf and DICTIONLIST write lists.
func SplitList(v string) []string {
	res := []string{}
	for item := range strings.SplitSeq(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			res = append(res, item)
		}
	}
	return res
}
