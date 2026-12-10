// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"strings"
)

// ShowPropFields is the -o field list for protocol properties.
const ShowPropFields = "PROTO,PROPERTY,CURRENT,PERSISTENT,DEFAULT,POSSIBLE"

// ShowIfpropFields is the -o field list for interface properties.
const ShowIfpropFields = "IFNAME,PROTO,PROPERTY,CURRENT,PERSISTENT,DEFAULT,POSSIBLE"

// IpadmProperty is one row of ipadm show-prop or show-ifprop. A value that
// ipadm prints as "--" (not set, no default) or "?" (unknown) is nil.
type IpadmProperty struct {
	Interface  string
	Protocol   string
	Name       string
	Current    *string
	Persistent *string
	Default    *string
	// Possible holds the comma-separated items of the POSSIBLE column, a
	// numeric range such as 1-65535 being one item. Empty when ipadm prints
	// "--" (unbounded) or "?" (unknown).
	Possible []string
}

// IpadmUnknownProperty reports whether ipadm's standard error says the
// property name is not one this release knows. Solaris 11.4.86 prints
// "ipadm: warning: '<name>' is not a valid property; ignoring"; SRU 97
// prints "ipadm: warning: cannot get property '<name>' for '<protocol>':
// Unknown property". An unknown protocol is "invalid protocol" instead.
func IpadmUnknownProperty(stderr string) bool {
	lower := strings.ToLower(stderr)
	return strings.Contains(lower, "unknown property") || strings.Contains(lower, "is not a valid property")
}

// ParseShowProp reads `ipadm show-prop -c -o` ShowPropFields output.
func ParseShowProp(out string) ([]IpadmProperty, error) {
	return parseIpadm(out, false)
}

// ParseShowIfprop reads `ipadm show-ifprop -c -o` ShowIfpropFields output.
func ParseShowIfprop(out string) ([]IpadmProperty, error) {
	return parseIpadm(out, true)
}

func parseIpadm(out string, withIf bool) ([]IpadmProperty, error) {
	want := 6
	if withIf {
		want = 7
	}
	res := []IpadmProperty{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := SplitParsable(line)
		if len(f) != want {
			return nil, fmt.Errorf("ipadm: expected %d fields, got %d in %q", want, len(f), line)
		}
		p := IpadmProperty{}
		if withIf {
			p.Interface, f = f[0], f[1:]
		}
		p.Protocol = f[0]
		p.Name = f[1]
		p.Current = ipadmValue(f[2])
		p.Persistent = ipadmValue(f[3])
		p.Default = ipadmValue(f[4])
		p.Possible = []string{}
		if v := ipadmValue(f[5]); v != nil {
			p.Possible = SplitList(*v)
		}
		res = append(res, p)
	}
	return res, nil
}

func ipadmValue(v string) *string {
	if v == "--" || v == "?" || v == "" {
		return nil
	}
	return &v
}

// SplitParsable splits one line of ipadm parsable output: fields are
// separated by ":", and a literal colon or backslash inside a field is
// escaped as "\:" or "\\".
func SplitParsable(line string) []string {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case c == ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(fields, cur.String())
}
