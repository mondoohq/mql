// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"strings"
)

// RouteadmOption is one line of `routeadm -p`. A value routeadm does not
// print is nil. Persistent is also nil when routeadm prints
// persistent=default, which means the option is left at its default.
type RouteadmOption struct {
	Name       string
	Persistent *string
	Default    *string
	Current    *string
}

// ParseRouteadm reads `routeadm -p` output: one line per option, the option
// name followed by space-separated key=value pairs, such as
//
//	ipv4-forwarding persistent=enabled default=disabled current=enabled
//	routing-svcs persistent="route:default ripng:default" default="route:default ripng:default"
//
// A value in double quotes may contain spaces; the quotes are removed. The
// routing daemon options have no current value.
func ParseRouteadm(out string) ([]RouteadmOption, error) {
	res := []RouteadmOption{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, rest, _ := strings.Cut(line, " ")
		pairs, err := ParseKeyValuePairs(rest)
		if err != nil {
			return nil, fmt.Errorf("routeadm option %q: %w", name, err)
		}
		opt := RouteadmOption{Name: name}
		for _, p := range pairs {
			v := p.Value
			switch p.Key {
			case "persistent":
				if !p.Quoted && v == "default" {
					continue
				}
				opt.Persistent = &v
			case "default":
				opt.Default = &v
			case "current":
				opt.Current = &v
			}
		}
		res = append(res, opt)
	}
	return res, nil
}

// KeyValuePair is one key=value item of a line.
type KeyValuePair struct {
	Key   string
	Value string
	// Quoted is true when the value was written in double quotes.
	Quoted bool
}

// ParseKeyValuePairs splits a line of space-separated key=value items. A
// value in double quotes may contain spaces and loses its quotes. An item
// without "=" or an unterminated quote is an error.
func ParseKeyValuePairs(s string) ([]KeyValuePair, error) {
	res := []KeyValuePair{}
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return res, nil
		}
		eq := strings.IndexByte(s, '=')
		sp := strings.IndexAny(s, " \t")
		if eq <= 0 || (sp >= 0 && sp < eq) {
			return nil, fmt.Errorf("expected key=value at %q", s)
		}
		pair := KeyValuePair{Key: s[:eq]}
		s = s[eq+1:]
		if strings.HasPrefix(s, `"`) {
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				return nil, fmt.Errorf("unterminated quote in value of %s", pair.Key)
			}
			pair.Value = s[1 : end+1]
			pair.Quoted = true
			s = s[end+2:]
		} else {
			end := strings.IndexAny(s, " \t")
			if end < 0 {
				end = len(s)
			}
			pair.Value = s[:end]
			s = s[end:]
		}
		res = append(res, pair)
	}
}
