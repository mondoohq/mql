// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseExposePort(t *testing.T) {
	cases := []struct {
		spec  string
		ports []dockerfilePort
	}{
		{"80", []dockerfilePort{{80, "tcp"}}},
		{"53/UDP", []dockerfilePort{{53, "udp"}}},
		{"8080:80/tcp", []dockerfilePort{{80, "tcp"}}},
		{"127.0.0.1:8080:80", []dockerfilePort{{80, "tcp"}}},
		{"[::1]:8080:81/sctp", []dockerfilePort{{81, "sctp"}}},
		{"7-9", []dockerfilePort{{7, "tcp"}, {8, "tcp"}, {9, "tcp"}}},
		{"5-5", []dockerfilePort{{5, "tcp"}}},
	}
	for _, kase := range cases {
		t.Run(kase.spec, func(t *testing.T) {
			ports, err := parseExposePort(kase.spec)
			require.NoError(t, err)
			require.Equal(t, kase.ports, ports)
		})
	}
	for _, bad := range []string{"", "/tcp", "http", "70000", "9-7", "80/icmp", "80-x"} {
		t.Run("invalid "+bad, func(t *testing.T) {
			_, err := parseExposePort(bad)
			require.Error(t, err)
		})
	}
}

func TestShebangInterpreter(t *testing.T) {
	// Synthetic: each shebang form a heredoc can start with.
	cases := []struct {
		script string
		want   string
		ok     bool
	}{
		{"#!/usr/bin/env python3\nimport os\n", "python3", true},
		{"#!/usr/bin/env -S python3 -u\n", "python3", true},
		{"#!/usr/bin/env FOO=1 bash\n", "bash", true},
		{"#!/usr/bin/env -u HOME -C /tmp sh\n", "sh", true},
		{"#!/bin/bash\nset -e\n", "bash", true},
		{"#!/bin/sh -e\n", "sh", true},
		{"set -e\napk add curl\n", "", false},
		{"#!\n", "", false},
	}
	for _, kase := range cases {
		got, ok := shebangInterpreter(kase.script)
		require.Equal(t, kase.ok, ok, kase.script)
		require.Equal(t, kase.want, got, kase.script)
	}
}
