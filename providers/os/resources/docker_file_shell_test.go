// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseShellCommands(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   [][]string
	}{
		{
			name:   "single command",
			script: "apt-get install -y nginx",
			want:   [][]string{{"apt-get", "install", "-y", "nginx"}},
		},
		{
			name:   "and-chained commands",
			script: "apt-get update && apt-get install -y nginx",
			want: [][]string{
				{"apt-get", "update"},
				{"apt-get", "install", "-y", "nginx"},
			},
		},
		{
			name:   "pipe splits commands",
			script: "curl -fsSL https://example.com | sh",
			want: [][]string{
				{"curl", "-fsSL", "https://example.com"},
				{"sh"},
			},
		},
		{
			name:   "or and semicolon separators",
			script: "test -f x || touch x ; echo done",
			want: [][]string{
				{"test", "-f", "x"},
				{"touch", "x"},
				{"echo", "done"},
			},
		},
		{
			name:   "leading env assignment is stripped",
			script: "DEBIAN_FRONTEND=noninteractive apt-get install -y tzdata",
			want:   [][]string{{"apt-get", "install", "-y", "tzdata"}},
		},
		{
			name:   "multiple env assignments stripped",
			script: "A=1 B=2 make build",
			want:   [][]string{{"make", "build"}},
		},
		{
			name:   "operator inside double quotes is not a separator",
			script: `sh -c "a && b"`,
			want:   [][]string{{"sh", "-c", "a && b"}},
		},
		{
			name:   "single quotes keep content literal",
			script: `echo 'hello | world'`,
			want:   [][]string{{"echo", "hello | world"}},
		},
		{
			name:   "double quoted whitespace stays one token",
			script: `echo "hello world"`,
			want:   [][]string{{"echo", "hello world"}},
		},
		{
			name:   "line continuation joins the chain",
			script: "apt-get update && \\\n    apt-get install -y curl",
			want: [][]string{
				{"apt-get", "update"},
				{"apt-get", "install", "-y", "curl"},
			},
		},
		{
			name:   "newline separates commands",
			script: "echo a\necho b",
			want: [][]string{
				{"echo", "a"},
				{"echo", "b"},
			},
		},
		{
			name:   "backslash escapes a space into the word",
			script: `echo a\ b`,
			want:   [][]string{{"echo", "a b"}},
		},
		{
			name:   "empty script yields no commands",
			script: "   \n  ",
			want:   nil,
		},
		{
			name:   "concatenated quoted and bare segments form one token",
			script: `echo foo"bar"baz`,
			want:   [][]string{{"echo", "foobarbaz"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseShellCommands(tc.script))
		})
	}
}

func TestShellSubcommand(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{
			// Measured: SUSE BCI-style Dockerfile, from the issue report
			name: "zypper global option value before the command",
			argv: []string{"zypper", "-n", "--installroot", "/target", "--gpg-auto-import-keys", "install", "--no-recommends", "bash"},
			want: "install",
		},
		{
			// Synthetic: value-taking option is the last letter of a short cluster; no target showed this.
			name: "zypper combined short options",
			argv: []string{"zypper", "-nR", "/target", "install", "bash"},
			want: "install",
		},
		{
			// Synthetic: the program is called by path; no target showed this.
			name: "binary given as a path",
			argv: []string{"/usr/bin/zypper", "--root", "/target", "install", "bash"},
			want: "install",
		},
		{
			// Synthetic: the mode is not the subcommand; no target showed this.
			name: "install -d -m",
			argv: []string{"install", "-d", "-m", "0755", "/opt/app"},
			want: "/opt/app",
		},
		{
			// Synthetic: -m inside a cluster takes the next argument; no target showed this.
			name: "install -dm cluster",
			argv: []string{"install", "-dm", "0755", "/opt/app"},
			want: "/opt/app",
		},
		{
			// Synthetic: a value joined to its option does not consume the next argument; no target showed this.
			name: "install joined short value",
			argv: []string{"install", "-m0755", "-o", "root", "app", "/usr/local/bin/app"},
			want: "app",
		},
		{
			// Synthetic: set has no subcommand; no target showed this.
			name: "set -euo pipefail",
			argv: []string{"set", "-euo", "pipefail"},
			want: "",
		},
		{
			// Synthetic: set has no subcommand; no target showed this.
			name: "set -o pipefail",
			argv: []string{"set", "-o", "pipefail"},
			want: "",
		},
		{
			// Synthetic: apt option before the command; no target showed this.
			name: "apt-get -o",
			argv: []string{"apt-get", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "nginx"},
			want: "install",
		},
		{
			// Synthetic: dnf --setopt with a separate value; no target showed this.
			name: "dnf --setopt x=y",
			argv: []string{"dnf", "--setopt", "install_weak_deps=False", "install", "-y", "bash"},
			want: "install",
		},
		{
			// Synthetic: --setopt=x=y carries its value, --releasever takes the next one; no target showed this.
			name: "dnf --setopt=x=y",
			argv: []string{"dnf", "--setopt=install_weak_deps=False", "--releasever", "9", "install", "bash"},
			want: "install",
		},
		{
			// Synthetic: apk repository option before the command; no target showed this.
			name: "apk -X url add",
			argv: []string{"apk", "-X", "https://dl-cdn.alpinelinux.org/alpine/edge/testing", "add", "bash"},
			want: "add",
		},
		{
			// Synthetic: microdnf option before the command; no target showed this.
			name: "microdnf --installroot",
			argv: []string{"microdnf", "--installroot", "/target", "install", "bash"},
			want: "install",
		},
		{
			// Synthetic: a program without a table keeps the first non-flag
			// argument, so -o is not borrowed from apt or install; no target
			// showed this.
			name: "unknown binary",
			argv: []string{"curl", "-o", "/tmp/app.tgz", "https://example.com/app.tgz"},
			want: "/tmp/app.tgz",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, shellSubcommand(tc.argv[0], tc.argv[1:]))
		})
	}
}

func TestStripEnvAssignments(t *testing.T) {
	assert.Equal(t, []string{"make"}, stripEnvAssignments([]string{"A=1", "make"}))
	assert.Equal(t, []string{"apt-get", "install"}, stripEnvAssignments([]string{"apt-get", "install"}))
	// A token that merely contains '=' but isn't a leading assignment is kept.
	assert.Equal(t, []string{"--opt=val"}, stripEnvAssignments([]string{"--opt=val"}))
	// Stops at the first non-assignment, keeping later '=' tokens.
	assert.Equal(t, []string{"env", "FOO=bar"}, stripEnvAssignments([]string{"env", "FOO=bar"}))
}
