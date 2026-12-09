// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConjuncts(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{
			// Synthetic: a filter with one part.
			name: "one statement",
			src:  `asset.platform == "macos"`,
			want: []string{`asset.platform == "macos"`},
		},
		{
			// Measured: a filter of content/mondoo-gcp-security.mql.yaml in mondoohq/cnspec, 2026-12-09.
			name: "two sides of &&",
			src:  `asset.platform == 'terraform-hcl' && terraform.resources.contains(nameLabel == 'google_container_cluster')`,
			want: []string{`asset.platform == 'terraform-hcl'`, `terraform.resources.contains(nameLabel == 'google_container_cluster')`},
		},
		{
			// Measured: a filter of content/mondoo-gcp-security.mql.yaml in mondoohq/cnspec, 2026-12-09.
			name: "two statements on two lines",
			src:  "asset.platform == 'gcp-compute-instance'\ngcp.compute.instance.name != /^gke-/\n",
			want: []string{`asset.platform == 'gcp-compute-instance'`, `gcp.compute.instance.name != /^gke-/`},
		},
		{
			// Measured: a filter of content/mondoo-linux-workstation-security.mql.yaml in mondoohq/cnspec, 2026-12-09.
			name: "three statements",
			src:  "asset.family.contains('linux')\npackage('fwupd').installed\npackages.where(name == /xorg|xserver|wayland/i).any(installed)\n",
			want: []string{`asset.family.contains('linux')`, `package('fwupd').installed`, `packages.where(name == /xorg|xserver|wayland/i).any(installed)`},
		},
		{
			// Measured: a filter of content/mondoo-gcp-security.mql.yaml in mondoohq/cnspec, 2026-12-09.
			name: "a top-level || keeps the statement whole",
			src:  `asset.platform == 'terraform-hcl' && terraform.resources.contains(nameLabel == 'google_project_iam_member') || asset.platform == 'terraform-hcl' && terraform.resources.contains(nameLabel == 'google_project_iam_binding')`,
			want: []string{`asset.platform == 'terraform-hcl' && terraform.resources.contains(nameLabel == 'google_project_iam_member') || asset.platform == 'terraform-hcl' && terraform.resources.contains(nameLabel == 'google_project_iam_binding')`},
		},
		{
			// Synthetic: statements and && together; no filter showed this.
			name: "statements and && together",
			src:  "asset.family.contains('linux') && asset.kind != \"container-image\"\npackage('fwupd').installed",
			want: []string{`asset.family.contains('linux')`, `asset.kind != "container-image"`, `package('fwupd').installed`},
		},
		{
			// Synthetic: statements separated by ;.
			name: "statements separated by ;",
			src:  `asset.platform == "macos"; users.length > 0`,
			want: []string{`asset.platform == "macos"`, `users.length > 0`},
		},
		{
			// Synthetic: || after &&, which means (a && b) || c.
			name: "|| after &&",
			src:  `asset.platform == "a" && users.length > 0 || asset.platform == "b"`,
			want: []string{`asset.platform == "a" && users.length > 0 || asset.platform == "b"`},
		},
		{
			// Synthetic: a statement that continues with || on the next line.
			name: "|| on the next line",
			src:  "asset.platform == \"a\"\n|| asset.platform == \"b\"\nusers.length > 0",
			want: []string{"asset.platform == \"a\"\n|| asset.platform == \"b\"", `users.length > 0`},
		},
		{
			// Synthetic: && in parentheses is not at the top level.
			name: "&& in parentheses",
			src:  `(asset.platform == "a" && users.length > 0)`,
			want: []string{`(asset.platform == "a" && users.length > 0)`},
		},
		{
			// Synthetic: && in the arguments of a call is not at the top level.
			name: "&& in the arguments of a call",
			src:  `users.where(name == "root" && uid == 0).length > 0 && asset.platform == "macos"`,
			want: []string{`users.where(name == "root" && uid == 0).length > 0`, `asset.platform == "macos"`},
		},
		{
			// Synthetic: && in a call that spans several lines.
			name: "&& in a call on several lines",
			src:  "users.all(\n  uid > 0 && name != \"root\"\n)",
			want: []string{"users.all(\n  uid > 0 && name != \"root\"\n)"},
		},
		{
			// Synthetic: && inside a string and a regular expression is text.
			name: "&& in a string and in a regular expression",
			src:  `asset.platform == "a && b" && asset.name == /c&&d/`,
			want: []string{`asset.platform == "a && b"`, `asset.name == /c&&d/`},
		},
		{
			// Synthetic: a comment line is not a part.
			name: "comments are not parts",
			src:  "# only on macOS\nasset.platform == \"macos\" && users.length > 0",
			want: []string{`asset.platform == "macos"`, `users.length > 0`},
		},
		{
			// Synthetic: input that does not parse.
			name: "does not parse",
			src:  `asset.platform == && users`,
			want: []string{`asset.platform == && users`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Conjuncts(tc.src))
		})
	}
}
