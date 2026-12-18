// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteScopes(t *testing.T) {
	cases := []struct {
		name  string
		rules string
		want  []string
	}{
		{
			// Synthetic: from https://developer.hashicorp.com/nomad/tutorials/access-control/access-control-create-policy,
			// the read-only policy the tutorial gives the anonymous token.
			name: "anonymous read-only",
			rules: `
namespace "*" {
  policy       = "read"
  capabilities = ["list-jobs", "read-job"]
}
agent { policy = "read" }
node { policy = "read" }
operator { policy = "read" }
quota { policy = "read" }
plugin { policy = "read" }
`,
			want: []string{},
		},
		{
			// Synthetic: from https://developer.hashicorp.com/nomad/docs/other-specifications/acl-policy,
			// a namespace write policy and a node write policy.
			name: "write policies",
			rules: `
namespace "default" { policy = "write" }
namespace "ops" { policy = "read" }
node { policy = "write" }
agent { policy = "deny" }
`,
			want: []string{"namespace:default", "node"},
		},
		{
			// Synthetic: fine-grained capabilities without a coarse policy.
			name: "capabilities",
			rules: `
namespace "ci" {
  capabilities = ["submit-job", "read-logs"]
}
namespace "obs" {
  capabilities = ["read-logs", "read-fs", "list-jobs"]
}
namespace "shell" {
  capabilities = ["alloc-exec"]
}
`,
			want: []string{"namespace:ci", "namespace:shell"},
		},
		{
			// Synthetic: from https://developer.hashicorp.com/nomad/docs/other-specifications/acl-policy,
			// the variables block of a namespace.
			name: "variables",
			rules: `
namespace "default" {
  policy = "read"
  variables {
    path "project/*" { capabilities = ["write", "read"] }
    path "shared/*" { capabilities = ["read", "list"] }
  }
}
`,
			want: []string{"namespace:default/variables:project/*"},
		},
		{
			// Synthetic: node pool, host volume and scale.
			name: "node pool host volume scale",
			rules: `
node_pool "prod" { policy = "write" }
node_pool "dev" { policy = "read" }
host_volume "data" { policy = "write" }
host_volume "logs" { capabilities = ["mount-readonly"] }
namespace "web" { policy = "scale" }
`,
			want: []string{"host_volume:data", "namespace:web", "node_pool:prod"},
		},
		{
			name:  "empty",
			rules: "",
			want:  []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := WriteScopes(tc.rules)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Synthetic: rules that are not HCL are an error, not an empty list that
// would read as read-only.
func TestWriteScopesMalformed(t *testing.T) {
	_, err := WriteScopes(`namespace "default" { policy = `)
	assert.Error(t, err)
}
