// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestActionsSecretID(t *testing.T) {
	tests := []struct {
		name                          string
		scope, owner, repo, env, secr string
		want                          string
	}{
		{
			name: "organization scope", scope: scopeOrganization,
			owner: "mondoohq", secr: "TOKEN",
			want: "github.actionsSecret/org/mondoohq/TOKEN",
		},
		{
			name: "repository scope", scope: scopeRepository,
			owner: "mondoohq", repo: "mql", secr: "TOKEN",
			want: "github.actionsSecret/repo/mondoohq/mql/TOKEN",
		},
		{
			name: "environment scope", scope: scopeEnvironment,
			owner: "mondoohq", repo: "mql", env: "prod", secr: "TOKEN",
			want: "github.actionsSecret/repo/mondoohq/mql/env/prod/TOKEN",
		},
		{
			name: "unknown scope falls back to repo", scope: "weird",
			owner: "mondoohq", repo: "mql", secr: "TOKEN",
			want: "github.actionsSecret/repo/mondoohq/mql/TOKEN",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, actionsSecretID(tc.scope, tc.owner, tc.repo, tc.env, tc.secr))
		})
	}
}

func TestActionsVariableID(t *testing.T) {
	tests := []struct {
		name                          string
		scope, owner, repo, env, vari string
		want                          string
	}{
		{
			name: "organization scope", scope: scopeOrganization,
			owner: "mondoohq", vari: "REGION",
			want: "github.actionsVariable/org/mondoohq/REGION",
		},
		{
			name: "repository scope", scope: scopeRepository,
			owner: "mondoohq", repo: "mql", vari: "REGION",
			want: "github.actionsVariable/repo/mondoohq/mql/REGION",
		},
		{
			name: "environment scope", scope: scopeEnvironment,
			owner: "mondoohq", repo: "mql", env: "prod", vari: "REGION",
			want: "github.actionsVariable/repo/mondoohq/mql/env/prod/REGION",
		},
		{
			name: "unknown scope falls back to repo", scope: "weird",
			owner: "mondoohq", repo: "mql", vari: "REGION",
			want: "github.actionsVariable/repo/mondoohq/mql/REGION",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, actionsVariableID(tc.scope, tc.owner, tc.repo, tc.env, tc.vari))
		})
	}
}
