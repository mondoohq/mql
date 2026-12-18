// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestRepositoryAndTokenReferences(t *testing.T) {
	org := testOrganization(t)

	repos := org.GetRepositories()
	require.NoError(t, repos.Error)
	require.Len(t, repos.Data, 1)
	repo := repos.Data[0].(*mqlSentryRepository)
	assert.Equal(t, "sentry/sentry", repo.Name.Data)
	assert.True(t, repo.Url.IsNull())
	integ := repo.GetIntegration()
	require.NoError(t, integ.Error)
	assert.True(t, integ.IsNull())

	tokens := org.GetAuthTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)
	tok := tokens.Data[0].(*mqlSentryAuthToken)
	assert.Equal(t, []any{"org:ci"}, tok.Scopes.Data)
	// The documented token was last used with project 2, which the documented
	// project list (project 3) does not hold.
	last := tok.GetProjectLastUsed()
	require.NoError(t, last.Error)
	assert.True(t, last.IsNull())
	never := tokens.Data[1].(*mqlSentryAuthToken)
	assert.True(t, never.LastUsedAt.IsNull())
}

func TestRepositoryAndTokenInit(t *testing.T) {
	runtime := testRuntime(t)
	repo, err := NewResource(runtime, ResourceSentryRepository, map[string]*llx.RawData{"name": llx.StringData("sentry/sentry")})
	require.NoError(t, err)
	assert.Equal(t, "3", repo.(*mqlSentryRepository).Id.Data)

	tok, err := NewResource(runtime, ResourceSentryAuthToken, map[string]*llx.RawData{"id": llx.StringData("3")})
	require.NoError(t, err)
	assert.True(t, tok.(*mqlSentryAuthToken).LastUsedAt.IsNull())

	// Synthetic: a repository the organization does not hold.
	_, err = NewResource(runtime, ResourceSentryRepository, map[string]*llx.RawData{"id": llx.StringData("404")})
	assert.EqualError(t, err, `sentry.repository with id "404" not found`)
}
