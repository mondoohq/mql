// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func projectOf(t *testing.T, runtime *plugin.Runtime, body string) *mqlVercelProject {
	t.Helper()
	var rec projectRecord
	require.NoError(t, json.Unmarshal([]byte(body), &rec))
	project, err := newVercelProject(runtime, "team_1", &rec)
	require.NoError(t, err)
	return project
}

// Synthetic: a project answer without the optional keys, and one with them.
func TestProjectSettingsVercelLeavesOutAreNull(t *testing.T) {
	absent := projectOf(t, newTestRuntime(t, nil), `{"id":"prj_1"}`)
	assert.True(t, absent.Live.IsNull())
	assert.True(t, absent.GitForkProtection.IsNull())
	assert.True(t, absent.PublicSource.IsNull())

	off := projectOf(t, newTestRuntime(t, nil), `{"id":"prj_1","live":false,"gitForkProtection":false}`)
	assert.False(t, off.Live.IsNull())
	assert.False(t, off.Live.Data)
	assert.False(t, off.GitForkProtection.IsNull())
	assert.False(t, off.GitForkProtection.Data)
}

// Synthetic: key names from targets in Vercel's API reference.
func TestProjectProductionDeployment(t *testing.T) {
	project := projectOf(t, newTestRuntime(t, nil), `{"id":"prj_1","targets":{"production":{
		"id":"dpl_1","url":"web-abc.vercel.app","alias":["example.com","www.example.com"],
		"readyState":"READY","createdAt":1766000000000}}}`)
	got := project.GetProductionDeployment()
	require.NoError(t, got.Error)
	require.NotNil(t, got.Data)
	assert.Equal(t, "dpl_1", got.Data.Id.Data)
	assert.Equal(t, "READY", got.Data.State.Data)
	assert.Equal(t, "web-abc.vercel.app", got.Data.Url.Data)
	assert.Equal(t, []any{"example.com", "www.example.com"}, got.Data.Aliases.Data)
	require.NotNil(t, got.Data.CreatedAt.Data)
	assert.True(t, time.UnixMilli(1766000000000).Equal(*got.Data.CreatedAt.Data))

	for _, body := range []string{`{"id":"prj_1"}`, `{"id":"prj_1","targets":{}}`, `{"id":"prj_1","targets":{"production":null}}`} {
		none := projectOf(t, newTestRuntime(t, nil), body).GetProductionDeployment()
		require.NoError(t, none.Error)
		assert.True(t, none.IsNull(), body)
	}
}
