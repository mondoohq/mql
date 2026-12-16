// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Plugins(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "admin.json"))
	plugins := root.GetPlugins()
	require.NoError(t, plugins.Error)
	require.Len(t, plugins.Data, 31)

	byName := map[string]*mqlJenkinsPlugin{}
	for _, p := range plugins.Data {
		mp := p.(*mqlJenkinsPlugin)
		byName[mp.GetShortName().Data] = mp
	}

	// ansicolor was installed at 1.0.4 on purpose so one plugin is behind
	// its update center.
	ansicolor := byName["ansicolor"]
	require.NotNil(t, ansicolor)
	assert.Equal(t, "1.0.4", ansicolor.GetVersion().Data)
	assert.True(t, ansicolor.GetHasUpdate().Data)
	assert.True(t, ansicolor.GetEnabled().Data)
	assert.True(t, ansicolor.GetActive().Data)

	creds := byName["credentials"]
	require.NotNil(t, creds)
	assert.False(t, creds.GetHasUpdate().Data)
	assert.Equal(t, "Credentials Plugin", creds.GetLongName().Data)
	assert.NotEmpty(t, creds.GetRequiredCoreVersion().Data)
}

// requirePermissions asserts that err is a refusal that names exactly the
// given Jenkins permissions.
func requirePermissions(t *testing.T, err error, permissions ...string) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, llx.ErrForbidden)
	var classified *llx.Error
	require.True(t, errors.As(err, &classified))
	assert.Equal(t, permissions, classified.Permissions)
}

// Measured: Jenkins 2.580.3 in Docker, testdata/auditor.json (the recording carries no date).
func TestRecordedAuditor_PluginsForbidden(t *testing.T) {
	root := recordedRoot(t, newRecordedRuntime(t, "auditor.json"))
	plugins := root.GetPlugins()
	requirePermissions(t, plugins.Error, "Overall/SystemRead")
	assert.Contains(t, plugins.Error.Error(), "/pluginManager (403)")
}
