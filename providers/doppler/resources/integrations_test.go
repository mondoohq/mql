// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestIntegrationsAndSyncs(t *testing.T) {
	root, _ := newTestRuntime(t)

	integrations := root.GetIntegrations()
	require.NoError(t, integrations.Error)
	require.Len(t, integrations.Data, 3)
	cf := integrations.Data[0].(*mqlDopplerIntegration)

	// Synthetic: init by slug resolves through the listed integrations.
	res, err := NewResource(root.MqlRuntime, "doppler.integration", map[string]*llx.RawData{"slug": llx.StringData(cf.Slug.Data)})
	require.NoError(t, err)
	assert.Same(t, cf, res)
	_, err = NewResource(root.MqlRuntime, "doppler.integration", map[string]*llx.RawData{"slug": llx.StringData("missing")})
	assert.ErrorContains(t, err, "not found")

	assert.Equal(t, "cloudflare_tokens", cf.Type.Data)
	assert.Equal(t, "rotatedSecrets", cf.Kind.Data)
	syncs := cf.GetSyncs()
	require.NoError(t, syncs.Error)
	assert.Empty(t, syncs.Data)

	qovery := integrations.Data[1].(*mqlDopplerIntegration)
	syncs = qovery.GetSyncs()
	require.NoError(t, syncs.Error)
	require.Len(t, syncs.Data, 2)

	orphan := syncs.Data[0].(*mqlDopplerSecretsSync)
	assert.True(t, orphan.Enabled.Data)
	require.NotNil(t, orphan.LastSyncedAt.Data)
	cfg := orphan.GetConfig()
	require.NoError(t, cfg.Error)
	assert.Nil(t, cfg.Data, "a sync to a project that does not exist has no config")

	resolved := syncs.Data[1].(*mqlDopplerSecretsSync)
	assert.False(t, resolved.Enabled.Data)
	assert.Nil(t, resolved.LastSyncedAt.Data)
	cfg = resolved.GetConfig()
	require.NoError(t, cfg.Error)
	require.NotNil(t, cfg.Data)
	assert.Equal(t, "prd", cfg.Data.Name.Data)
	in := resolved.GetIntegration()
	require.NoError(t, in.Error)
	assert.Same(t, qovery, in.Data)
}

func TestActivityLogsAreBounded(t *testing.T) {
	root, fake := newTestRuntime(t)

	logs := root.GetActivityLogs()
	require.NoError(t, logs.Error)
	require.Len(t, logs.Data, 2)

	first := logs.Data[0].(*mqlDopplerActivityLogEntry)
	assert.Equal(t, "log-1", first.Id.Data)
	assert.Equal(t, "test@example.com", first.ActorEmail.Data)
	assert.Equal(t, "Adam Smitth", first.ActorName.Data)
	actor := first.GetActor()
	require.NoError(t, actor.Error)
	require.NotNil(t, actor.Data, "the actor is matched by email")
	assert.Equal(t, "45786c9a-8c97-4f5b-a35b-ce941796502b", actor.Data.Id.Data)
	p := first.GetProject()
	require.NoError(t, p.Error)
	require.NotNil(t, p.Data, "the project is matched by its id")
	assert.Equal(t, "compression", p.Data.Slug.Data)
	env := first.GetEnvironment()
	require.NoError(t, env.Error)
	require.NotNil(t, env.Data)
	assert.Equal(t, "dev", env.Data.Slug.Data)
	cfg := first.GetConfig()
	require.NoError(t, cfg.Error)
	require.NotNil(t, cfg.Data)

	other := logs.Data[1].(*mqlDopplerActivityLogEntry)
	op := other.GetProject()
	require.NoError(t, op.Error)
	assert.Nil(t, op.Data, "a project that no longer exists is null")
	oc := other.GetConfig()
	require.NoError(t, oc.Error)
	assert.Nil(t, oc.Data)
	oa := other.GetActor()
	require.NoError(t, oa.Error)
	assert.Nil(t, oa.Data, "a user who left the workplace is null")
	assert.Equal(t, "adam@piedpiper.com", other.ActorEmail.Data, "the raw email stays")

	var logRequests int
	for _, path := range fake.paths() {
		if strings.HasPrefix(path, "/v3/logs?") {
			logRequests++
			assert.Contains(t, path, "per_page=100")
		}
	}
	assert.Equal(t, 1, logRequests, "the window is read in one request")
}

// Synthetic: a full window warns that older entries are not reported.
func TestActivityLogsWarnWhenWindowIsFull(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })

	root, fake := newTestRuntime(t)
	fake.logEntries = activityLogLimit
	logs := root.GetActivityLogs()
	require.NoError(t, logs.Error)
	assert.Len(t, logs.Data, activityLogLimit)
	assert.Contains(t, buf.String(), "older entries are not reported")
	assert.Contains(t, buf.String(), `"entries":100`)
}

// Synthetic: a window that is not full does not warn.
func TestActivityLogsShortWindowDoesNotWarn(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })

	root, _ := newTestRuntime(t)
	require.NoError(t, root.GetActivityLogs().Error)
	assert.NotContains(t, buf.String(), "older entries are not reported")
}
