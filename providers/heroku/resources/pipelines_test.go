// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#pipeline-list
const pipelinesJSON = `[
 {"created_at":"2012-01-01T12:00:00Z","id":"pipe-1","name":"storefront","owner":{"id":"team-1","type":"team"},
  "updated_at":"2012-01-01T12:00:00Z","generation":{"id":"gen-1","name":"cedar"}},
 {"created_at":"2012-01-01T12:00:00Z","id":"pipe-2","name":"personal","owner":{"id":"acc-1","type":"user"},
  "updated_at":"2012-01-01T12:00:00Z","generation":{"id":"gen-1","name":"cedar"}}
]`

func TestPipelineCouplingsAndReviewApps(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /pipelines", pipelinesJSON)
	env.serveJSON("GET /teams", teamsJSON)
	env.serveJSON("GET /apps", appsJSON)
	env.serveJSON("GET /spaces", spacesJSON)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#pipeline-coupling-list
	env.serveJSON("GET /pipeline-couplings", `[
	 {"app":{"id":"app-1"},"created_at":"2012-01-01T12:00:00Z","id":"cpl-1","pipeline":{"id":"pipe-1"},
	  "stage":"production","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#review-app-configuration-info
	env.serveJSON("GET /pipelines/pipe-1/review-app-config", `{"repo":{"id":42},"automatic_review_apps":true,
	  "deploy_target":{"id":"space-1","type":"space"},"destroy_stale_apps":false,"stale_days":5,
	  "pipeline_id":"pipe-1","wait_for_ci":false,"base_name":"storefront"}`)
	env.serveError("GET /pipelines/pipe-2/review-app-config", 404, "not_found")

	root := env.root(t)
	pipelines := root.GetPipelines()
	require.NoError(t, pipelines.Error)
	require.Len(t, pipelines.Data, 2)

	storefront := pipelines.Data[0].(*mqlHerokuPipeline)
	assert.Equal(t, "team", storefront.OwnerType.Data)
	team := storefront.GetTeam()
	require.NoError(t, team.Error)
	assert.Equal(t, "acme", team.Data.Name.Data)

	couplings := storefront.GetCouplings()
	require.NoError(t, couplings.Error)
	coupling := couplings.Data[0].(*mqlHerokuPipelineCoupling)
	assert.Equal(t, "production", coupling.Stage.Data)
	app := coupling.GetApp()
	require.NoError(t, app.Error)
	assert.Same(t, root.GetApps().Data[0], app.Data)

	// The reverse edges from the app.
	appCoupling := app.Data.GetPipelineCoupling()
	require.NoError(t, appCoupling.Error)
	assert.Same(t, coupling, appCoupling.Data)
	appPipeline := app.Data.GetPipeline()
	require.NoError(t, appPipeline.Error)
	assert.Same(t, storefront, appPipeline.Data)
	// app-2 is in no pipeline.
	hobby := root.GetApps().Data[1].(*mqlHerokuApp)
	assert.True(t, hobby.GetPipelineCoupling().IsNull())
	assert.True(t, hobby.GetPipeline().IsNull())
	// The personal pipeline has no couplings.
	assert.Empty(t, pipelines.Data[1].(*mqlHerokuPipeline).GetCouplings().Data)

	cfg := storefront.GetReviewAppConfig()
	require.NoError(t, cfg.Error)
	assert.True(t, cfg.Data.AutomaticReviewApps.Data)
	assert.False(t, cfg.Data.WaitForCi.Data)
	assert.False(t, cfg.Data.DestroyStaleApps.Data)
	assert.Equal(t, int64(42), cfg.Data.RepositoryId.Data)
	assert.Equal(t, "space", cfg.Data.DeployTargetType.Data)
	space := cfg.Data.GetSpace()
	require.NoError(t, space.Error)
	assert.Same(t, root.GetSpaces().Data[0], space.Data)

	personal := pipelines.Data[1].(*mqlHerokuPipeline)
	noTeam := personal.GetTeam()
	require.NoError(t, noTeam.Error)
	assert.True(t, noTeam.IsNull())
	noCfg := personal.GetReviewAppConfig()
	require.NoError(t, noCfg.Error)
	assert.True(t, noCfg.IsNull())
}
