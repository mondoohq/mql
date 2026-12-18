// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
)

type mqlHerokuPipelineInternal struct {
	ownerID string
}

func newHerokuPipeline(runtime *plugin.Runtime, p *heroku.Pipeline) (*mqlHerokuPipeline, error) {
	ownerType := ""
	if p.Owner != nil {
		ownerType = p.Owner.Type
	}
	obj, err := CreateResource(runtime, "heroku.pipeline", map[string]*llx.RawData{
		"__id":       llx.StringData(p.ID),
		"id":         llx.StringData(p.ID),
		"name":       llx.StringData(p.Name),
		"ownerType":  stringData(ownerType),
		"generation": stringData(p.Generation.Name),
		"createdAt":  timeData(p.CreatedAt),
		"updatedAt":  timeData(p.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	pipeline := obj.(*mqlHerokuPipeline)
	if p.Owner != nil {
		pipeline.ownerID = p.Owner.ID
	}
	return pipeline, nil
}

func initHerokuPipeline(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.pipeline", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	pipeline, err := findPipeline(runtime, root, id, name, identity)
	if err != nil {
		return nil, nil, err
	}
	if pipeline == nil {
		return nil, nil, errors.New("heroku.pipeline " + identity + " not found")
	}
	return nil, pipeline, nil
}

func pipelineIDName(x any) (string, string) {
	p := x.(*mqlHerokuPipeline)
	return p.Id.Data, p.Name.Data
}

// findPipeline resolves a pipeline through the cached pipeline list, and asks
// the API for one the list does not carry. It returns nil when the API does
// not know the pipeline.
func findPipeline(runtime *plugin.Runtime, root *mqlHeroku, id, name, identity string) (*mqlHerokuPipeline, error) {
	if pipelines := root.GetPipelines(); pipelines.Error == nil {
		if found := root.findInList("heroku.pipeline", pipelines.Data, id, name, pipelineIDName); found != nil {
			return found.(*mqlHerokuPipeline), nil
		}
	}
	if x, ok := cachedResource(runtime, "heroku.pipeline", id); ok {
		return x.(*mqlHerokuPipeline), nil
	}
	p, err := fetchMissing(runtime, "heroku.pipeline", identity, func() (*heroku.Pipeline, error) {
		return herokuConn(runtime).Client().PipelineInfo(context.Background(), identity)
	})
	if err != nil || p == nil {
		return nil, err
	}
	return newHerokuPipeline(runtime, p)
}

func (r *mqlHerokuPipeline) team() (*mqlHerokuTeam, error) {
	if r.OwnerType.Data != "team" || r.ownerID == "" {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return teamRef(r.MqlRuntime, r.ownerID)
}

type mqlHerokuPipelineCouplingInternal struct {
	appID      string
	pipelineID string
}

func newHerokuPipelineCoupling(runtime *plugin.Runtime, c *heroku.PipelineCoupling) (*mqlHerokuPipelineCoupling, error) {
	obj, err := CreateResource(runtime, "heroku.pipeline.coupling", map[string]*llx.RawData{
		"__id":      llx.StringData(c.ID),
		"id":        llx.StringData(c.ID),
		"stage":     llx.StringData(c.Stage),
		"createdAt": timeData(c.CreatedAt),
		"updatedAt": timeData(c.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	coupling := obj.(*mqlHerokuPipelineCoupling)
	coupling.appID = c.App.ID
	coupling.pipelineID = c.Pipeline.ID
	return coupling, nil
}

// couplings returns the apps coupled to the pipeline. A pipeline from the
// account's pipeline list takes them from the account-wide coupling list, read
// once for all pipelines; any other pipeline is read on its own.
func (r *mqlHerokuPipeline) couplings() ([]any, error) {
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if pipelines := root.GetPipelines(); pipelines.Error == nil && root.findInList("heroku.pipeline", pipelines.Data, r.Id.Data, "", pipelineIDName) != nil {
		byPipeline, _, err := root.couplingIndex()
		if err != nil {
			return nil, err
		}
		if list, ok := byPipeline[r.Id.Data]; ok {
			return list, nil
		}
		return []any{}, nil
	}

	couplings, err := herokuConn(r.MqlRuntime).Client().PipelineCouplingListByPipeline(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(couplings))
	for i := range couplings {
		coupling, err := newHerokuPipelineCoupling(r.MqlRuntime, &couplings[i])
		if err != nil {
			return nil, err
		}
		res = append(res, coupling)
	}
	return res, nil
}

// couplingIndex reads every pipeline coupling the account can see, once, and
// groups them by pipeline and by app. An app is coupled to at most one
// pipeline.
func (r *mqlHeroku) couplingIndex() (map[string][]any, map[string]*mqlHerokuPipelineCoupling, error) {
	r.couplingLock.Lock()
	defer r.couplingLock.Unlock()
	if r.couplingsLoaded {
		return r.couplingsByPipe, r.couplingsByApp, nil
	}
	couplings, err := herokuConn(r.MqlRuntime).Client().PipelineCouplingList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, nil, connection.Classify(err, connection.ScopeRead)
	}
	byPipeline := map[string][]any{}
	byApp := make(map[string]*mqlHerokuPipelineCoupling, len(couplings))
	for i := range couplings {
		coupling, err := newHerokuPipelineCoupling(r.MqlRuntime, &couplings[i])
		if err != nil {
			return nil, nil, err
		}
		byPipeline[coupling.pipelineID] = append(byPipeline[coupling.pipelineID], coupling)
		if coupling.appID != "" {
			byApp[coupling.appID] = coupling
		}
	}
	r.couplingsByPipe, r.couplingsByApp, r.couplingsLoaded = byPipeline, byApp, true
	return byPipeline, byApp, nil
}

func (r *mqlHerokuPipelineCoupling) pipeline() (*mqlHerokuPipeline, error) {
	if r.pipelineID == "" {
		r.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := findPipeline(r.MqlRuntime, root, r.pipelineID, "", r.pipelineID)
	if err == nil && p == nil {
		r.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, err
}

// pipelineCoupling returns the app's coupling to a pipeline, from the
// account-wide coupling list. Null when the app is in no pipeline.
func (r *mqlHerokuApp) pipelineCoupling() (*mqlHerokuPipelineCoupling, error) {
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	_, byApp, err := root.couplingIndex()
	if err != nil {
		return nil, err
	}
	c, ok := byApp[r.Id.Data]
	if !ok {
		r.PipelineCoupling.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

// pipeline returns the pipeline the app is coupled to. Null when the app is
// in no pipeline.
func (r *mqlHerokuApp) pipeline() (*mqlHerokuPipeline, error) {
	c := r.GetPipelineCoupling()
	if c.Error != nil {
		return nil, c.Error
	}
	if c.IsNull() || c.Data == nil {
		r.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p := c.Data.GetPipeline()
	if p.Error != nil {
		return nil, p.Error
	}
	if p.IsNull() || p.Data == nil {
		r.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p.Data, nil
}

func (r *mqlHerokuPipelineCoupling) app() (*mqlHerokuApp, error) {
	if r.appID == "" {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	app, err := findApp(r.MqlRuntime, r.appID, "", r.appID)
	if err == nil && app == nil {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, err
}

type mqlHerokuReviewAppConfigInternal struct {
	spaceID string
}

func (r *mqlHerokuPipeline) reviewAppConfig() (*mqlHerokuReviewAppConfig, error) {
	cfg, err := herokuConn(r.MqlRuntime).Client().ReviewAppConfigInfo(context.Background(), r.Id.Data)
	if err != nil {
		// A pipeline without review apps has no configuration to read.
		if connection.IsNotFound(err) {
			r.ReviewAppConfig.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	deployTargetType := ""
	spaceID := ""
	if cfg.DeployTarget != nil {
		deployTargetType = cfg.DeployTarget.Type
		if deployTargetType == "space" {
			spaceID = cfg.DeployTarget.ID
		}
	}
	repoID := llx.NilData
	if cfg.Repo.ID != 0 {
		repoID = llx.IntData(int64(cfg.Repo.ID))
	}
	obj, err := CreateResource(r.MqlRuntime, "heroku.reviewAppConfig", map[string]*llx.RawData{
		"__id":                llx.StringData(r.Id.Data + "/reviewAppConfig"),
		"automaticReviewApps": llx.BoolData(cfg.AutomaticReviewApps),
		"baseName":            llx.StringDataPtr(cfg.BaseName),
		"waitForCi":           llx.BoolData(cfg.WaitForCi),
		"destroyStaleApps":    llx.BoolData(cfg.DestroyStaleApps),
		"staleDays":           llx.IntData(int64(cfg.StaleDays)),
		"repositoryId":        repoID,
		"deployTargetType":    stringData(deployTargetType),
	})
	if err != nil {
		return nil, err
	}
	res := obj.(*mqlHerokuReviewAppConfig)
	res.spaceID = spaceID
	return res, nil
}

func (r *mqlHerokuReviewAppConfig) space() (*mqlHerokuSpace, error) {
	if r.spaceID == "" {
		r.Space.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return findSpace(r.MqlRuntime, r.spaceID, "", r.spaceID)
}
