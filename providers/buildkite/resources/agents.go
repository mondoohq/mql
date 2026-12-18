// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
	"go.mondoo.com/mql/types"
)

// hasJob reports whether an agent record carries a running job. The API omits
// the key or sends null for an idle agent.
func hasJob(raw []byte) bool {
	return len(raw) != 0 && string(raw) != "null"
}

func (o *mqlBuildkiteOrganization) agents() ([]any, error) {
	c := conn(o.MqlRuntime)
	recs, err := connection.GetPaged[agentRecord](context.Background(), c, c.OrgPath("agents"))
	if err != nil {
		return nil, connection.Classify(err, "read_agents")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.agent", map[string]*llx.RawData{
			"__id":              llx.StringData("buildkite.agent/" + rec.ID),
			"id":                llx.StringData(rec.ID),
			"name":              llx.StringData(rec.Name),
			"version":           llx.StringDataPtr(rec.Version),
			"hostname":          llx.StringDataPtr(rec.Hostname),
			"ipAddress":         llx.StringDataPtr(rec.IPAddress),
			"userAgent":         llx.StringDataPtr(rec.UserAgent),
			"connectionState":   llx.StringData(rec.ConnectionState),
			"os":                llx.StringDataPtr(rec.OSID),
			"arch":              llx.StringDataPtr(rec.Arch),
			"tags":              llx.ArrayData(strSlice(rec.MetaData), types.String),
			"priority":          llx.IntDataPtr(rec.Priority),
			"paused":            llx.BoolDataPtr(rec.Paused),
			"busy":              llx.BoolData(hasJob(rec.Job)),
			"createdAt":         llx.TimeDataPtr(rec.CreatedAt),
			"connectedAt":       llx.TimeDataPtr(rec.ConnectedAt),
			"lastJobFinishedAt": llx.TimeDataPtr(rec.LastJobFinishedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// agentPlacement is where a connected agent takes jobs from. Both ids are
// empty for an unclustered agent.
type agentPlacement struct {
	clusterID string
	queueID   string
}

// agentPlacements reads the cluster and queue of every connected agent once.
// The REST agent list does not carry them, so one paged GraphQL walk over the
// organization's agents builds the map that every agent's cluster and
// clusterQueue fields resolve against.
func (o *mqlBuildkiteOrganization) agentPlacements() (map[string]agentPlacement, error) {
	o.agentPlacementLock.Lock()
	defer o.agentPlacementLock.Unlock()
	if o.agentPlacement != nil {
		return o.agentPlacement, nil
	}
	recs, err := graphQLList[agentPlacementRecord](context.Background(), conn(o.MqlRuntime), agentPlacementsQuery)
	if err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	o.agentPlacement = placementIndex(recs)
	return o.agentPlacement, nil
}

// placementIndex maps agent UUIDs to their cluster and queue UUIDs.
func placementIndex(recs []*agentPlacementRecord) map[string]agentPlacement {
	res := make(map[string]agentPlacement, len(recs))
	for _, rec := range recs {
		var p agentPlacement
		if q := rec.ClusterQueue; q != nil {
			p.queueID = q.UUID
			if q.Cluster != nil {
				p.clusterID = q.Cluster.UUID
			}
		}
		res[rec.UUID] = p
	}
	return res
}

func (a *mqlBuildkiteAgent) placement() (agentPlacement, *mqlBuildkiteOrganization, error) {
	org, err := organization(a.MqlRuntime)
	if err != nil {
		return agentPlacement{}, nil, err
	}
	m, err := org.agentPlacements()
	if err != nil {
		return agentPlacement{}, nil, err
	}
	return m[a.Id.Data], org, nil
}

func (a *mqlBuildkiteAgent) cluster() (*mqlBuildkiteCluster, error) {
	p, org, err := a.placement()
	if err != nil {
		return nil, err
	}
	if p.clusterID == "" {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cl, err := org.clusterByID(p.clusterID)
	if err != nil {
		return nil, err
	}
	if cl == nil {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cl, nil
}

func (a *mqlBuildkiteAgent) clusterQueue() (*mqlBuildkiteClusterQueue, error) {
	p, org, err := a.placement()
	if err != nil {
		return nil, err
	}
	if p.clusterID == "" || p.queueID == "" {
		a.ClusterQueue.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cl, err := org.clusterByID(p.clusterID)
	if err != nil {
		return nil, err
	}
	var q *mqlBuildkiteClusterQueue
	if cl != nil {
		if q, err = cl.queueByID(p.queueID); err != nil {
			return nil, err
		}
	}
	if q == nil {
		a.ClusterQueue.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return q, nil
}

func (o *mqlBuildkiteOrganization) agentTokens() ([]any, error) {
	c := conn(o.MqlRuntime)
	var out gqlList[agentTokenRecord]
	if err := c.GraphQL(context.Background(), agentTokensQuery, map[string]any{"slug": c.Organization()}, &out); err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	if out.Organization == nil {
		return nil, errors.New("buildkite organization " + c.Organization() + " not found or not accessible over GraphQL")
	}
	res := []any{}
	if out.Organization.List == nil {
		return res, nil
	}
	if out.Organization.List.PageInfo.HasNextPage {
		// The connection takes no cursor, so tokens past the first page
		// cannot be read. Say so instead of truncating silently.
		log.Warn().Str("organization", c.Organization()).
			Msg("buildkite> the organization has more than 500 agent tokens; only the first 500 are listed")
	}
	for _, e := range out.Organization.List.Edges {
		rec := e.Node
		if rec == nil {
			continue
		}
		r, err := CreateResource(o.MqlRuntime, "buildkite.agentToken", map[string]*llx.RawData{
			"__id":          llx.StringData("buildkite.agentToken/" + rec.UUID),
			"id":            llx.StringData(rec.UUID),
			"description":   llx.StringDataPtr(rec.Description),
			"public":        llx.BoolDataPtr(rec.Public),
			"revoked":       llx.BoolData(rec.RevokedAt != nil),
			"revokedAt":     llx.TimeDataPtr(rec.RevokedAt),
			"revokedReason": llx.StringDataPtr(rec.RevokedReason),
			"createdAt":     llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

type mqlBuildkiteApiAccessTokenInternal struct {
	cacheOwnerID string
}

func (o *mqlBuildkiteOrganization) apiAccessTokens() ([]any, error) {
	recs, err := graphQLList[apiAccessTokenRecord](context.Background(), conn(o.MqlRuntime), apiAccessTokensQuery)
	if err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.apiAccessToken", map[string]*llx.RawData{
			"__id":          llx.StringData("buildkite.apiAccessToken/" + rec.UUID),
			"id":            llx.StringData(rec.UUID),
			"description":   llx.StringDataPtr(rec.Description),
			"scopes":        llx.ArrayData(strSlice(normalizeScopes(rec.Scopes)), types.String),
			"expiresAt":     llx.TimeDataPtr(rec.ExpiresAt),
			"createdAt":     llx.TimeDataPtr(rec.CreatedAt),
			"lastUsedAt":    llx.TimeDataPtr(rec.LastAccessedAt),
			"lastIpAddress": llx.StringDataPtr(rec.IPAddress),
		})
		if err != nil {
			return nil, err
		}
		t := r.(*mqlBuildkiteApiAccessToken)
		if rec.Owner != nil {
			t.cacheOwnerID = rec.Owner.UUID
		}
		res = append(res, t)
	}
	return res, nil
}

func (t *mqlBuildkiteApiAccessToken) owner() (*mqlBuildkiteOrganizationMember, error) {
	if t.cacheOwnerID == "" {
		t.Owner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	org, err := organization(t.MqlRuntime)
	if err != nil {
		return nil, err
	}
	m, err := org.memberByUserID(t.cacheOwnerID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		t.Owner.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return m, nil
}

func initBuildkiteAccessToken(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	c := conn(runtime)
	var rec accessTokenRecord
	// Any API access token may read itself: the endpoint needs no scope.
	if err := c.Get(context.Background(), "v2/access-token", &rec); err != nil {
		return nil, nil, connection.Classify(err, "")
	}
	if rec.UUID == "" {
		return nil, nil, errors.New("buildkite access token not found")
	}
	ownerEmail := ""
	if rec.User != nil {
		ownerEmail = rec.User.Email
	}
	res, err := CreateResource(runtime, "buildkite.accessToken", map[string]*llx.RawData{
		"__id":        llx.StringData("buildkite.accessToken/" + rec.UUID),
		"id":          llx.StringData(rec.UUID),
		"description": llx.StringDataPtr(rec.Description),
		"scopes":      llx.ArrayData(strSlice(normalizeScopes(rec.Scopes)), types.String),
		"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
		"expiresAt":   llx.TimeDataPtr(rec.ExpiresAt),
	})
	if err != nil {
		return nil, nil, err
	}
	tok := res.(*mqlBuildkiteAccessToken)
	tok.cacheOwnerEmail = ownerEmail
	return nil, tok, nil
}

type mqlBuildkiteAccessTokenInternal struct {
	cacheOwnerEmail string
}

// owner resolves the token's user against the organization's members. The
// access-token endpoint names the user by email only, so the email is the key.
func (t *mqlBuildkiteAccessToken) owner() (*mqlBuildkiteOrganizationMember, error) {
	if t.cacheOwnerEmail == "" {
		t.Owner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	org, err := organization(t.MqlRuntime)
	if err != nil {
		return nil, err
	}
	m, err := org.memberByEmail(t.cacheOwnerEmail)
	if err != nil {
		return nil, err
	}
	if m == nil {
		t.Owner.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return m, nil
}

func (o *mqlBuildkiteOrganization) testSuites() ([]any, error) {
	c := conn(o.MqlRuntime)
	recs, err := connection.GetPaged[suiteRecord](context.Background(), c, c.AnalyticsOrgPath("suites"))
	if err != nil {
		return nil, connection.Classify(err, "read_suites")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.testSuite", map[string]*llx.RawData{
			"__id":            llx.StringData("buildkite.testSuite/" + rec.ID),
			"id":              llx.StringData(rec.ID),
			"graphqlId":       llx.StringData(rec.GraphQLID),
			"slug":            llx.StringData(rec.Slug),
			"name":            llx.StringData(rec.Name),
			"url":             llx.StringData(rec.WebURL),
			"defaultBranch":   llx.StringDataPtr(rec.DefaultBranch),
			"applicationName": llx.StringDataPtr(rec.ApplicationName),
			"oidcPolicy":      dictOrNil(rec.OIDCPolicy),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

type mqlBuildkiteOrganizationRuleInternal struct {
	cacheSourceID string
	cacheTargetID string
}

func (o *mqlBuildkiteOrganization) rules() ([]any, error) {
	recs, err := graphQLList[ruleRecord](context.Background(), conn(o.MqlRuntime), rulesQuery)
	if err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		doc, err := decodeDocument(rec.Document)
		if err != nil {
			return nil, llx.MalformedData(err)
		}
		r, err := CreateResource(o.MqlRuntime, "buildkite.organizationRule", map[string]*llx.RawData{
			"__id":        llx.StringData("buildkite.organizationRule/" + rec.UUID),
			"id":          llx.StringData(rec.UUID),
			"type":        llx.StringData(rec.Type),
			"description": llx.StringDataPtr(rec.Description),
			"effect":      llx.StringDataPtr(rec.Effect),
			"action":      llx.StringDataPtr(rec.Action),
			"sourceType":  llx.StringDataPtr(rec.SourceType),
			"targetType":  llx.StringDataPtr(rec.TargetType),
			"value":       dictOrNil(ruleValue(doc)),
		})
		if err != nil {
			return nil, err
		}
		rule := r.(*mqlBuildkiteOrganizationRule)
		if rec.Source != nil {
			rule.cacheSourceID = rec.Source.UUID
		}
		if rec.Target != nil {
			rule.cacheTargetID = rec.Target.UUID
		}
		res = append(res, rule)
	}
	return res, nil
}

func (r *mqlBuildkiteOrganizationRule) resolvePipeline(id string, field *plugin.TValue[*mqlBuildkitePipeline]) (*mqlBuildkitePipeline, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	org, err := organization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := org.pipelineByID(id)
	if err != nil {
		return nil, err
	}
	if p == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlBuildkiteOrganizationRule) sourcePipeline() (*mqlBuildkitePipeline, error) {
	return r.resolvePipeline(r.cacheSourceID, &r.SourcePipeline)
}

func (r *mqlBuildkiteOrganizationRule) targetPipeline() (*mqlBuildkitePipeline, error) {
	return r.resolvePipeline(r.cacheTargetID, &r.TargetPipeline)
}
