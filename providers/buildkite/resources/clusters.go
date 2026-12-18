// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
	"go.mondoo.com/mql/types"
)

type mqlBuildkiteClusterInternal struct {
	cacheDefaultQueueID    string
	cacheMaintainerUserIDs []string
	cacheMaintainerTeamIDs []string
	queueLock              sync.Mutex
	queuesByID             map[string]*mqlBuildkiteClusterQueue
}

func (o *mqlBuildkiteOrganization) clusters() ([]any, error) {
	c := conn(o.MqlRuntime)
	recs, err := connection.GetPaged[clusterRecord](context.Background(), c, c.OrgPath("clusters"))
	if err != nil {
		return nil, connection.Classify(err, "read_clusters")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.cluster", map[string]*llx.RawData{
			"__id":        llx.StringData("buildkite.cluster/" + rec.ID),
			"id":          llx.StringData(rec.ID),
			"graphqlId":   llx.StringData(rec.GraphQLID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringDataPtr(rec.Description),
			"emoji":       llx.StringDataPtr(rec.Emoji),
			"color":       llx.StringDataPtr(rec.Color),
			"url":         llx.StringData(rec.WebURL),
			"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		cl := r.(*mqlBuildkiteCluster)
		if rec.DefaultQueueID != nil {
			cl.cacheDefaultQueueID = *rec.DefaultQueueID
		}
		cl.cacheMaintainerUserIDs = maintainerIDs(rec.Maintainers, "users")
		cl.cacheMaintainerTeamIDs = maintainerIDs(rec.Maintainers, "teams")
		res = append(res, cl)
	}
	return res, nil
}

func (cl *mqlBuildkiteCluster) queues() ([]any, error) {
	c := conn(cl.MqlRuntime)
	recs, err := connection.GetPaged[queueRecord](context.Background(), c, c.OrgPath("clusters", cl.Id.Data, "queues"))
	if err != nil {
		return nil, connection.Classify(err, "read_clusters")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(cl.MqlRuntime, "buildkite.clusterQueue", map[string]*llx.RawData{
			"__id":               llx.StringData("buildkite.clusterQueue/" + rec.ID),
			"id":                 llx.StringData(rec.ID),
			"graphqlId":          llx.StringData(rec.GraphQLID),
			"key":                llx.StringData(rec.Key),
			"description":        llx.StringDataPtr(rec.Description),
			"url":                llx.StringData(rec.WebURL),
			"retryAgentAffinity": llx.StringDataPtr(rec.RetryAgentAffinity),
			"dispatchPaused":     llx.BoolData(rec.DispatchPaused),
			"dispatchPausedAt":   llx.TimeDataPtr(rec.DispatchPausedAt),
			"dispatchPausedNote": llx.StringDataPtr(rec.DispatchPausedNote),
			"createdAt":          llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		q := r.(*mqlBuildkiteClusterQueue)
		q.cacheCluster = cl
		res = append(res, q)
	}
	return res, nil
}

// queueByID resolves a queue of the cluster from its cached queue list.
func (cl *mqlBuildkiteCluster) queueByID(id string) (*mqlBuildkiteClusterQueue, error) {
	list := cl.GetQueues()
	if list.Error != nil {
		return nil, list.Error
	}
	cl.queueLock.Lock()
	defer cl.queueLock.Unlock()
	if cl.queuesByID == nil {
		cl.queuesByID = map[string]*mqlBuildkiteClusterQueue{}
		for _, q := range resourceList[*mqlBuildkiteClusterQueue](list.Data) {
			cl.queuesByID[q.Id.Data] = q
		}
	}
	return cl.queuesByID[id], nil
}

func (cl *mqlBuildkiteCluster) defaultQueue() (*mqlBuildkiteClusterQueue, error) {
	if cl.cacheDefaultQueueID == "" {
		cl.DefaultQueue.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	q, err := cl.queueByID(cl.cacheDefaultQueueID)
	if err != nil {
		return nil, err
	}
	if q == nil {
		cl.DefaultQueue.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return q, nil
}

func (cl *mqlBuildkiteCluster) pipelines() ([]any, error) {
	org, err := organization(cl.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := org.GetPipelines()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, p := range resourceList[*mqlBuildkitePipeline](list.Data) {
		if p.cacheClusterID == cl.Id.Data {
			res = append(res, p)
		}
	}
	return res, nil
}

type mqlBuildkiteClusterQueueInternal struct {
	cacheCluster *mqlBuildkiteCluster
}

func (q *mqlBuildkiteClusterQueue) cluster() (*mqlBuildkiteCluster, error) {
	return q.cacheCluster, nil
}

type mqlBuildkiteClusterAgentTokenInternal struct {
	cacheCluster  *mqlBuildkiteCluster
	cacheQueueIDs []string
}

func (cl *mqlBuildkiteCluster) agentTokens() ([]any, error) {
	c := conn(cl.MqlRuntime)
	recs, err := connection.GetPaged[clusterTokenRecord](context.Background(), c, c.OrgPath("clusters", cl.Id.Data, "tokens"))
	if err != nil {
		return nil, connection.Classify(err, "read_clusters")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(cl.MqlRuntime, "buildkite.clusterAgentToken", map[string]*llx.RawData{
			"__id":               llx.StringData("buildkite.clusterAgentToken/" + rec.ID),
			"id":                 llx.StringData(rec.ID),
			"graphqlId":          llx.StringData(rec.GraphQLID),
			"description":        llx.StringDataPtr(rec.Description),
			"allowedIpAddresses": llx.ArrayData(splitAddresses(rec.AllowedIPAddresses), types.String),
			"allowAllQueues":     llx.BoolDataPtr(rec.AllowAllQueues),
			"expiresAt":          llx.TimeDataPtr(rec.ExpiresAt),
			"createdAt":          llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		t := r.(*mqlBuildkiteClusterAgentToken)
		t.cacheCluster = cl
		t.cacheQueueIDs = rec.AllowedQueueIDs
		res = append(res, t)
	}
	return res, nil
}

func (t *mqlBuildkiteClusterAgentToken) cluster() (*mqlBuildkiteCluster, error) {
	return t.cacheCluster, nil
}

func (t *mqlBuildkiteClusterAgentToken) allowedQueues() ([]any, error) {
	res := []any{}
	if t.cacheCluster == nil {
		return res, nil
	}
	for _, id := range t.cacheQueueIDs {
		q, err := t.cacheCluster.queueByID(id)
		if err != nil {
			return nil, err
		}
		if q != nil {
			res = append(res, q)
		}
	}
	return res, nil
}

// maintainerIDs returns the user or team UUIDs of a cluster's maintainers.
// An entry names its user or team in `actor.id`; a bare `id` is read when the
// entry has no actor.
func maintainerIDs(maintainers map[string]any, key string) []string {
	entries, _ := maintainers[key].([]any)
	ids := []string{}
	for _, e := range entries {
		entry, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if actor, ok := entry["actor"].(map[string]any); ok {
			if id, ok := actor["id"].(string); ok && id != "" {
				ids = append(ids, id)
				continue
			}
		}
		if id, ok := entry["id"].(string); ok && id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// maintainerUsers resolves the cluster's user maintainers against the
// organization's member list. A user who is no longer a member is skipped.
func (cl *mqlBuildkiteCluster) maintainerUsers() ([]any, error) {
	res := []any{}
	if len(cl.cacheMaintainerUserIDs) == 0 {
		return res, nil
	}
	org, err := organization(cl.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, id := range cl.cacheMaintainerUserIDs {
		m, err := org.memberByUserID(id)
		if err != nil {
			return nil, err
		}
		if m != nil {
			res = append(res, m)
		}
	}
	return res, nil
}

// maintainerTeams resolves the cluster's team maintainers against the
// organization's team list. A team the token cannot see is skipped.
func (cl *mqlBuildkiteCluster) maintainerTeams() ([]any, error) {
	res := []any{}
	if len(cl.cacheMaintainerTeamIDs) == 0 {
		return res, nil
	}
	org, err := organization(cl.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, id := range cl.cacheMaintainerTeamIDs {
		t, err := org.teamByID(id)
		if err != nil {
			return nil, err
		}
		if t != nil {
			res = append(res, t)
		}
	}
	return res, nil
}
