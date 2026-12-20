// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	containerrest "google.golang.org/api/container/v1"
	"google.golang.org/api/option"
)

// gkeRestClusters lists the clusters of a project once through the GKE REST
// API. The REST API carries cluster settings that the gRPC API the cluster
// list is built from does not have yet (the network suite, granular NAT and
// the Wiz Sensor addon), so the fields that need them share this one call.
type gkeRestClusters struct {
	runtime   *plugin.Runtime
	projectId string

	once sync.Once
	byId map[string]*containerrest.Cluster
	err  error
}

func (r *gkeRestClusters) setProject(runtime *plugin.Runtime, projectId string) {
	r.runtime = runtime
	r.projectId = projectId
}

// cluster returns the REST view of a cluster, or nil when the REST list does
// not return it.
func (r *gkeRestClusters) cluster(id string) (*containerrest.Cluster, error) {
	if r == nil || r.runtime == nil {
		return nil, nil
	}
	r.once.Do(func() {
		r.byId, r.err = r.list()
	})
	if r.err != nil {
		return nil, r.err
	}
	return r.byId[id], nil
}

func (r *gkeRestClusters) list() (map[string]*containerrest.Cluster, error) {
	conn := r.runtime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(containerrest.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := containerrest.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	resp, err := svc.Projects.Locations.Clusters.List(fmt.Sprintf("projects/%s/locations/-", r.projectId)).Context(ctx).Do()
	if err != nil {
		if rerr := classifyRefusal(err, "container.clusters.list"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	for _, z := range resp.MissingZones {
		log.Warn().Str("zone", z).Msg("could not list GKE clusters in an unreachable zone")
	}
	return gkeRestClustersById(resp.Clusters), nil
}

// gkeRestClustersById indexes REST clusters by their ID, the key the gRPC
// cluster list shares.
func gkeRestClustersById(clusters []*containerrest.Cluster) map[string]*containerrest.Cluster {
	res := make(map[string]*containerrest.Cluster, len(clusters))
	for _, c := range clusters {
		if c != nil && c.Id != "" {
			res[c.Id] = c
		}
	}
	return res
}

type mqlGcpProjectGkeServiceClusterNetworkConfigInternal struct {
	restClusters   *gkeRestClusters
	cacheClusterId string
}

func (g *mqlGcpProjectGkeServiceClusterNetworkConfig) restNetworkConfig() (*containerrest.NetworkConfig, bool, error) {
	c, err := g.restClusters.cluster(g.cacheClusterId)
	if err != nil || c == nil {
		return nil, false, err
	}
	return c.NetworkConfig, true, nil
}

func (g *mqlGcpProjectGkeServiceClusterNetworkConfig) networkSuite() (string, error) {
	c, err := g.restClusters.cluster(g.cacheClusterId)
	if err != nil {
		return "", err
	}
	suite := gkeNetworkSuiteOf(c)
	if suite == nil {
		g.NetworkSuite.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *suite, nil
}

// gkeNetworkSuiteOf reads the network suite of a REST cluster. It is nil when
// the cluster is missing or reports no network config at all, since then
// nothing was read; an empty string means the cluster sets no suite.
func gkeNetworkSuiteOf(c *containerrest.Cluster) *string {
	if c == nil || c.NetworkConfig == nil {
		return nil
	}
	return &c.NetworkConfig.NetworkSuite
}

func (g *mqlGcpProjectGkeServiceClusterNetworkConfig) granularNatEnabled() (bool, error) {
	nc, found, err := g.restNetworkConfig()
	if err != nil {
		return false, err
	}
	if !found {
		g.GranularNatEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return gkeGranularNatEnabled(nc), nil
}

// gkeGranularNatEnabled reads whether granular NAT is on. GKE omits the
// message when it sits at its default, which is off.
func gkeGranularNatEnabled(nc *containerrest.NetworkConfig) bool {
	return nc != nil && nc.GranularNatConfig != nil && nc.GranularNatConfig.Enabled
}

type mqlGcpProjectGkeServiceClusterAddonsConfigInternal struct {
	restClusters   *gkeRestClusters
	cacheClusterId string
}

func (g *mqlGcpProjectGkeServiceClusterAddonsConfig) wizSensorAddon() (*mqlGcpProjectGkeServiceClusterAddonsConfigWizSensorAddon, error) {
	c, err := g.restClusters.cluster(g.cacheClusterId)
	if err != nil {
		return nil, err
	}
	if c == nil {
		g.WizSensorAddon.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	var cfg *containerrest.WizSensorConfig
	if c.AddonsConfig != nil {
		cfg = c.AddonsConfig.WizSensorConfig
	}
	res, err := CreateResource(g.MqlRuntime, gkeAddonsConfigResource+".wizSensorAddon", gkeWizSensorArgs(g.Id.Data, cfg))
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectGkeServiceClusterAddonsConfigWizSensorAddon), nil
}

// gkeWizSensorArgs maps the Wiz Sensor addon config. Like the other addons,
// an absent message stands for the default: the addon is off and no tag is
// set.
func gkeWizSensorArgs(addonsConfigId string, cfg *containerrest.WizSensorConfig) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                          llx.StringData(addonsConfigId + "/wizSensorConfig"),
		"enabled":                       llx.BoolData(false),
		"imageTag":                      llx.StringData(""),
		"effectiveImageTag":             llx.StringData(""),
		"systemCriticalPriorityEnabled": llx.BoolData(false),
	}
	if cfg != nil {
		args["enabled"] = llx.BoolData(cfg.Enabled)
		args["imageTag"] = llx.StringData(cfg.ImageTag)
		args["effectiveImageTag"] = llx.StringData(cfg.EffectiveImageTag)
		args["systemCriticalPriorityEnabled"] = llx.BoolData(cfg.SystemCriticalPriorityEnabled)
	}
	return args
}
