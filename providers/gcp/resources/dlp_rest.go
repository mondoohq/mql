// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	dlprest "google.golang.org/api/dlp/v2"
	"google.golang.org/api/option"
)

// dlpRestTableProfiles lists the table data profiles of a project once
// through the DLP REST API. The REST profile carries the database, schema,
// storage locations and cluster of non-BigQuery tables, which the gRPC
// profile the resource is built from does not have yet.
type dlpRestTableProfiles struct {
	once   sync.Once
	byName map[string]*dlprest.GooglePrivacyDlpV2TableDataProfile
	err    error
}

func (r *dlpRestTableProfiles) profile(runtime *plugin.Runtime, projectId, name string) (*dlprest.GooglePrivacyDlpV2TableDataProfile, error) {
	r.once.Do(func() {
		r.byName, r.err = listDlpRestTableProfiles(runtime, projectId)
	})
	if r.err != nil {
		return nil, r.err
	}
	return r.byName[name], nil
}

func listDlpRestTableProfiles(runtime *plugin.Runtime, projectId string) (map[string]*dlprest.GooglePrivacyDlpV2TableDataProfile, error) {
	conn := runtime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(dlprest.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := dlprest.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	res := map[string]*dlprest.GooglePrivacyDlpV2TableDataProfile{}
	parent := fmt.Sprintf("projects/%s/locations/%s", projectId, dlpDataProfilesLocation)
	err = svc.Projects.Locations.TableDataProfiles.List(parent).Pages(ctx, func(page *dlprest.GooglePrivacyDlpV2ListTableDataProfilesResponse) error {
		for _, p := range page.TableDataProfiles {
			if p != nil && p.Name != "" {
				res[p.Name] = p
			}
		}
		return nil
	})
	if err != nil {
		if rerr := classifyRefusal(err, "dlp.tableDataProfiles.list"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return res, nil
}

// restProfile returns the REST view of this profile, or nil when the REST
// list does not return it.
func (g *mqlGcpProjectDlpServiceTableDataProfile) restProfile() (*dlprest.GooglePrivacyDlpV2TableDataProfile, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	projectId := projectFromResourceName(g.Name.Data)
	if projectId == "" {
		return nil, nil
	}
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.dlpService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	svc := obj.(*mqlGcpProjectDlpService)
	return svc.restTableProfiles.profile(g.MqlRuntime, projectId, g.Name.Data)
}

func (g *mqlGcpProjectDlpServiceTableDataProfile) databaseId() (string, error) {
	p, err := g.restProfile()
	if err != nil {
		return "", err
	}
	if p == nil {
		g.DatabaseId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return p.DatabaseId, nil
}

func (g *mqlGcpProjectDlpServiceTableDataProfile) schemaId() (string, error) {
	p, err := g.restProfile()
	if err != nil {
		return "", err
	}
	if p == nil {
		g.SchemaId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return p.SchemaId, nil
}

func (g *mqlGcpProjectDlpServiceTableDataProfile) dataStorageLocations() ([]any, error) {
	p, err := g.restProfile()
	if err != nil {
		return nil, err
	}
	if p == nil {
		g.DataStorageLocations.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(p.DataStorageLocations))
	for _, l := range p.DataStorageLocations {
		res = append(res, l)
	}
	return res, nil
}

func (g *mqlGcpProjectDlpServiceTableDataProfile) alloydbCluster() (*mqlGcpProjectAlloydbServiceCluster, error) {
	p, err := g.restProfile()
	if err != nil {
		return nil, err
	}
	if p == nil || p.Cluster == "" {
		g.AlloydbCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	projectId := projectFromResourceName(g.Name.Data)
	obj, err := NewResource(g.MqlRuntime, "gcp.project.alloydbService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlGcpProjectAlloydbService).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, c := range clusters.Data {
		cluster := c.(*mqlGcpProjectAlloydbServiceCluster)
		if dlpProfileClusterMatches(p.Cluster, p.FullResource, cluster.Name.Data, projectId) {
			return cluster, nil
		}
	}
	g.AlloydbCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// dlpProfileClusterMatches reports whether a profile's cluster names the
// AlloyDB cluster clusterName (projects/{p}/locations/{l}/clusters/{c}). The
// profile may give the cluster as a full resource name, possibly with the
// service prefix, or as the bare cluster ID; a bare ID is matched in the
// location of the profiled resource when its full name says, otherwise in
// any location of the project.
func dlpProfileClusterMatches(profileCluster, fullResource, clusterName, projectId string) bool {
	want := strings.TrimPrefix(profileCluster, "//alloydb.googleapis.com/")
	if strings.Contains(want, "/clusters/") {
		return want == clusterName
	}
	if lastSegment(clusterName) != want || projectFromResourceName(clusterName) != projectId {
		return false
	}
	resource := strings.TrimPrefix(fullResource, "//alloydb.googleapis.com/")
	if loc := locationFromResourceName(resource); loc != "" && strings.Contains(resource, "/clusters/") {
		return loc == locationFromResourceName(clusterName)
	}
	return true
}
