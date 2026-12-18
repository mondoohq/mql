// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

// projectOf resolves a resource's projectId to the gcp.project it belongs to.
// An empty project id reads as null, not as an error: the field resolved, there
// is no project to point at.
func projectOf(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProject], projectId *plugin.TValue[string]) (*mqlGcpProject, error) {
	if projectId.Error != nil {
		return nil, projectId.Error
	}
	proj, err := projectRefById(runtime, projectId.Data)
	if err != nil {
		return nil, err
	}
	if proj == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return proj, nil
}

func (g *mqlGcpProjectAlloydbServiceCluster) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectArtifactRegistryServiceRepository) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectBigqueryServiceDataset) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectBigtableServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectCloudFunction) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectCloudRunServiceJob) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectCloudRunServiceService) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectComputeServiceFirewall) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectComputeServiceImage) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectComputeServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectComputeServiceNetwork) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectComputeServiceSubnetwork) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectDataprocServiceCluster) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectDatastreamServiceConnectionProfile) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectDnsServiceManagedzone) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectFirestoreServiceDatabase) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectGkeServiceCluster) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectLoggingserviceBucket) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectMemcacheServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectMemorystoreServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectModelArmorServiceTemplate) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectPubsubServiceSnapshot) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectPubsubServiceSubscription) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectPubsubServiceTopic) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectRedisServiceCluster) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectRedisServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectSecretmanagerServiceSecret) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectSpannerServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectSqlServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectStorageServiceBucket) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}

func (g *mqlGcpProjectWorkbenchServiceInstance) project() (*mqlGcpProject, error) {
	return projectOf(g.MqlRuntime, &g.Project, &g.ProjectId)
}
