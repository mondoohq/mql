// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"time"

	bqconnection "cloud.google.com/go/bigquery/connection/apiv1"
	"cloud.google.com/go/bigquery/connection/apiv1/connectionpb"
	"cloud.google.com/go/iam/apiv1/iampb"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

func (g *mqlGcpProjectBigqueryService) connections() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqconnection.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := bqconnection.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	return listBigqueryLocations(func(location string) ([]any, error) {
		var res []any
		it := client.ListConnections(ctx, &connectionpb.ListConnectionsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		for {
			c, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				return nil, err
			}

			connectionType, properties, err := connectionProperties(c)
			if err != nil {
				return nil, err
			}

			var created, modified *llx.RawData
			if c.CreationTime != 0 {
				created = llx.TimeData(time.UnixMilli(c.CreationTime))
			} else {
				created = llx.NilData
			}
			if c.LastModifiedTime != 0 {
				modified = llx.TimeData(time.UnixMilli(c.LastModifiedTime))
			} else {
				modified = llx.NilData
			}

			f := bigqueryConnectionTypedFields(c)
			args := map[string]*llx.RawData{
				"name":          llx.StringData(c.Name),
				"projectId":     llx.StringData(projectId),
				"location":      llx.StringData(location),
				"friendlyName":  llx.StringData(c.FriendlyName),
				"description":   llx.StringData(c.Description),
				"type":          llx.StringData(connectionType),
				"properties":    llx.DictData(properties),
				"created":       created,
				"modified":      modified,
				"hasCredential": llx.BoolData(c.HasCredential),
			}
			for k, v := range f.args() {
				args[k] = v
			}
			mqlConn, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService.connection", args)
			if err != nil {
				return nil, err
			}
			conn := mqlConn.(*mqlGcpProjectBigqueryServiceConnection)
			conn.cacheCloudSqlInstanceId = f.cloudSqlInstanceId
			conn.cacheSpannerDatabase = f.spannerDatabase
			conn.cacheDataprocCluster = f.dataprocCluster
			res = append(res, conn)
		}
		return res, nil
	})
}

// connectionProperties returns the connection type and a dict of the
// properties payload for the configured oneof variant.
func connectionProperties(c *connectionpb.Connection) (string, map[string]any, error) {
	switch p := c.Properties.(type) {
	case *connectionpb.Connection_CloudSql:
		d, err := protoToDict(p.CloudSql)
		return "CLOUD_SQL", d, err
	case *connectionpb.Connection_Aws:
		d, err := protoToDict(p.Aws)
		return "AWS", d, err
	case *connectionpb.Connection_Azure:
		d, err := protoToDict(p.Azure)
		return "AZURE", d, err
	case *connectionpb.Connection_CloudSpanner:
		d, err := protoToDict(p.CloudSpanner)
		return "CLOUD_SPANNER", d, err
	case *connectionpb.Connection_CloudResource:
		d, err := protoToDict(p.CloudResource)
		return "CLOUD_RESOURCE", d, err
	case *connectionpb.Connection_Spark:
		d, err := protoToDict(p.Spark)
		return "SPARK", d, err
	case *connectionpb.Connection_SalesforceDataCloud:
		d, err := protoToDict(p.SalesforceDataCloud)
		return "SALESFORCE_DATA_CLOUD", d, err
	case nil:
		return "UNKNOWN", nil, nil
	default:
		return "UNKNOWN", nil, nil
	}
}

func (g *mqlGcpProjectBigqueryServiceConnection) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

type mqlGcpProjectBigqueryServiceConnectionInternal struct {
	cacheCloudSqlInstanceId string
	cacheSpannerDatabase    string
	cacheDataprocCluster    string
	mcp                     bigqueryMcpState
}

// bigqueryConnectionFields holds the typed values lifted out of a
// connection's type-specific properties.
type bigqueryConnectionFields struct {
	serviceAccountEmail               string
	cloudSqlDatabase                  string
	cloudSqlDatabaseType              string
	cloudSqlUsername                  string
	spannerDatabaseRole               string
	spannerUseDataBoost               bool
	spannerUseParallelism             bool
	spannerMaxParallelism             int64
	sparkMetastoreService             string
	awsIamRoleArn                     string
	awsIdentity                       string
	azureFederatedApplicationClientId string
	azureCustomerTenantId             string
	azureApplication                  string
	azureClientId                     string
	azureObjectId                     string
	azureRedirectUri                  string
	azureIdentity                     string
	salesforceInstanceUri             string
	salesforceTenantId                string
	salesforceIdentity                string

	cloudSqlInstanceId string
	spannerDatabase    string
	dataprocCluster    string
}

// bigqueryConnectionTypedFields reads the typed fields of a connection from
// whichever properties variant it carries. The Cloud SQL credential password
// is input-only and never read.
func bigqueryConnectionTypedFields(c *connectionpb.Connection) bigqueryConnectionFields {
	var f bigqueryConnectionFields
	if c == nil {
		return f
	}
	if p := c.GetCloudSql(); p != nil {
		f.serviceAccountEmail = p.GetServiceAccountId()
		f.cloudSqlInstanceId = p.GetInstanceId()
		f.cloudSqlDatabase = p.GetDatabase()
		if p.GetType() != connectionpb.CloudSqlProperties_DATABASE_TYPE_UNSPECIFIED {
			f.cloudSqlDatabaseType = p.GetType().String()
		}
		f.cloudSqlUsername = p.GetCredential().GetUsername()
	}
	if p := c.GetCloudSpanner(); p != nil {
		f.spannerDatabase = p.GetDatabase()
		f.spannerDatabaseRole = p.GetDatabaseRole()
		f.spannerUseDataBoost = p.GetUseDataBoost()
		f.spannerUseParallelism = p.GetUseParallelism()
		f.spannerMaxParallelism = int64(p.GetMaxParallelism())
	}
	if p := c.GetCloudResource(); p != nil {
		f.serviceAccountEmail = p.GetServiceAccountId()
	}
	if p := c.GetSpark(); p != nil {
		f.serviceAccountEmail = p.GetServiceAccountId()
		f.sparkMetastoreService = p.GetMetastoreServiceConfig().GetMetastoreService()
		f.dataprocCluster = p.GetSparkHistoryServerConfig().GetDataprocCluster()
	}
	if p := c.GetAws(); p != nil {
		f.awsIamRoleArn = p.GetAccessRole().GetIamRoleId()
		f.awsIdentity = p.GetAccessRole().GetIdentity()
	}
	if p := c.GetAzure(); p != nil {
		f.azureFederatedApplicationClientId = p.GetFederatedApplicationClientId()
		f.azureCustomerTenantId = p.GetCustomerTenantId()
		f.azureApplication = p.GetApplication()
		f.azureClientId = p.GetClientId()
		f.azureObjectId = p.GetObjectId()
		f.azureRedirectUri = p.GetRedirectUri()
		f.azureIdentity = p.GetIdentity()
	}
	if p := c.GetSalesforceDataCloud(); p != nil {
		f.salesforceInstanceUri = p.GetInstanceUri()
		f.salesforceTenantId = p.GetTenantId()
		f.salesforceIdentity = p.GetIdentity()
	}
	return f
}

func (f bigqueryConnectionFields) args() map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"serviceAccountEmail":               llx.StringData(f.serviceAccountEmail),
		"cloudSqlDatabase":                  llx.StringData(f.cloudSqlDatabase),
		"cloudSqlDatabaseType":              llx.StringData(f.cloudSqlDatabaseType),
		"cloudSqlUsername":                  llx.StringData(f.cloudSqlUsername),
		"spannerDatabaseRole":               llx.StringData(f.spannerDatabaseRole),
		"spannerUseDataBoost":               llx.BoolData(f.spannerUseDataBoost),
		"spannerUseParallelism":             llx.BoolData(f.spannerUseParallelism),
		"spannerMaxParallelism":             llx.IntData(f.spannerMaxParallelism),
		"sparkMetastoreService":             llx.StringData(f.sparkMetastoreService),
		"awsIamRoleArn":                     llx.StringData(f.awsIamRoleArn),
		"awsIdentity":                       llx.StringData(f.awsIdentity),
		"azureFederatedApplicationClientId": llx.StringData(f.azureFederatedApplicationClientId),
		"azureCustomerTenantId":             llx.StringData(f.azureCustomerTenantId),
		"azureApplication":                  llx.StringData(f.azureApplication),
		"azureClientId":                     llx.StringData(f.azureClientId),
		"azureObjectId":                     llx.StringData(f.azureObjectId),
		"azureRedirectUri":                  llx.StringData(f.azureRedirectUri),
		"azureIdentity":                     llx.StringData(f.azureIdentity),
		"salesforceInstanceUri":             llx.StringData(f.salesforceInstanceUri),
		"salesforceTenantId":                llx.StringData(f.salesforceTenantId),
		"salesforceIdentity":                llx.StringData(f.salesforceIdentity),
	}
}

// cloudSqlInstanceRef splits a BigQuery Cloud SQL connection's instance ID,
// "{project}:{region}:{instance}", into its project and instance name.
func cloudSqlInstanceRef(instanceId string) (projectId, name string) {
	parts := strings.Split(instanceId, ":")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return "", ""
	}
	return parts[0], parts[2]
}

func (g *mqlGcpProjectBigqueryServiceConnection) cloudSqlInstance() (*mqlGcpProjectSqlServiceInstance, error) {
	projectId, name := cloudSqlInstanceRef(g.cacheCloudSqlInstanceId)
	// Only an instance of the connection's own project is resolved.
	if projectId == "" || projectId != g.ProjectId.Data {
		g.CloudSqlInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	inst, err := getSqlInstanceByName(g.MqlRuntime, projectId, name)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		g.CloudSqlInstance.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return inst, nil
}

// spannerDatabaseRef splits "projects/{p}/instances/{i}/databases/{d}" into
// its project and instance.
func spannerDatabaseRef(name string) (projectId, instance string) {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "instances" || parts[4] != "databases" {
		return "", ""
	}
	return parts[1], parts[3]
}

func (g *mqlGcpProjectBigqueryServiceConnection) spannerDatabase() (*mqlGcpProjectSpannerServiceInstanceDatabase, error) {
	notFound := func() (*mqlGcpProjectSpannerServiceInstanceDatabase, error) {
		g.SpannerDatabase.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	projectId, instance := spannerDatabaseRef(g.cacheSpannerDatabase)
	if projectId == "" {
		return notFound()
	}
	// Only a database of the connection's own project is resolved.
	inProject, err := inScannedProject(g.MqlRuntime, g.ProjectId.Data, projectId)
	if err != nil {
		return nil, err
	}
	if !inProject {
		return notFound()
	}
	projectId = g.ProjectId.Data
	obj, err := NewResource(g.MqlRuntime, "gcp.project.spannerService.instance", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
		"name":      llx.StringData(instance),
	})
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return notFound()
		}
		return nil, err
	}
	dbs := obj.(*mqlGcpProjectSpannerServiceInstance).GetDatabases()
	if dbs.Error != nil {
		return nil, dbs.Error
	}
	for _, d := range dbs.Data {
		db, ok := d.(*mqlGcpProjectSpannerServiceInstanceDatabase)
		if ok && db.Name.Data == g.cacheSpannerDatabase {
			return db, nil
		}
	}
	return notFound()
}

// dataprocClusterRef splits "projects/{p}/regions/{r}/clusters/{c}".
func dataprocClusterRef(name string) (projectId, region, cluster string) {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "regions" || parts[4] != "clusters" {
		return "", "", ""
	}
	return parts[1], parts[3], parts[5]
}

func (g *mqlGcpProjectBigqueryServiceConnection) sparkHistoryServerCluster() (*mqlGcpProjectDataprocServiceCluster, error) {
	projectId, region, cluster := dataprocClusterRef(g.cacheDataprocCluster)
	// Only a cluster of the connection's own project, in a well-formed region,
	// is resolved.
	inProject := false
	if projectId != "" && gcpRegionPattern.MatchString(region) {
		var err error
		inProject, err = inScannedProject(g.MqlRuntime, g.ProjectId.Data, projectId)
		if err != nil {
			return nil, err
		}
	}
	if !inProject {
		g.SparkHistoryServerCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	projectId = g.ProjectId.Data
	obj, err := NewResource(g.MqlRuntime, "gcp.project.dataprocService.cluster", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
		"location":  llx.StringData(region),
		"name":      llx.StringData(cluster),
	})
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			g.SparkHistoryServerCluster.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return obj.(*mqlGcpProjectDataprocServiceCluster), nil
}

// datasetsOfProject returns the datasets of the connection's project, the
// scope the models and routines reverse edges search.
func (g *mqlGcpProjectBigqueryServiceConnection) datasetsOfProject() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.bigqueryService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return nil, err
	}
	datasets := obj.(*mqlGcpProjectBigqueryService).GetDatasets()
	return datasets.Data, datasets.Error
}

func (g *mqlGcpProjectBigqueryServiceConnection) isConnection(other *mqlGcpProjectBigqueryServiceConnection) bool {
	return other != nil && other.Name.Error == nil && g.Name.Error == nil && other.Name.Data == g.Name.Data
}

func (g *mqlGcpProjectBigqueryServiceConnection) models() ([]any, error) {
	datasets, err := g.datasetsOfProject()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, d := range datasets {
		ds, ok := d.(*mqlGcpProjectBigqueryServiceDataset)
		if !ok {
			continue
		}
		models := ds.GetModels()
		if models.Error != nil {
			return nil, models.Error
		}
		for _, m := range models.Data {
			model, ok := m.(*mqlGcpProjectBigqueryServiceModel)
			if !ok || model.cacheConnectionName == "" {
				continue
			}
			c := model.GetConnection()
			if c.Error != nil {
				return nil, c.Error
			}
			if g.isConnection(c.Data) {
				res = append(res, model)
			}
		}
	}
	return res, nil
}

func (g *mqlGcpProjectBigqueryServiceConnection) routines() ([]any, error) {
	datasets, err := g.datasetsOfProject()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, d := range datasets {
		ds, ok := d.(*mqlGcpProjectBigqueryServiceDataset)
		if !ok {
			continue
		}
		routines := ds.GetRoutines()
		if routines.Error != nil {
			return nil, routines.Error
		}
		for _, r := range routines.Data {
			routine, ok := r.(*mqlGcpProjectBigqueryServiceRoutine)
			if !ok || routine.cacheConnectionName == "" {
				continue
			}
			c := routine.GetConnection()
			if c.Error != nil {
				return nil, c.Error
			}
			if g.isConnection(c.Data) {
				res = append(res, routine)
			}
		}
	}
	return res, nil
}

func (g *mqlGcpProjectBigqueryServiceConnection) iamPolicy() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	name := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(bqconnection.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	client, err := bqconnection.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{
		Resource: name,
		Options:  &iampb.GetPolicyOptions{RequestedPolicyVersion: 3},
	})
	if err != nil {
		if rerr := classifyRefusal(err, "bigquery.connections.getIamPolicy"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return iampbBindingsToMql(g.MqlRuntime, name, policy.GetBindings())
}

func (g *mqlGcpProjectBigqueryServiceConnection) public() (bool, error) {
	return publicFromIamPolicy(&g.Public, g.GetIamPolicy())
}
