// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/neptune"
	neptune_types "github.com/aws/aws-sdk-go-v2/service/neptune/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsNeptune) id() (string, error) {
	return "aws.neptune", nil
}

func (a *mqlAwsNeptune) clusters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getDbClusters(conn), 5)
	poolOfJobs.Run()

	// check for errors
	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	// get all the results
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}

	return res, nil
}

func (a *mqlAwsNeptune) getDbClusters(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("neptune>getDbClusters>calling aws with region %s", region)

			svc := conn.Neptune(region)
			ctx := context.Background()
			res := []any{}

			params := &neptune.DescribeDBClustersInput{
				Filters: []neptune_types.Filter{
					{
						// we need to filter by engine since the neptune client also returns rds instances - rofl
						Name:   aws.String("engine"),
						Values: []string{"neptune"},
					},
				},
			}
			paginator := neptune.NewDescribeDBClustersPaginator(svc, params)
			for paginator.HasMorePages() {
				cluster, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					return nil, err
				}
				for _, cluster := range cluster.DBClusters {
					mqlCluster, err := newMqlAwsNeptuneCluster(a.MqlRuntime, region, conn.AccountId(), cluster)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlCluster)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsNeptuneClusterInternal struct {
	cacheKmsKeyId string
	securityGroupIdHandler
	cacheRoleArns          []string
	cacheMemberIdentifiers []string
	cacheReadReplicaIds    []string
}

func newMqlAwsNeptuneCluster(runtime *plugin.Runtime, region string, accountID string, cluster neptune_types.DBCluster) (*mqlAwsNeptuneCluster, error) {
	var serverlessMin, serverlessMax *float64
	if cluster.ServerlessV2ScalingConfiguration != nil {
		serverlessMin = cluster.ServerlessV2ScalingConfiguration.MinCapacity
		serverlessMax = cluster.ServerlessV2ScalingConfiguration.MaxCapacity
	}
	resource, err := CreateResource(runtime, "aws.neptune.cluster",
		map[string]*llx.RawData{
			"__id":                             llx.StringDataPtr(cluster.DBClusterArn),
			"arn":                              llx.StringDataPtr(cluster.DBClusterArn),
			"name":                             llx.StringDataPtr(cluster.DBClusterIdentifier),
			"clusterIdentifier":                llx.StringDataPtr(cluster.DBClusterIdentifier),
			"globalClusterIdentifier":          llx.StringDataPtr(cluster.GlobalClusterIdentifier),
			"engine":                           llx.StringDataPtr(cluster.Engine),
			"engineVersion":                    llx.StringDataPtr(cluster.EngineVersion),
			"region":                           llx.StringData(region),
			"automaticRestartTime":             llx.TimeDataPtr(cluster.AutomaticRestartTime),
			"availabilityZones":                llx.ArrayData(convert.SliceAnyToInterface(cluster.AvailabilityZones), types.String),
			"backupRetentionPeriod":            llx.IntDataPtr(cluster.BackupRetentionPeriod),
			"createdAt":                        llx.TimeDataPtr(cluster.ClusterCreateTime),
			"crossAccountClone":                llx.BoolDataPtr(cluster.CrossAccountClone),
			"clusterParameterGroup":            llx.StringDataPtr(cluster.DBClusterParameterGroup),
			"subnetGroup":                      llx.StringDataPtr(cluster.DBSubnetGroup),
			"clusterResourceId":                llx.StringDataPtr(cluster.DbClusterResourceId),
			"deletionProtection":               llx.BoolDataPtr(cluster.DeletionProtection),
			"earliestRestorableTime":           llx.TimeDataPtr(cluster.EarliestRestorableTime),
			"enabledCloudwatchLogsExports":     llx.ArrayData(convert.SliceAnyToInterface(cluster.EnabledCloudwatchLogsExports), types.String),
			"endpoint":                         llx.StringDataPtr(cluster.Endpoint),
			"readerEndpoint":                   llx.StringDataPtr(cluster.ReaderEndpoint),
			"iamDatabaseAuthenticationEnabled": llx.BoolDataPtr(cluster.IAMDatabaseAuthenticationEnabled),
			"latestRestorableTime":             llx.TimeDataPtr(cluster.LatestRestorableTime),
			"masterUsername":                   llx.StringDataPtr(cluster.MasterUsername),
			"multiAZ":                          llx.BoolDataPtr(cluster.MultiAZ),
			"port":                             llx.IntDataPtr(cluster.Port),
			"preferredBackupWindow":            llx.StringDataPtr(cluster.PreferredBackupWindow),
			"preferredMaintenanceWindow":       llx.StringDataPtr(cluster.PreferredMaintenanceWindow),
			"status":                           llx.StringDataPtr(cluster.Status),
			"storageEncrypted":                 llx.BoolDataPtr(cluster.StorageEncrypted),
			"storageType":                      llx.StringDataPtr(cluster.StorageType),
			"networkType":                      llx.StringDataPtr(cluster.NetworkType),
			"copyTagsToSnapshot":               llx.BoolDataPtr(cluster.CopyTagsToSnapshot),
			"serverlessV2MinCapacity":          llx.FloatDataPtr(serverlessMin),
			"serverlessV2MaxCapacity":          llx.FloatDataPtr(serverlessMax),
			"serverlessV2PlatformVersion":      llx.StringDataPtr(cluster.ServerlessV2PlatformVersion),
		})
	if err != nil {
		return nil, err
	}
	resource.(*mqlAwsNeptuneCluster).cacheKmsKeyId = convert.ToValue(cluster.KmsKeyId)
	for _, m := range cluster.DBClusterMembers {
		if id := convert.ToValue(m.DBInstanceIdentifier); id != "" {
			resource.(*mqlAwsNeptuneCluster).cacheMemberIdentifiers = append(resource.(*mqlAwsNeptuneCluster).cacheMemberIdentifiers, id)
		}
	}
	resource.(*mqlAwsNeptuneCluster).cacheReadReplicaIds = cluster.ReadReplicaIdentifiers
	sgsArn := []string{}
	for _, sg := range cluster.VpcSecurityGroups {
		if sg.VpcSecurityGroupId != nil {
			sgsArn = append(sgsArn, NewSecurityGroupArn(region, accountID, *sg.VpcSecurityGroupId))
		}
	}
	roleArns := []string{}
	for _, r := range cluster.AssociatedRoles {
		if r.RoleArn != nil {
			roleArns = append(roleArns, *r.RoleArn)
		}
	}
	mqlCluster := resource.(*mqlAwsNeptuneCluster)
	mqlCluster.setSecurityGroupArns(sgsArn)
	mqlCluster.cacheRoleArns = roleArns
	return mqlCluster, nil
}

func (a *mqlAwsNeptuneCluster) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Neptune(a.Region.Data)
	ctx := context.Background()
	arnVal := a.Arn.Data
	resp, err := svc.ListTagsForResource(ctx, &neptune.ListTagsForResourceInput{ResourceName: &arnVal})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return markTagsUnreadable(&a.Tags)
		}
		return nil, err
	}
	tags := map[string]any{}
	for _, t := range resp.TagList {
		if t.Key != nil && t.Value != nil {
			tags[*t.Key] = *t.Value
		}
	}
	return tags, nil
}

func (a *mqlAwsNeptuneCluster) iamRoles() ([]any, error) {
	res := []any{}
	for _, roleArn := range a.cacheRoleArns {
		ref, err := NewResource(a.MqlRuntime, ResourceAwsIamRole,
			map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, ref)
	}
	return res, nil
}

func (a *mqlAwsNeptuneCluster) securityGroups() ([]any, error) {
	return a.newSecurityGroupResources(a.MqlRuntime)
}

func initAwsNeptuneCluster(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformNeptuneCluster); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}

	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch neptune cluster")
	}

	obj, err := CreateResource(runtime, "aws.neptune", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	n := obj.(*mqlAwsNeptune)

	rawResources := n.GetClusters()
	if rawResources.Error != nil {
		return nil, nil, rawResources.Error
	}

	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("arn must be a string")
	}
	for _, rawResource := range rawResources.Data {
		cluster := rawResource.(*mqlAwsNeptuneCluster)
		if cluster.Arn.Data == arnVal {
			return args, cluster, nil
		}
	}
	return nil, nil, errors.New("neptune cluster does not exist")
}

func (a *mqlAwsNeptune) instances() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getDbInstances(conn), 5)
	poolOfJobs.Run()

	// check for errors
	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	// get all the results
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}

	return res, nil
}

func (a *mqlAwsNeptune) getDbInstances(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("neptune>getDbInstances>calling aws with region %s", region)

			svc := conn.Neptune(region)
			ctx := context.Background()
			res := []any{}

			params := &neptune.DescribeDBInstancesInput{
				Filters: []neptune_types.Filter{
					{
						// we need to filter by engine since the neptune client also returns rds instances - rofl
						Name:   aws.String("engine"),
						Values: []string{"neptune"},
					},
				},
			}
			paginator := neptune.NewDescribeDBInstancesPaginator(svc, params)
			for paginator.HasMorePages() {
				cluster, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					return nil, err
				}
				for _, instance := range cluster.DBInstances {
					mqlNeptuneInstance, err := newMqlAwsNeptuneInstance(a.MqlRuntime, region, instance)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlNeptuneInstance)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func newMqlAwsNeptuneInstance(runtime *plugin.Runtime, region string, instance neptune_types.DBInstance) (*mqlAwsNeptuneInstance, error) {
	endpoint, _ := convert.JsonToDict(instance.Endpoint)
	mqlEndpoint := llx.NilData
	if instance.Endpoint != nil {
		endpointRes, err := CreateResource(runtime, "aws.neptune.endpoint", map[string]*llx.RawData{
			"__id":         llx.StringData(convert.ToValue(instance.DBInstanceArn) + "/endpoint"),
			"address":      llx.StringData(convert.ToValue(instance.Endpoint.Address)),
			"port":         llx.IntData(int64(convert.ToValue(instance.Endpoint.Port))),
			"hostedZoneId": llx.StringData(convert.ToValue(instance.Endpoint.HostedZoneId)),
		})
		if err != nil {
			return nil, err
		}
		mqlEndpoint = llx.ResourceData(endpointRes, "aws.neptune.endpoint")
	}

	resource, err := CreateResource(runtime, "aws.neptune.instance",
		map[string]*llx.RawData{
			"__id":                             llx.StringDataPtr(instance.DBInstanceArn),
			"arn":                              llx.StringDataPtr(instance.DBInstanceArn),
			"name":                             llx.StringDataPtr(instance.DBInstanceIdentifier),
			"clusterIdentifier":                llx.StringDataPtr(instance.DBClusterIdentifier),
			"engine":                           llx.StringDataPtr(instance.Engine),
			"engineVersion":                    llx.StringDataPtr(instance.EngineVersion),
			"region":                           llx.StringData(region),
			"autoMinorVersionUpgrade":          llx.BoolDataPtr(instance.AutoMinorVersionUpgrade),
			"availabilityZone":                 llx.StringDataPtr(instance.AvailabilityZone),
			"backupRetentionPeriod":            llx.IntDataPtr(instance.BackupRetentionPeriod),
			"createdAt":                        llx.TimeDataPtr(instance.InstanceCreateTime),
			"instanceClass":                    llx.StringDataPtr(instance.DBInstanceClass),
			"deletionProtection":               llx.BoolDataPtr(instance.DeletionProtection),
			"monitoringInterval":               llx.IntDataPtr(instance.MonitoringInterval),
			"latestRestorableTime":             llx.TimeDataPtr(instance.LatestRestorableTime),
			"enabledCloudwatchLogsExports":     llx.ArrayData(convert.SliceAnyToInterface(instance.EnabledCloudwatchLogsExports), types.String),
			"enhancedMonitoringResourceArn":    llx.StringDataPtr(instance.EnhancedMonitoringResourceArn),
			"endpoint":                         llx.DictData(endpoint),
			"connectionEndpoint":               mqlEndpoint,
			"iamDatabaseAuthenticationEnabled": llx.BoolDataPtr(instance.IAMDatabaseAuthenticationEnabled),
			"masterUsername":                   llx.StringDataPtr(instance.MasterUsername),
			"multiAZ":                          llx.BoolDataPtr(instance.MultiAZ),
			"port":                             llx.IntDataPtr(neptuneInstancePort(instance)),
			"preferredBackupWindow":            llx.StringDataPtr(instance.PreferredBackupWindow),
			"preferredMaintenanceWindow":       llx.StringDataPtr(instance.PreferredMaintenanceWindow),
			"promotionTier":                    llx.IntDataPtr(instance.PromotionTier),
			"status":                           llx.StringDataPtr(instance.DBInstanceStatus),
			"storageType":                      llx.StringDataPtr(instance.StorageType),
			"storageEncrypted":                 llx.BoolDataPtr(instance.StorageEncrypted),
			"tdeCredentialArn":                 llx.StringDataPtr(instance.TdeCredentialArn),
			"publiclyAccessible":               llx.BoolDataPtr(instance.PubliclyAccessible),
			"certificateAuthority":             llx.StringDataPtr(instance.CACertificateIdentifier),
			"networkType":                      llx.StringDataPtr(instance.NetworkType),
		})
	if err != nil {
		return nil, err
	}
	resource.(*mqlAwsNeptuneInstance).cacheKmsKeyId = convert.ToValue(instance.KmsKeyId)
	resource.(*mqlAwsNeptuneInstance).cacheMonitoringRoleArn = convert.ToValue(instance.MonitoringRoleArn)
	return resource.(*mqlAwsNeptuneInstance), nil
}

func (a *mqlAwsNeptuneCluster) kmsKey() (*mqlAwsKmsKey, error) {
	if a.cacheKmsKeyId == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey,
		map[string]*llx.RawData{
			"arn": llx.StringData(a.cacheKmsKeyId),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsNeptuneInstance) kmsKey() (*mqlAwsKmsKey, error) {
	if a.cacheKmsKeyId == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey,
		map[string]*llx.RawData{
			"arn": llx.StringData(a.cacheKmsKeyId),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsNeptuneInstance) monitoringRole() (*mqlAwsIamRole, error) {
	arnVal := a.cacheMonitoringRoleArn
	if arnVal == "" {
		a.MonitoringRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringData(arnVal)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsNeptuneSnapshot) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsNeptuneCluster) snapshots() ([]any, error) {
	clusterIdentifier := a.ClusterIdentifier.Data
	region := a.Region.Data
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Neptune(region)
	ctx := context.Background()
	res := []any{}

	paginator := neptune.NewDescribeDBClusterSnapshotsPaginator(svc, &neptune.DescribeDBClusterSnapshotsInput{
		DBClusterIdentifier: &clusterIdentifier,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, snapshot := range page.DBClusterSnapshots {
			mqlSnapshot, err := newMqlAwsNeptuneSnapshot(a.MqlRuntime, region, snapshot)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlSnapshot)
		}
	}
	return res, nil
}

func (a *mqlAwsNeptune) snapshots() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "neptune", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := neptune.NewDescribeDBClusterSnapshotsPaginator(conn.Neptune(region), &neptune.DescribeDBClusterSnapshotsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, snapshot := range page.DBClusterSnapshots {
				// The Neptune client shares the RDS API, which returns the
				// cluster snapshots of every engine.
				if aws.ToString(snapshot.Engine) != "neptune" {
					continue
				}
				mqlSnapshot, err := newMqlAwsNeptuneSnapshot(a.MqlRuntime, region, snapshot)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlSnapshot)
			}
		}
		return res, nil
	})
}

// neptuneSnapshotSharedWith returns the accounts that the "restore" attribute
// of a snapshot names. The value "all" stands for every AWS account.
func neptuneSnapshotSharedWith(attrs []neptune_types.DBClusterSnapshotAttribute) []any {
	for _, attr := range attrs {
		if aws.ToString(attr.AttributeName) == "restore" {
			return stringsToAnyArray(attr.AttributeValues)
		}
	}
	return []any{}
}

func (a *mqlAwsNeptuneSnapshot) sharedWith() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.Neptune(a.Region.Data).DescribeDBClusterSnapshotAttributes(context.Background(), &neptune.DescribeDBClusterSnapshotAttributesInput{
		DBClusterSnapshotIdentifier: aws.String(a.Id.Data),
	})
	if err != nil {
		return readError(err, "rds:DescribeDBClusterSnapshotAttributes", &a.SharedWith)
	}
	if resp.DBClusterSnapshotAttributesResult == nil {
		return []any{}, nil
	}
	return neptuneSnapshotSharedWith(resp.DBClusterSnapshotAttributesResult.DBClusterSnapshotAttributes), nil
}

func (a *mqlAwsNeptuneSnapshot) isPublic() (bool, error) {
	shared := a.GetSharedWith()
	if shared.Error != nil {
		return false, shared.Error
	}
	if shared.State&plugin.StateIsNull != 0 {
		a.IsPublic.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return slices.Contains(shared.Data, any("all")), nil
}

func newMqlAwsNeptuneSnapshot(runtime *plugin.Runtime, region string, snapshot neptune_types.DBClusterSnapshot) (*mqlAwsNeptuneSnapshot, error) {
	resource, err := CreateResource(runtime, ResourceAwsNeptuneSnapshot,
		map[string]*llx.RawData{
			"__id":              llx.StringDataPtr(snapshot.DBClusterSnapshotArn),
			"arn":               llx.StringDataPtr(snapshot.DBClusterSnapshotArn),
			"id":                llx.StringDataPtr(snapshot.DBClusterSnapshotIdentifier),
			"clusterIdentifier": llx.StringDataPtr(snapshot.DBClusterIdentifier),
			"engine":            llx.StringDataPtr(snapshot.Engine),
			"engineVersion":     llx.StringDataPtr(snapshot.EngineVersion),
			"status":            llx.StringDataPtr(snapshot.Status),
			"snapshotType":      llx.StringDataPtr(snapshot.SnapshotType),
			"sourceSnapshot":    llx.StringDataPtr(snapshot.SourceDBClusterSnapshotArn),
			"port":              llx.IntDataPtr(snapshot.Port),
			"allocatedStorage":  llx.IntDataPtr(snapshot.AllocatedStorage),
			"storageEncrypted":  llx.BoolDataPtr(snapshot.StorageEncrypted),
			"storageType":       llx.StringDataPtr(snapshot.StorageType),
			"availabilityZones": llx.ArrayData(convert.SliceAnyToInterface(snapshot.AvailabilityZones), types.String),
			"createdAt":         llx.TimeDataPtr(snapshot.SnapshotCreateTime),
			"clusterCreatedAt":  llx.TimeDataPtr(snapshot.ClusterCreateTime),
			"region":            llx.StringData(region),
		})
	if err != nil {
		return nil, err
	}
	mqlSnapshot := resource.(*mqlAwsNeptuneSnapshot)
	mqlSnapshot.cacheKmsKeyId = snapshot.KmsKeyId
	return mqlSnapshot, nil
}

type mqlAwsNeptuneSnapshotInternal struct {
	lazyTags
	cacheKmsKeyId *string
}

func (a *mqlAwsNeptuneSnapshot) kmsKey() (*mqlAwsKmsKey, error) {
	if a.cacheKmsKeyId == nil || *a.cacheKmsKeyId == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey,
		map[string]*llx.RawData{
			"arn": llx.StringDataPtr(a.cacheKmsKeyId),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsNeptuneInstance) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Neptune(a.Region.Data)
		arn := a.Arn.Data
		resp, err := svc.ListTagsForResource(context.Background(), &neptune.ListTagsForResourceInput{ResourceName: &arn})
		if err != nil {
			if Is400AccessDeniedError(err) {
				if plugin.StructuredErrors() {
					return nil, llx.Forbidden(err, llx.WithPermissions("rds:ListTagsForResource"))
				}
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		return tagsToMap(resp.TagList, func(t neptune_types.Tag) *string { return t.Key }, func(t neptune_types.Tag) *string { return t.Value }), nil
	})
}

func (a *mqlAwsNeptuneSnapshot) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Neptune(a.Region.Data)
		arn := a.Arn.Data
		resp, err := svc.ListTagsForResource(context.Background(), &neptune.ListTagsForResourceInput{ResourceName: &arn})
		if err != nil {
			if Is400AccessDeniedError(err) {
				if plugin.StructuredErrors() {
					return nil, llx.Forbidden(err, llx.WithPermissions("rds:ListTagsForResource"))
				}
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		return tagsToMap(resp.TagList, func(t neptune_types.Tag) *string { return t.Key }, func(t neptune_types.Tag) *string { return t.Value }), nil
	})
}

// neptuneClusterRefMatches reports whether a reference to a Neptune cluster,
// given either as a cluster ARN or as a bare cluster identifier, names the
// cluster with this ARN and identifier. A bare identifier is unique only
// within a region, so it matches only a cluster in the referring region.
func neptuneClusterRefMatches(ref, clusterArn, identifier string, sameRegion bool) bool {
	if ref == "" {
		return false
	}
	return ref == clusterArn || (sameRegion && ref == identifier)
}

func (a *mqlAwsNeptuneCluster) members() ([]any, error) {
	res := []any{}
	if len(a.cacheMemberIdentifiers) == 0 {
		return res, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	instances := obj.(*mqlAwsNeptune).GetInstances()
	if instances.Error != nil {
		return nil, instances.Error
	}
	byName := map[string]*mqlAwsNeptuneInstance{}
	for _, raw := range instances.Data {
		inst, ok := raw.(*mqlAwsNeptuneInstance)
		if ok && inst.Region.Data == a.Region.Data {
			byName[inst.Name.Data] = inst
		}
	}
	for _, id := range a.cacheMemberIdentifiers {
		if inst, ok := byName[id]; ok {
			res = append(res, inst)
		}
	}
	return res, nil
}

func (a *mqlAwsNeptuneCluster) readReplicas() ([]any, error) {
	res := []any{}
	if len(a.cacheReadReplicaIds) == 0 {
		return res, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsNeptune).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, ref := range a.cacheReadReplicaIds {
		for _, raw := range clusters.Data {
			c, ok := raw.(*mqlAwsNeptuneCluster)
			if !ok {
				continue
			}
			if neptuneClusterRefMatches(ref, c.Arn.Data, c.ClusterIdentifier.Data, c.Region.Data == a.Region.Data) {
				res = append(res, c)
				break
			}
		}
	}
	return res, nil
}

func (a *mqlAwsNeptuneInstance) cluster() (*mqlAwsNeptuneCluster, error) {
	id := a.ClusterIdentifier.Data
	if id == "" {
		a.Cluster.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsNeptune).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, raw := range clusters.Data {
		c, ok := raw.(*mqlAwsNeptuneCluster)
		if ok && c.ClusterIdentifier.Data == id && c.Region.Data == a.Region.Data {
			return c, nil
		}
	}
	a.Cluster.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

type mqlAwsNeptuneInternal struct {
	// subnetGroups holds one neptuneSubnetGroup per region and group name.
	subnetGroups sync.Map
}

type neptuneSubnetGroup struct {
	once      sync.Once
	subnetIds []string
	err       error
}

// subnetIdsOf reads the subnets of a subnet group once for all of its clusters.
func (a *mqlAwsNeptune) subnetIdsOf(region, name string) ([]string, error) {
	entry, _ := a.subnetGroups.LoadOrStore(region+"/"+name, &neptuneSubnetGroup{})
	group := entry.(*neptuneSubnetGroup)
	group.once.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		resp, err := conn.Neptune(region).DescribeDBSubnetGroups(context.Background(), &neptune.DescribeDBSubnetGroupsInput{
			DBSubnetGroupName: &name,
		})
		if err != nil {
			group.err = err
			return
		}
		for _, g := range resp.DBSubnetGroups {
			for _, subnet := range g.Subnets {
				if id := convert.ToValue(subnet.SubnetIdentifier); id != "" {
					group.subnetIds = append(group.subnetIds, id)
				}
			}
		}
	})
	return group.subnetIds, group.err
}

func (a *mqlAwsNeptuneCluster) subnets() ([]any, error) {
	if a.SubnetGroup.Data == "" {
		a.Subnets.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	ids, err := root.(*mqlAwsNeptune).subnetIdsOf(a.Region.Data, a.SubnetGroup.Data)
	if err != nil {
		return readError(err, "rds:DescribeDBSubnetGroups", &a.Subnets)
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		subnet, err := NewResource(a.MqlRuntime, ResourceAwsVpcSubnet, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(subnetArnPattern, a.Region.Data, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, subnet)
	}
	return res, nil
}

// neptuneInstancePort returns the port the instance listens on. Neptune reports
// DbInstancePort as 0 and the real port only on the endpoint.
func neptuneInstancePort(instance neptune_types.DBInstance) *int32 {
	if instance.Endpoint != nil && instance.Endpoint.Port != nil {
		return instance.Endpoint.Port
	}
	if instance.DbInstancePort != nil && *instance.DbInstancePort != 0 {
		return instance.DbInstancePort
	}
	return nil
}
