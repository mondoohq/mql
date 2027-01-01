// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dsql"
	dsqltypes "github.com/aws/aws-sdk-go-v2/service/dsql/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsDsql) id() (string, error) {
	return "aws.dsql", nil
}

func (a *mqlAwsDsql) clusters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getClusters(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsDsql) getClusters(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("dsql>getClusters>calling aws with region %s", region)

			svc := conn.Dsql(region)
			ctx := context.Background()
			res := []any{}

			paginator := dsql.NewListClustersPaginator(svc, &dsql.ListClustersInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Debug().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("dsql service not available in region")
						return res, nil
					}
					return nil, err
				}
				for _, cluster := range page.Clusters {
					mqlCluster, err := CreateResource(a.MqlRuntime, "aws.dsql.cluster",
						map[string]*llx.RawData{
							"__id":       llx.StringDataPtr(cluster.Arn),
							"arn":        llx.StringDataPtr(cluster.Arn),
							"identifier": llx.StringDataPtr(cluster.Identifier),
							"region":     llx.StringData(region),
						})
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

type mqlAwsDsqlClusterInternal struct {
	detailOnce sync.Once
	detailErr  error
	detail     *dsql.GetClusterOutput
}

func (a *mqlAwsDsqlCluster) fetchDetail() (*dsql.GetClusterOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Dsql(a.Region.Data)
		ctx := context.Background()
		identifier := a.Identifier.Data
		a.detail, a.detailErr = svc.GetCluster(ctx, &dsql.GetClusterInput{
			Identifier: &identifier,
		})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsDsqlCluster) status() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(detail.Status), nil
}

func (a *mqlAwsDsqlCluster) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return detail.CreationTime, nil
}

func (a *mqlAwsDsqlCluster) deletionProtectionEnabled() (bool, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return convert.ToValue(detail.DeletionProtectionEnabled), nil
}

func (a *mqlAwsDsqlCluster) endpoint() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(detail.Endpoint), nil
}

func (a *mqlAwsDsqlCluster) encryptionStatus() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail.EncryptionDetails == nil {
		return "", nil
	}
	return string(detail.EncryptionDetails.EncryptionStatus), nil
}

func (a *mqlAwsDsqlCluster) encryptionType() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail.EncryptionDetails == nil {
		return "", nil
	}
	return string(detail.EncryptionDetails.EncryptionType), nil
}

func (a *mqlAwsDsqlCluster) kmsKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.EncryptionDetails == nil || detail.EncryptionDetails.KmsKeyArn == nil || *detail.EncryptionDetails.KmsKeyArn == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey,
		map[string]*llx.RawData{
			"arn": llx.StringDataPtr(detail.EncryptionDetails.KmsKeyArn),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsDsqlCluster) multiRegionPeers() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.MultiRegionProperties == nil {
		return []any{}, nil
	}
	return convert.SliceAnyToInterface(detail.MultiRegionProperties.Clusters), nil
}

func (a *mqlAwsDsqlCluster) witnessRegion() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail.MultiRegionProperties == nil {
		return "", nil
	}
	return convert.ToValue(detail.MultiRegionProperties.WitnessRegion), nil
}

func (a *mqlAwsDsqlCluster) deletedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.DeletionTime == nil {
		a.DeletedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.DeletionTime, nil
}

func (a *mqlAwsDsqlCluster) scheduledDeletionAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.Ephemeral == nil || detail.Ephemeral.ClusterWillBeDeletedAt == nil {
		a.ScheduledDeletionAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.Ephemeral.ClusterWillBeDeletedAt, nil
}

func (a *mqlAwsDsqlCluster) earlyAccessFeatures() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(detail.EarlyAccess), nil
}

func (a *mqlAwsDsqlCluster) versions() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(detail.Versions))
	for _, v := range detail.Versions {
		r, err := CreateResource(a.MqlRuntime, "aws.dsql.cluster.version", dsqlVersionArgs(a.Arn.Data, v))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func dsqlVersionArgs(clusterArn string, v dsqltypes.VersionEntryResponse) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData(clusterArn + "/version/" + convert.ToValue(v.Version)),
		"version":      llx.StringDataPtr(v.Version),
		"action":       llx.StringData(string(v.Action)),
		"status":       llx.StringData(string(v.Status)),
		"statusReason": llx.StringDataPtr(v.StatusReason),
	}
}

func (a *mqlAwsDsqlCluster) statusReason() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	reason := dsqlClusterStatusReason(detail.StatusReason)
	if reason == "" {
		a.StatusReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return reason, nil
}

// dsqlClusterStatusReason returns the reason code of a cluster status, empty
// when none is reported.
func dsqlClusterStatusReason(r *dsqltypes.ClusterStatusReason) string {
	if r == nil {
		return ""
	}
	return string(r.Error)
}

func (a *mqlAwsDsqlCluster) recoveryPeriodInDays() (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail.RecoveryDetails == nil || detail.RecoveryDetails.RecoveryPeriodInDays == nil {
		a.RecoveryPeriodInDays.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*detail.RecoveryDetails.RecoveryPeriodInDays), nil
}

func (a *mqlAwsDsqlCluster) earliestRecoverableTime() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.RecoveryDetails == nil || detail.RecoveryDetails.EarliestRecoverableTime == nil {
		a.EarliestRecoverableTime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.RecoveryDetails.EarliestRecoverableTime, nil
}

// dsqlSourceClusterArn returns the ARN of the cluster a cluster was restored
// from, empty when it was created empty.
func dsqlSourceClusterArn(src dsqltypes.ClusterSourceDetails) string {
	pit, ok := src.(*dsqltypes.ClusterSourceDetailsMemberPointInTime)
	if !ok || pit == nil {
		return ""
	}
	return convert.ToValue(pit.Value.SourceClusterArn)
}

func (a *mqlAwsDsqlCluster) sourceCluster() (*mqlAwsDsqlCluster, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	sourceArn := dsqlSourceClusterArn(detail.Source)
	if sourceArn == "" {
		a.SourceCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsDsql, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsDsql).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, raw := range clusters.Data {
		if c, ok := raw.(*mqlAwsDsqlCluster); ok && c.Arn.Data == sourceArn {
			return c, nil
		}
	}
	a.SourceCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsDsqlCluster) tags() (map[string]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	tags := make(map[string]any, len(detail.Tags))
	for k, v := range detail.Tags {
		tags[k] = v
	}
	return tags, nil
}

func (a *mqlAwsDsqlCluster) streams() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Dsql(a.Region.Data)
	ctx := context.Background()
	res := []any{}

	clusterIdentifier := a.Identifier.Data
	paginator := dsql.NewListStreamsPaginator(svc, &dsql.ListStreamsInput{
		ClusterIdentifier: &clusterIdentifier,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return res, nil
			}
			return nil, err
		}
		for _, stream := range page.Streams {
			mqlStream, err := CreateResource(a.MqlRuntime, "aws.dsql.cluster.stream",
				map[string]*llx.RawData{
					"__id":              llx.StringDataPtr(stream.Arn),
					"arn":               llx.StringDataPtr(stream.Arn),
					"streamIdentifier":  llx.StringDataPtr(stream.StreamIdentifier),
					"clusterIdentifier": llx.StringDataPtr(stream.ClusterIdentifier),
					"region":            llx.StringData(a.Region.Data),
					"status":            llx.StringData(string(stream.Status)),
					"createdAt":         llx.TimeDataPtr(stream.CreationTime),
				})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlStream)
		}
	}
	return res, nil
}

func (a *mqlAwsDsqlClusterStream) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsDsqlClusterStreamInternal struct {
	detailOnce sync.Once
	detailErr  error
	detail     *dsql.GetStreamOutput
}

func (a *mqlAwsDsqlClusterStream) fetchDetail() (*dsql.GetStreamOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Dsql(a.Region.Data)
		ctx := context.Background()
		clusterIdentifier := a.ClusterIdentifier.Data
		streamIdentifier := a.StreamIdentifier.Data
		a.detail, a.detailErr = svc.GetStream(ctx, &dsql.GetStreamInput{
			ClusterIdentifier: &clusterIdentifier,
			StreamIdentifier:  &streamIdentifier,
		})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsDsqlClusterStream) format() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(detail.Format), nil
}

func (a *mqlAwsDsqlClusterStream) ordering() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(detail.Ordering), nil
}

func (a *mqlAwsDsqlClusterStream) kinesisStream() (*mqlAwsKinesisStream, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	kinesis, ok := detail.TargetDefinition.(*dsqltypes.TargetDefinitionMemberKinesis)
	if !ok || kinesis.Value.StreamArn == nil || *kinesis.Value.StreamArn == "" {
		a.KinesisStream.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kinesis.stream",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(kinesis.Value.StreamArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKinesisStream), nil
}

func (a *mqlAwsDsqlClusterStream) kinesisRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	kinesis, ok := detail.TargetDefinition.(*dsqltypes.TargetDefinitionMemberKinesis)
	if !ok || kinesis.Value.RoleArn == nil || *kinesis.Value.RoleArn == "" {
		a.KinesisRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(kinesis.Value.RoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsDsqlClusterStream) tags() (map[string]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	tags := make(map[string]any, len(detail.Tags))
	for k, v := range detail.Tags {
		tags[k] = v
	}
	return tags, nil
}
