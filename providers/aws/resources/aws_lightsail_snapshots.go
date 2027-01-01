// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/lightsail"
	lightsail_types "github.com/aws/aws-sdk-go-v2/service/lightsail/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// lightsailRegional collects one Lightsail listing across the regions in scope.
// fetch returns one page and the token of the next.
func lightsailRegional(runtime *plugin.Runtime, what string, fetch func(ctx context.Context, region string, token *string) ([]any, *string, error)) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		tasks = append(tasks, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res := []any{}
			var token *string
			for {
				items, next, err := fetch(context.Background(), region, token)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Lightsail " + what)
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						return res, nil
					}
					return nil, err
				}
				res = append(res, items...)
				if convert.ToValue(next) == "" {
					return jobpool.JobResult(res), nil
				}
				token = next
			}
		}))
	}
	pool := jobpool.CreatePool(tasks, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for _, job := range pool.Jobs {
		if job.Result != nil {
			res = append(res, job.Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsLightsail) diskSnapshots() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lightsailRegional(a.MqlRuntime, "disk snapshots", func(ctx context.Context, region string, token *string) ([]any, *string, error) {
		page, err := conn.Lightsail(region).GetDiskSnapshots(ctx, &lightsail.GetDiskSnapshotsInput{PageToken: token})
		if err != nil {
			return nil, nil, err
		}
		res := make([]any, 0, len(page.DiskSnapshots))
		for _, s := range page.DiskSnapshots {
			r, err := CreateResource(a.MqlRuntime, "aws.lightsail.diskSnapshot", lightsailDiskSnapshotArgs(region, s))
			if err != nil {
				return nil, nil, err
			}
			res = append(res, r)
		}
		return res, page.NextPageToken, nil
	})
}

func (a *mqlAwsLightsail) instanceSnapshots() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lightsailRegional(a.MqlRuntime, "instance snapshots", func(ctx context.Context, region string, token *string) ([]any, *string, error) {
		page, err := conn.Lightsail(region).GetInstanceSnapshots(ctx, &lightsail.GetInstanceSnapshotsInput{PageToken: token})
		if err != nil {
			return nil, nil, err
		}
		res := make([]any, 0, len(page.InstanceSnapshots))
		for _, s := range page.InstanceSnapshots {
			r, err := CreateResource(a.MqlRuntime, "aws.lightsail.instanceSnapshot", lightsailInstanceSnapshotArgs(region, s))
			if err != nil {
				return nil, nil, err
			}
			res = append(res, r)
		}
		return res, page.NextPageToken, nil
	})
}

func lightsailDiskSnapshotArgs(region string, s lightsail_types.DiskSnapshot) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringDataPtr(s.Arn),
		"name":               llx.StringDataPtr(s.Name),
		"arn":                llx.StringDataPtr(s.Arn),
		"region":             llx.StringData(region),
		"state":              llx.StringData(string(s.State)),
		"sizeInGb":           llx.IntDataPtr(s.SizeInGb),
		"fullSizeBytes":      llx.IntDataPtr(s.FullSnapshotSizeInBytes),
		"fromAutoSnapshot":   llx.BoolDataPtr(s.IsFromAutoSnapshot),
		"sourceDiskName":     llx.StringDataPtr(s.FromDiskName),
		"sourceInstanceName": llx.StringDataPtr(s.FromInstanceName),
		"createdAt":          llx.TimeDataPtr(s.CreatedAt),
		"tags":               llx.MapData(lightsailTagsToMap(s.Tags), types.String),
	}
}

func lightsailInstanceSnapshotArgs(region string, s lightsail_types.InstanceSnapshot) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringDataPtr(s.Arn),
		"name":               llx.StringDataPtr(s.Name),
		"arn":                llx.StringDataPtr(s.Arn),
		"region":             llx.StringData(region),
		"state":              llx.StringData(string(s.State)),
		"sizeInGb":           llx.IntDataPtr(s.SizeInGb),
		"fullSizeBytes":      llx.IntDataPtr(s.FullSnapshotSizeInBytes),
		"fromAutoSnapshot":   llx.BoolDataPtr(s.IsFromAutoSnapshot),
		"blueprintId":        llx.StringDataPtr(s.FromBlueprintId),
		"sourceInstanceName": llx.StringDataPtr(s.FromInstanceName),
		"createdAt":          llx.TimeDataPtr(s.CreatedAt),
		"tags":               llx.MapData(lightsailTagsToMap(s.Tags), types.String),
	}
}

func (a *mqlAwsLightsailDiskSnapshot) sourceDisk() (*mqlAwsLightsailDisk, error) {
	if a.SourceDiskName.Data != "" {
		root, err := NewResource(a.MqlRuntime, "aws.lightsail", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		disks := root.(*mqlAwsLightsail).GetDisks()
		if disks.Error != nil {
			return nil, disks.Error
		}
		for _, raw := range disks.Data {
			if d, ok := raw.(*mqlAwsLightsailDisk); ok && d.Region.Data == a.Region.Data && d.Name.Data == a.SourceDiskName.Data {
				return d, nil
			}
		}
	}
	a.SourceDisk.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsLightsailDiskSnapshot) sourceInstance() (*mqlAwsLightsailInstance, error) {
	return lightsailInstanceByName(a.MqlRuntime, a.Region.Data, a.SourceInstanceName.Data, &a.SourceInstance)
}

func (a *mqlAwsLightsailInstanceSnapshot) sourceInstance() (*mqlAwsLightsailInstance, error) {
	return lightsailInstanceByName(a.MqlRuntime, a.Region.Data, a.SourceInstanceName.Data, &a.SourceInstance)
}

type mqlAwsLightsailStaticIpInternal struct {
	cacheInstanceName string
}

func (a *mqlAwsLightsail) staticIps() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "lightsail", "lightsail:GetStaticIps", &a.StaticIps, func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		var token *string
		for {
			page, err := conn.Lightsail(region).GetStaticIps(ctx, &lightsail.GetStaticIpsInput{PageToken: token})
			if err != nil {
				return nil, err
			}
			for _, ip := range page.StaticIps {
				mqlIp, err := CreateResource(a.MqlRuntime, ResourceAwsLightsailStaticIp, map[string]*llx.RawData{
					"__id":       llx.StringDataPtr(ip.Arn),
					"name":       llx.StringDataPtr(ip.Name),
					"arn":        llx.StringDataPtr(ip.Arn),
					"region":     llx.StringData(region),
					"ipAddress":  llx.StringDataPtr(ip.IpAddress),
					"isAttached": llx.BoolDataPtr(ip.IsAttached),
					"createdAt":  llx.TimeDataPtr(ip.CreatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlIp.(*mqlAwsLightsailStaticIp).cacheInstanceName = convert.ToValue(ip.AttachedTo)
				res = append(res, mqlIp)
			}
			if convert.ToValue(page.NextPageToken) == "" {
				return res, nil
			}
			token = page.NextPageToken
		}
	})
}

func (a *mqlAwsLightsailStaticIp) attachedTo() (*mqlAwsLightsailInstance, error) {
	return lightsailInstanceByName(a.MqlRuntime, a.Region.Data, a.cacheInstanceName, &a.AttachedTo)
}
