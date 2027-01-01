// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/directoryservice"
	dstypes "github.com/aws/aws-sdk-go-v2/service/directoryservice/types"
	"github.com/aws/smithy-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsDirectoryservice) id() (string, error) {
	return "aws.directoryservice", nil
}

func (a *mqlAwsDirectoryservice) directories() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getDirectories(conn), 5)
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

// initAwsDirectoryserviceDirectory resolves a single Directory Service
// directory. When invoked for a discovered asset
// (aws-directoryservice-directory platform), no args are passed, so the
// directory id is derived from the synthetic directory ARN carried by the
// connection's asset identifier and used to select the matching directory
// from the parent collection.
func initAwsDirectoryserviceDirectory(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformDirectoryserviceDirectory); assetArn != "" {
			if parsed, err := arn.Parse(assetArn); err == nil {
				args["directoryId"] = llx.StringData(strings.TrimPrefix(parsed.Resource, "directory/"))
			}
		}
	}
	if args["directoryId"] == nil {
		return args, nil, fmt.Errorf("directoryId required to fetch directory service directory")
	}

	obj, err := CreateResource(runtime, "aws.directoryservice", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	dirs := obj.(*mqlAwsDirectoryservice).GetDirectories()
	if dirs.Error != nil {
		return nil, nil, dirs.Error
	}

	wantId := args["directoryId"].Value.(string)
	for _, r := range dirs.Data {
		d := r.(*mqlAwsDirectoryserviceDirectory)
		if d.DirectoryId.Data == wantId {
			return args, d, nil
		}
	}
	// Returning (args, nil, nil) here would let the runtime create a resource
	// whose fields are all unset, which surfaces as malformed nil data when
	// those fields are queried.
	return nil, nil, fmt.Errorf("aws.directoryservice.directory with id %q not found", wantId)
}

func (a *mqlAwsDirectoryservice) getDirectories(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("directoryservice>getDirectories>calling aws with region %s", region)
			svc := conn.DirectoryService(region)
			ctx := context.Background()
			res := []any{}

			paginator := directoryservice.NewDescribeDirectoriesPaginator(svc, &directoryservice.DescribeDirectoriesInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) || IsServiceNotAvailableInRegionError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Directory Service API")
						return res, nil
					}
					return nil, err
				}

				for _, dir := range page.DirectoryDescriptions {
					mqlDir, err := newMqlAwsDirectoryserviceDirectory(a.MqlRuntime, region, dir)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlDir)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func newMqlAwsDirectoryserviceDirectory(runtime *plugin.Runtime, region string, dir dstypes.DirectoryDescription) (*mqlAwsDirectoryserviceDirectory, error) {
	ownerDesc, err := convert.JsonToDict(dir.OwnerDirectoryDescription)
	if err != nil {
		return nil, err
	}

	dirId := aws.ToString(dir.DirectoryId)

	resource, err := CreateResource(runtime, "aws.directoryservice.directory",
		map[string]*llx.RawData{
			"__id":                             llx.StringData("aws.directoryservice.directory/" + region + "/" + dirId),
			"directoryId":                      llx.StringData(dirId),
			"name":                             llx.StringDataPtr(dir.Name),
			"shortName":                        llx.StringDataPtr(dir.ShortName),
			"description":                      llx.StringDataPtr(dir.Description),
			"type":                             llx.StringData(string(dir.Type)),
			"edition":                          llx.StringData(string(dir.Edition)),
			"size":                             llx.StringData(string(dir.Size)),
			"alias":                            llx.StringDataPtr(dir.Alias),
			"accessUrl":                        llx.StringDataPtr(dir.AccessUrl),
			"stage":                            llx.StringData(string(dir.Stage)),
			"stageReason":                      llx.StringDataPtr(dir.StageReason),
			"stageLastUpdatedDateTime":         llx.TimeDataPtr(dir.StageLastUpdatedDateTime),
			"launchTime":                       llx.TimeDataPtr(dir.LaunchTime),
			"dnsIpAddrs":                       llx.ArrayData(toInterfaceArr(dir.DnsIpAddrs), types.String),
			"ssoEnabled":                       llx.BoolData(dir.SsoEnabled),
			"desiredNumberOfDomainControllers": llx.IntDataDefault(dir.DesiredNumberOfDomainControllers, 0),
			"osVersion":                        llx.StringData(string(dir.OsVersion)),
			"radiusStatus":                     llx.StringData(string(dir.RadiusStatus)),
			"ownerDirectoryDescription":        llx.MapData(ownerDesc, types.Any),
			"shareMethod":                      llx.StringData(string(dir.ShareMethod)),
			"shareStatus":                      llx.StringData(string(dir.ShareStatus)),
			"shareNotes":                       llx.StringDataPtr(dir.ShareNotes),
			"region":                           llx.StringData(region),
		})
	if err != nil {
		return nil, err
	}

	mqlDir := resource.(*mqlAwsDirectoryserviceDirectory)
	mqlDir.dir = dir
	return mqlDir, nil
}

type mqlAwsDirectoryserviceDirectoryInternal struct {
	dir dstypes.DirectoryDescription

	clientLdapsLock    sync.Mutex
	clientLdapsFetched bool
	clientLdaps        *dstypes.LDAPSSettingInfo
	clientLdapsErr     error

	snapshotLimitsLock    sync.Mutex
	snapshotLimitsFetched bool
	snapshotLimits        *dstypes.SnapshotLimits
	snapshotLimitsErr     error
}

func (a *mqlAwsDirectoryserviceDirectory) id() (string, error) {
	return "aws.directoryservice.directory/" + a.Region.Data + "/" + a.DirectoryId.Data, nil
}

// directoryServiceDirectoryArn synthesizes the canonical Directory Service
// directory ARN. The DescribeDirectories API does not return an ARN, so it is
// built from the region, account, and directory id. Keep this in sync with the
// discovered asset's platform id (see discovery.go).
func directoryServiceDirectoryArn(region, accountID, directoryID string) string {
	return fmt.Sprintf("arn:aws:ds:%s:%s:directory/%s", region, accountID, directoryID)
}

func (a *mqlAwsDirectoryserviceDirectory) arn() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return directoryServiceDirectoryArn(a.Region.Data, conn.AccountId(), a.DirectoryId.Data), nil
}

func (a *mqlAwsDirectoryserviceDirectory) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	ctx := context.Background()

	tagsMap := make(map[string]any)
	paginator := directoryservice.NewListTagsForResourcePaginator(svc, &directoryservice.ListTagsForResourceInput{
		ResourceId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, tag := range page.Tags {
			tagsMap[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
		}
	}
	return tagsMap, nil
}

// sharedDirectories lists the accounts an owned directory is shared with.
// Only AWS Managed Microsoft AD directories can be shared. A directory shared
// into this account (SharedMicrosoftAD) is the consumer side of a share and
// has no shares of its own, so neither type is queried.
func (a *mqlAwsDirectoryserviceDirectory) sharedDirectories() ([]any, error) {
	if a.Type.Data != string(dstypes.DirectoryTypeMicrosoftAd) {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	ctx := context.Background()

	res := []any{}
	paginator := directoryservice.NewDescribeSharedDirectoriesPaginator(svc, &directoryservice.DescribeSharedDirectoriesInput{
		OwnerDirectoryId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				// Null, not an empty list: a check over the shares must not pass
				// on a directory whose shares could not be read.
				if !plugin.StructuredErrors() {
					log.Warn().Str("region", a.Region.Data).Msg("access denied for ds:DescribeSharedDirectories")
					return nil, nil
				}
				return nil, llx.Forbidden(err, llx.WithPermissions("ds:DescribeSharedDirectories"))
			}
			return nil, err
		}
		for _, sd := range page.SharedDirectories {
			mqlShare, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.sharedDirectory",
				sharedDirectoryArgs(a.Region.Data, a.DirectoryId.Data, sd))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlShare)
		}
	}
	return res, nil
}

// sharedDirectoryArgs converts a DescribeSharedDirectories entry into the
// arguments of an aws.directoryservice.directory.sharedDirectory resource.
func sharedDirectoryArgs(region, ownerDirectoryId string, sd dstypes.SharedDirectory) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData("aws.directoryservice.directory.sharedDirectory/" + region + "/" + ownerDirectoryId + "/" + aws.ToString(sd.SharedAccountId)),
		"sharedAccountId":   llx.StringDataPtr(sd.SharedAccountId),
		"sharedDirectoryId": llx.StringDataPtr(sd.SharedDirectoryId),
		"shareMethod":       llx.StringData(string(sd.ShareMethod)),
		"shareStatus":       llx.StringData(string(sd.ShareStatus)),
		"shareNotes":        llx.StringDataPtr(sd.ShareNotes),
		"createdAt":         llx.TimeDataPtr(sd.CreatedDateTime),
		"updatedAt":         llx.TimeDataPtr(sd.LastUpdatedDateTime),
	}
}

func (a *mqlAwsDirectoryserviceDirectorySharedDirectory) id() (string, error) {
	return a.__id, nil
}

// isDirectoryServiceUnsupported reports whether AWS answered that the operation
// does not exist for this type of directory. That is a fact about the
// directory, not a failure to read it.
func isDirectoryServiceUnsupported(err error) bool {
	apiErr, ok := errors.AsType[smithy.APIError](err)
	return ok && apiErr.ErrorCode() == "UnsupportedOperationException"
}

// settings lists the configurable settings of the directory. It is null, not
// empty, for a directory type without them, so a check over the settings
// cannot pass on a directory that reports none.
func (a *mqlAwsDirectoryserviceDirectory) settings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	res := []any{}
	input := &directoryservice.DescribeSettingsInput{DirectoryId: aws.String(a.DirectoryId.Data)}
	for {
		page, err := svc.DescribeSettings(context.Background(), input)
		if err != nil {
			if isDirectoryServiceUnsupported(err) {
				a.Settings.State = plugin.StateIsSet | plugin.StateIsNull
				return nil, nil
			}
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "ds:DescribeSettings", &a.Settings)
			}
			return nil, err
		}
		for _, entry := range page.SettingEntries {
			r, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.setting", map[string]*llx.RawData{
				"__id":                 llx.StringData(a.childId("setting", entry.Name)),
				"name":                 llx.StringDataPtr(entry.Name),
				"type":                 llx.StringDataPtr(entry.Type),
				"dataType":             llx.StringDataPtr(entry.DataType),
				"allowedValues":        llx.StringDataPtr(entry.AllowedValues),
				"appliedValue":         llx.StringDataPtr(entry.AppliedValue),
				"requestedValue":       llx.StringDataPtr(entry.RequestedValue),
				"requestStatus":        llx.StringData(string(entry.RequestStatus)),
				"requestStatusMessage": llx.StringDataPtr(entry.RequestStatusMessage),
				"requestedAt":          llx.TimeDataPtr(entry.LastRequestedDateTime),
				"updatedAt":            llx.TimeDataPtr(entry.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
		if aws.ToString(page.NextToken) == "" || aws.ToString(page.NextToken) == aws.ToString(input.NextToken) {
			return res, nil
		}
		input.NextToken = page.NextToken
	}
}

// childId is the cache key of a record that belongs to this directory. The
// region is part of it because a replicated directory is listed under the same
// id in each of its regions.
func (a *mqlAwsDirectoryserviceDirectory) childId(kind string, key *string) string {
	return "aws.directoryservice.directory." + kind + "/" + a.Region.Data + "/" + a.DirectoryId.Data + "/" + aws.ToString(key)
}

func (a *mqlAwsDirectoryserviceDirectory) trusts() ([]any, error) {
	// Only AWS Managed Microsoft AD holds trusts, whether owned or shared into
	// this account.
	switch dstypes.DirectoryType(a.Type.Data) {
	case dstypes.DirectoryTypeMicrosoftAd, dstypes.DirectoryTypeSharedMicrosoftAd:
	default:
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	res := []any{}
	paginator := directoryservice.NewDescribeTrustsPaginator(svc, &directoryservice.DescribeTrustsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isDirectoryServiceUnsupported(err) {
				return []any{}, nil
			}
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "ds:DescribeTrusts", &a.Trusts)
			}
			return nil, err
		}
		for _, trust := range page.Trusts {
			selectiveAuth := llx.NilData
			if trust.SelectiveAuth != "" {
				selectiveAuth = llx.BoolData(trust.SelectiveAuth == dstypes.SelectiveAuthEnabled)
			}
			r, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.trust", map[string]*llx.RawData{
				"__id":                           llx.StringData(a.childId("trust", trust.TrustId)),
				"id":                             llx.StringDataPtr(trust.TrustId),
				"remoteDomainName":               llx.StringDataPtr(trust.RemoteDomainName),
				"direction":                      llx.StringData(string(trust.TrustDirection)),
				"type":                           llx.StringData(string(trust.TrustType)),
				"state":                          llx.StringData(string(trust.TrustState)),
				"stateReason":                    llx.StringDataPtr(trust.TrustStateReason),
				"selectiveAuthenticationEnabled": selectiveAuth,
				"createdAt":                      llx.TimeDataPtr(trust.CreatedDateTime),
				"updatedAt":                      llx.TimeDataPtr(trust.LastUpdatedDateTime),
				"stateUpdatedAt":                 llx.TimeDataPtr(trust.StateLastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

type mqlAwsDirectoryserviceDirectoryLogSubscriptionInternal struct {
	cacheRegion       string
	cacheLogGroupName string
}

func (a *mqlAwsDirectoryserviceDirectory) logSubscriptions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	res := []any{}
	paginator := directoryservice.NewListLogSubscriptionsPaginator(svc, &directoryservice.ListLogSubscriptionsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isDirectoryServiceUnsupported(err) {
				return []any{}, nil
			}
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "ds:ListLogSubscriptions", &a.LogSubscriptions)
			}
			return nil, err
		}
		for _, sub := range page.LogSubscriptions {
			r, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.logSubscription", map[string]*llx.RawData{
				"__id":      llx.StringData(a.childId("logSubscription", sub.LogGroupName)),
				"createdAt": llx.TimeDataPtr(sub.SubscriptionCreatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			mqlSub := r.(*mqlAwsDirectoryserviceDirectoryLogSubscription)
			mqlSub.cacheRegion = a.Region.Data
			mqlSub.cacheLogGroupName = aws.ToString(sub.LogGroupName)
			res = append(res, mqlSub)
		}
	}
	return res, nil
}

func (a *mqlAwsDirectoryserviceDirectoryLogSubscription) logGroup() (*mqlAwsCloudwatchLoggroup, error) {
	if a.cacheLogGroupName == "" {
		a.LogGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsCloudwatchLoggroup, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(logGroupArnPattern, a.cacheRegion, conn.AccountId(), a.cacheLogGroupName)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsCloudwatchLoggroup), nil
}

// fetchClientLdaps reads the client-side LDAPS settings once for the three
// fields they back. The answer is nil when the directory has none.
func (a *mqlAwsDirectoryserviceDirectory) fetchClientLdaps() (*dstypes.LDAPSSettingInfo, error) {
	a.clientLdapsLock.Lock()
	defer a.clientLdapsLock.Unlock()
	if a.clientLdapsFetched {
		return a.clientLdaps, a.clientLdapsErr
	}
	a.clientLdapsFetched = true
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	// Client is the only LDAPS type AWS has, so there is at most one entry.
	resp, err := conn.DirectoryService(a.Region.Data).DescribeLDAPSSettings(context.Background(), &directoryservice.DescribeLDAPSSettingsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
		Type:        dstypes.LDAPSTypeClient,
	})
	switch {
	case err == nil:
		if len(resp.LDAPSSettingsInfo) > 0 {
			a.clientLdaps = &resp.LDAPSSettingsInfo[0]
		}
	case isDirectoryServiceUnsupported(err):
	default:
		a.clientLdapsErr = err
	}
	return a.clientLdaps, a.clientLdapsErr
}

// clientLdapsField answers one field from the client-side LDAPS settings, null
// when the directory has none.
func clientLdapsField[T any](a *mqlAwsDirectoryserviceDirectory, field *plugin.TValue[T], value func(*dstypes.LDAPSSettingInfo) *T) (T, error) {
	var zero T
	info, err := a.fetchClientLdaps()
	if err != nil {
		if Is400AccessDeniedError(err) {
			return refusedRead(err, "ds:DescribeLDAPSSettings", field)
		}
		return zero, err
	}
	if info != nil {
		if v := value(info); v != nil {
			return *v, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

func (a *mqlAwsDirectoryserviceDirectory) clientLdapsStatus() (string, error) {
	return clientLdapsField(a, &a.ClientLdapsStatus, func(i *dstypes.LDAPSSettingInfo) *string {
		return aws.String(string(i.LDAPSStatus))
	})
}

func (a *mqlAwsDirectoryserviceDirectory) clientLdapsStatusReason() (string, error) {
	return clientLdapsField(a, &a.ClientLdapsStatusReason, func(i *dstypes.LDAPSSettingInfo) *string {
		return i.LDAPSStatusReason
	})
}

func (a *mqlAwsDirectoryserviceDirectory) clientLdapsUpdatedAt() (*time.Time, error) {
	return clientLdapsField(a, &a.ClientLdapsUpdatedAt, func(i *dstypes.LDAPSSettingInfo) **time.Time {
		if i.LastUpdatedDateTime == nil {
			return nil
		}
		return &i.LastUpdatedDateTime
	})
}

func (a *mqlAwsDirectoryserviceDirectory) clientAuthenticationSettings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	res := []any{}
	paginator := directoryservice.NewDescribeClientAuthenticationSettingsPaginator(svc, &directoryservice.DescribeClientAuthenticationSettingsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isDirectoryServiceUnsupported(err) {
				return []any{}, nil
			}
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "ds:DescribeClientAuthenticationSettings", &a.ClientAuthenticationSettings)
			}
			return nil, err
		}
		for _, info := range page.ClientAuthenticationSettingsInfo {
			method := string(info.Type)
			r, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.clientAuthenticationSetting", map[string]*llx.RawData{
				"__id":      llx.StringData(a.childId("clientAuthenticationSetting", &method)),
				"type":      llx.StringData(method),
				"enabled":   llx.BoolData(info.Status == dstypes.ClientAuthenticationStatusEnabled),
				"updatedAt": llx.TimeDataPtr(info.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsDirectoryserviceDirectory) certificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.DirectoryService(a.Region.Data)
	res := []any{}
	paginator := directoryservice.NewListCertificatesPaginator(svc, &directoryservice.ListCertificatesInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isDirectoryServiceUnsupported(err) {
				return []any{}, nil
			}
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "ds:ListCertificates", &a.Certificates)
			}
			return nil, err
		}
		for _, cert := range page.CertificatesInfo {
			r, err := CreateResource(a.MqlRuntime, "aws.directoryservice.directory.certificate", map[string]*llx.RawData{
				"__id":       llx.StringData(a.childId("certificate", cert.CertificateId)),
				"id":         llx.StringDataPtr(cert.CertificateId),
				"commonName": llx.StringDataPtr(cert.CommonName),
				"state":      llx.StringData(string(cert.State)),
				"type":       llx.StringData(string(cert.Type)),
				"notAfter":   llx.TimeDataPtr(cert.ExpiryDateTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsDirectoryserviceDirectory) radiusSettings() (*mqlAwsDirectoryserviceRadiusSettings, error) {
	if a.dir.RadiusSettings == nil {
		a.RadiusSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rs := a.dir.RadiusSettings
	dirId := a.DirectoryId.Data
	region := a.Region.Data

	resource, err := CreateResource(a.MqlRuntime, "aws.directoryservice.radiusSettings",
		map[string]*llx.RawData{
			"__id":                   llx.StringData("aws.directoryservice.radiusSettings/" + region + "/" + dirId),
			"authenticationProtocol": llx.StringData(string(rs.AuthenticationProtocol)),
			"displayLabel":           llx.StringDataPtr(rs.DisplayLabel),
			"radiusPort":             llx.IntDataDefault(rs.RadiusPort, 0),
			"radiusRetries":          llx.IntData(rs.RadiusRetries),
			"radiusServers":          llx.ArrayData(toInterfaceArr(rs.RadiusServers), types.String),
			"radiusTimeout":          llx.IntDataDefault(rs.RadiusTimeout, 0),
			"useSameUsername":        llx.BoolData(rs.UseSameUsername),
		})
	if err != nil {
		return nil, err
	}
	return resource.(*mqlAwsDirectoryserviceRadiusSettings), nil
}

func (a *mqlAwsDirectoryserviceRadiusSettings) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsDirectoryserviceDirectory) vpcSettings() (*mqlAwsDirectoryserviceVpcSettings, error) {
	if a.dir.VpcSettings == nil {
		a.VpcSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	vs := a.dir.VpcSettings
	dirId := a.DirectoryId.Data
	region := a.Region.Data

	resource, err := CreateResource(a.MqlRuntime, "aws.directoryservice.vpcSettings",
		map[string]*llx.RawData{
			"__id":              llx.StringData("aws.directoryservice.vpcSettings/" + region + "/" + dirId),
			"availabilityZones": llx.ArrayData(toInterfaceArr(vs.AvailabilityZones), types.String),
		})
	if err != nil {
		return nil, err
	}
	resource.(*mqlAwsDirectoryserviceVpcSettings).cacheVpcId = convert.ToValue(vs.VpcId)
	resource.(*mqlAwsDirectoryserviceVpcSettings).cacheSecurityGroupId = convert.ToValue(vs.SecurityGroupId)
	resource.(*mqlAwsDirectoryserviceVpcSettings).cacheSubnetIds = toInterfaceArr(vs.SubnetIds)
	cast := resource.(*mqlAwsDirectoryserviceVpcSettings)
	cast.cacheRegion = region
	return cast, nil
}

func (a *mqlAwsDirectoryserviceVpcSettings) id() (string, error) {
	return a.__id, nil
}

type mqlAwsDirectoryserviceVpcSettingsInternal struct {
	cacheVpcId           string
	cacheSecurityGroupId string
	cacheSubnetIds       []any
	cacheRegion          string
}

func (a *mqlAwsDirectoryserviceVpcSettings) vpc() (*mqlAwsVpc, error) {
	vpcId := a.cacheVpcId
	if vpcId == "" {
		a.Vpc.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	vpcArn := fmt.Sprintf(vpcArnPattern, a.cacheRegion, conn.AccountId(), vpcId)
	res, err := NewResource(a.MqlRuntime, "aws.vpc", map[string]*llx.RawData{"arn": llx.StringData(vpcArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

func (a *mqlAwsDirectoryserviceVpcSettings) securityGroup() (*mqlAwsEc2Securitygroup, error) {
	sgId := a.cacheSecurityGroupId
	if sgId == "" {
		a.SecurityGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	sgArn := NewSecurityGroupArn(a.cacheRegion, conn.AccountId(), sgId)
	res, err := NewResource(a.MqlRuntime, "aws.ec2.securitygroup", map[string]*llx.RawData{"arn": llx.StringData(sgArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsEc2Securitygroup), nil
}

func (a *mqlAwsDirectoryserviceVpcSettings) subnets() ([]any, error) {
	subnetIds := a.cacheSubnetIds
	if len(subnetIds) == 0 {
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, idAny := range subnetIds {
		id, ok := idAny.(string)
		if !ok || id == "" {
			continue
		}
		subnetArn := fmt.Sprintf(subnetArnPattern, a.cacheRegion, conn.AccountId(), id)
		mqlSubnet, err := NewResource(a.MqlRuntime, "aws.vpc.subnet", map[string]*llx.RawData{"arn": llx.StringData(subnetArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSubnet)
	}
	return res, nil
}

func (a *mqlAwsDirectoryserviceDirectory) connectSettings() (*mqlAwsDirectoryserviceConnectSettings, error) {
	if a.dir.ConnectSettings == nil {
		a.ConnectSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cs := a.dir.ConnectSettings
	dirId := a.DirectoryId.Data
	region := a.Region.Data

	resource, err := CreateResource(a.MqlRuntime, "aws.directoryservice.connectSettings",
		map[string]*llx.RawData{
			"__id":              llx.StringData("aws.directoryservice.connectSettings/" + region + "/" + dirId),
			"availabilityZones": llx.ArrayData(toInterfaceArr(cs.AvailabilityZones), types.String),
			"connectIps":        llx.ArrayData(toInterfaceArr(cs.ConnectIps), types.String),
			"customerUserName":  llx.StringDataPtr(cs.CustomerUserName),
		})
	if err != nil {
		return nil, err
	}
	resource.(*mqlAwsDirectoryserviceConnectSettings).cacheVpcId = convert.ToValue(cs.VpcId)
	resource.(*mqlAwsDirectoryserviceConnectSettings).cacheSecurityGroupId = convert.ToValue(cs.SecurityGroupId)
	resource.(*mqlAwsDirectoryserviceConnectSettings).cacheSubnetIds = toInterfaceArr(cs.SubnetIds)
	csCast := resource.(*mqlAwsDirectoryserviceConnectSettings)
	csCast.cacheRegion = region
	return csCast, nil
}

func (a *mqlAwsDirectoryserviceConnectSettings) id() (string, error) {
	return a.__id, nil
}

type mqlAwsDirectoryserviceConnectSettingsInternal struct {
	cacheVpcId           string
	cacheSecurityGroupId string
	cacheSubnetIds       []any
	cacheRegion          string
}

func (a *mqlAwsDirectoryserviceConnectSettings) vpc() (*mqlAwsVpc, error) {
	vpcId := a.cacheVpcId
	if vpcId == "" {
		a.Vpc.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	vpcArn := fmt.Sprintf(vpcArnPattern, a.cacheRegion, conn.AccountId(), vpcId)
	res, err := NewResource(a.MqlRuntime, "aws.vpc", map[string]*llx.RawData{"arn": llx.StringData(vpcArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

func (a *mqlAwsDirectoryserviceConnectSettings) securityGroup() (*mqlAwsEc2Securitygroup, error) {
	sgId := a.cacheSecurityGroupId
	if sgId == "" {
		a.SecurityGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	sgArn := NewSecurityGroupArn(a.cacheRegion, conn.AccountId(), sgId)
	res, err := NewResource(a.MqlRuntime, "aws.ec2.securitygroup", map[string]*llx.RawData{"arn": llx.StringData(sgArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsEc2Securitygroup), nil
}

func (a *mqlAwsDirectoryserviceConnectSettings) subnets() ([]any, error) {
	subnetIds := a.cacheSubnetIds
	if len(subnetIds) == 0 {
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, idAny := range subnetIds {
		id, ok := idAny.(string)
		if !ok || id == "" {
			continue
		}
		subnetArn := fmt.Sprintf(subnetArnPattern, a.cacheRegion, conn.AccountId(), id)
		mqlSubnet, err := NewResource(a.MqlRuntime, "aws.vpc.subnet", map[string]*llx.RawData{"arn": llx.StringData(subnetArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSubnet)
	}
	return res, nil
}

type mqlAwsDirectoryserviceDirectoryEventTopicInternal struct {
	cacheTopicArn *string
}

func (a *mqlAwsDirectoryserviceDirectory) eventTopics() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.DirectoryService(a.Region.Data).DescribeEventTopics(context.Background(), &directoryservice.DescribeEventTopicsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	if err != nil {
		if isDirectoryServiceUnsupported(err) {
			return []any{}, nil
		}
		return readError(err, "ds:DescribeEventTopics", &a.EventTopics)
	}
	res := []any{}
	for _, topic := range resp.EventTopics {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsDirectoryserviceDirectoryEventTopic, map[string]*llx.RawData{
			"__id":      llx.StringData(a.childId("eventTopic", topic.TopicName)),
			"name":      llx.StringDataPtr(topic.TopicName),
			"status":    llx.StringDataPtr(nonEmptyEnum(topic.Status)),
			"createdAt": llx.TimeDataPtr(topic.CreatedDateTime),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsDirectoryserviceDirectoryEventTopic).cacheTopicArn = topic.TopicArn
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsDirectoryserviceDirectoryEventTopic) topic() (*mqlAwsSnsTopic, error) {
	if aws.ToString(a.cacheTopicArn) == "" {
		a.Topic.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSnsTopic, map[string]*llx.RawData{"arn": llx.StringDataPtr(a.cacheTopicArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSnsTopic), nil
}

// fetchSnapshotLimits reads the snapshot limits once for the three fields they
// back. The answer is nil when the directory type has no snapshots.
func (a *mqlAwsDirectoryserviceDirectory) fetchSnapshotLimits() (*dstypes.SnapshotLimits, error) {
	a.snapshotLimitsLock.Lock()
	defer a.snapshotLimitsLock.Unlock()
	if a.snapshotLimitsFetched {
		return a.snapshotLimits, a.snapshotLimitsErr
	}
	a.snapshotLimitsFetched = true
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.DirectoryService(a.Region.Data).GetSnapshotLimits(context.Background(), &directoryservice.GetSnapshotLimitsInput{
		DirectoryId: aws.String(a.DirectoryId.Data),
	})
	switch {
	case err == nil:
		a.snapshotLimits = resp.SnapshotLimits
	case isDirectoryServiceUnsupported(err):
	default:
		a.snapshotLimitsErr = err
	}
	return a.snapshotLimits, a.snapshotLimitsErr
}

// snapshotLimitsField answers one field from the snapshot limits, null when the
// directory type has no snapshots.
func snapshotLimitsField[T any](a *mqlAwsDirectoryserviceDirectory, field *plugin.TValue[T], value func(*dstypes.SnapshotLimits) *T) (T, error) {
	limits, err := a.fetchSnapshotLimits()
	if err != nil {
		return readError(err, "ds:GetSnapshotLimits", field)
	}
	if limits != nil {
		if v := value(limits); v != nil {
			return *v, nil
		}
	}
	var zero T
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

func (a *mqlAwsDirectoryserviceDirectory) manualSnapshotCount() (int64, error) {
	return snapshotLimitsField(a, &a.ManualSnapshotCount, func(l *dstypes.SnapshotLimits) *int64 {
		return int32PtrToInt64Ptr(l.ManualSnapshotsCurrentCount)
	})
}

func (a *mqlAwsDirectoryserviceDirectory) manualSnapshotLimit() (int64, error) {
	return snapshotLimitsField(a, &a.ManualSnapshotLimit, func(l *dstypes.SnapshotLimits) *int64 {
		return int32PtrToInt64Ptr(l.ManualSnapshotsLimit)
	})
}

func (a *mqlAwsDirectoryserviceDirectory) manualSnapshotLimitReached() (bool, error) {
	return snapshotLimitsField(a, &a.ManualSnapshotLimitReached, func(l *dstypes.SnapshotLimits) *bool {
		return &l.ManualSnapshotsLimitReached
	})
}
