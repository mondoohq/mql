// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

// decodeUserData decodes the base64 user data of a launch template version. No
// user data decodes to an empty string.
func decodeUserData(userData *string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(aws.ToString(userData))
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// launchTemplateAssociatesPublicIp reports whether any network interface of a
// launch template version assigns a public IPv4 address. It is nil when none
// has the setting, because the subnet then decides.
func launchTemplateAssociatesPublicIp(interfaces []ec2types.LaunchTemplateInstanceNetworkInterfaceSpecification) *bool {
	var res *bool
	for _, ni := range interfaces {
		if ni.AssociatePublicIpAddress == nil {
			continue
		}
		if *ni.AssociatePublicIpAddress {
			return aws.Bool(true)
		}
		res = aws.Bool(false)
	}
	return res
}

func (a *mqlAwsEc2Launchtemplate) associatePublicIpAddress() (bool, error) {
	data, err := a.fetchLaunchTemplateData()
	if err != nil {
		return false, err
	}
	if a.ltDataDenied != nil {
		return refusedRead(a.ltDataDenied, "ec2:DescribeLaunchTemplateVersions", &a.AssociatePublicIpAddress)
	}
	if data != nil {
		if public := launchTemplateAssociatesPublicIp(data.NetworkInterfaces); public != nil {
			return *public, nil
		}
	}
	a.AssociatePublicIpAddress.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

func (a *mqlAwsEc2Launchtemplate) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := ec2.NewDescribeLaunchTemplateVersionsPaginator(conn.Ec2(a.Region.Data), &ec2.DescribeLaunchTemplateVersionsInput{
		LaunchTemplateId: aws.String(a.Id.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return readError(err, "ec2:DescribeLaunchTemplateVersions", &a.Versions)
		}
		for _, v := range page.LaunchTemplateVersions {
			mqlVersion, err := newMqlLaunchTemplateVersion(a.MqlRuntime, a.Arn.Data, v)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlVersion)
		}
	}
	return res, nil
}

type mqlAwsEc2LaunchtemplateVersionInternal struct {
	cacheUserData        *string
	cacheMetadataOptions *ec2types.LaunchTemplateInstanceMetadataOptions
}

func newMqlLaunchTemplateVersion(runtime *plugin.Runtime, templateArn string, v ec2types.LaunchTemplateVersion) (*mqlAwsEc2LaunchtemplateVersion, error) {
	data := v.LaunchTemplateData
	if data == nil {
		data = &ec2types.ResponseLaunchTemplateData{}
	}
	res, err := CreateResource(runtime, ResourceAwsEc2LaunchtemplateVersion, map[string]*llx.RawData{
		"__id":                     llx.StringData(fmt.Sprintf("%s/versions/%d", templateArn, aws.ToInt64(v.VersionNumber))),
		"version":                  llx.IntDataPtr(v.VersionNumber),
		"isDefault":                llx.BoolDataPtr(v.DefaultVersion),
		"description":              llx.StringDataPtr(v.VersionDescription),
		"createdAt":                llx.TimeDataPtr(v.CreateTime),
		"createdBy":                llx.StringDataPtr(v.CreatedBy),
		"associatePublicIpAddress": llx.BoolDataPtr(launchTemplateAssociatesPublicIp(data.NetworkInterfaces)),
		"instanceType":             llx.StringData(string(data.InstanceType)),
	})
	if err != nil {
		return nil, err
	}
	version := res.(*mqlAwsEc2LaunchtemplateVersion)
	version.cacheUserData = data.UserData
	version.cacheMetadataOptions = data.MetadataOptions
	return version, nil
}

func (a *mqlAwsEc2LaunchtemplateVersion) userData() (string, error) {
	return decodeUserData(a.cacheUserData)
}

func (a *mqlAwsEc2LaunchtemplateVersion) instanceMetadata() (*mqlAwsEc2LaunchtemplateInstanceMetadataOptions, error) {
	if a.cacheMetadataOptions == nil {
		a.InstanceMetadata.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlLaunchTemplateMetadataOptions(a.MqlRuntime, a.MqlID(), a.cacheMetadataOptions)
}
