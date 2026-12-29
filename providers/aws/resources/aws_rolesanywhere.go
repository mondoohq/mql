// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/rolesanywhere"
	ratypes "github.com/aws/aws-sdk-go-v2/service/rolesanywhere/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsRolesanywhere) id() (string, error) {
	return "aws.rolesanywhere", nil
}

type mqlAwsRolesanywhereTrustAnchorInternal struct {
	lazyTags
	cacheCertificateAuthorityArn string
}

type mqlAwsRolesanywhereProfileInternal struct {
	lazyTags
	cacheRoleArns          []string
	cacheManagedPolicyArns []string
}

func (a *mqlAwsRolesanywhere) trustAnchors() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "rolesanywhere", "rolesanywhere:ListTrustAnchors", &a.TrustAnchors, func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := rolesanywhere.NewListTrustAnchorsPaginator(conn.RolesAnywhere(region), &rolesanywhere.ListTrustAnchorsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, anchor := range page.TrustAnchors {
				mqlAnchor, err := newMqlAwsRolesanywhereTrustAnchor(a.MqlRuntime, region, anchor)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlAnchor)
			}
		}
		return res, nil
	})
}

func newMqlAwsRolesanywhereTrustAnchor(runtime *plugin.Runtime, region string, anchor ratypes.TrustAnchorDetail) (*mqlAwsRolesanywhereTrustAnchor, error) {
	var sourceType, certificateBundle *string
	var authorityArn string
	if anchor.Source != nil {
		sourceType = nonEmptyEnum(anchor.Source.SourceType)
		switch data := anchor.Source.SourceData.(type) {
		case *ratypes.SourceDataMemberAcmPcaArn:
			authorityArn = data.Value
		case *ratypes.SourceDataMemberX509CertificateData:
			certificateBundle = &data.Value
		}
	}
	res, err := CreateResource(runtime, ResourceAwsRolesanywhereTrustAnchor, map[string]*llx.RawData{
		"__id":              llx.StringDataPtr(anchor.TrustAnchorArn),
		"arn":               llx.StringDataPtr(anchor.TrustAnchorArn),
		"id":                llx.StringDataPtr(anchor.TrustAnchorId),
		"name":              llx.StringDataPtr(anchor.Name),
		"region":            llx.StringData(region),
		"enabled":           llx.BoolDataPtr(anchor.Enabled),
		"sourceType":        llx.StringDataPtr(sourceType),
		"certificateBundle": llx.StringDataPtr(certificateBundle),
		"createdAt":         llx.TimeDataPtr(anchor.CreatedAt),
		"updatedAt":         llx.TimeDataPtr(anchor.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	mqlAnchor := res.(*mqlAwsRolesanywhereTrustAnchor)
	mqlAnchor.cacheCertificateAuthorityArn = authorityArn
	return mqlAnchor, nil
}

func (a *mqlAwsRolesanywhereTrustAnchor) certificateAuthority() (*mqlAwsPrivatecaCertificateAuthority, error) {
	if a.cacheCertificateAuthorityArn == "" {
		a.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsPrivatecaCertificateAuthority, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheCertificateAuthorityArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsPrivatecaCertificateAuthority), nil
}

func (a *mqlAwsRolesanywhereTrustAnchor) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return rolesanywhereTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsRolesanywhere) profiles() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "rolesanywhere", "rolesanywhere:ListProfiles", &a.Profiles, func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := rolesanywhere.NewListProfilesPaginator(conn.RolesAnywhere(region), &rolesanywhere.ListProfilesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, profile := range page.Profiles {
				mqlProfile, err := newMqlAwsRolesanywhereProfile(a.MqlRuntime, region, profile)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProfile)
			}
		}
		return res, nil
	})
}

func newMqlAwsRolesanywhereProfile(runtime *plugin.Runtime, region string, profile ratypes.ProfileDetail) (*mqlAwsRolesanywhereProfile, error) {
	res, err := CreateResource(runtime, ResourceAwsRolesanywhereProfile, map[string]*llx.RawData{
		"__id":                   llx.StringDataPtr(profile.ProfileArn),
		"arn":                    llx.StringDataPtr(profile.ProfileArn),
		"id":                     llx.StringDataPtr(profile.ProfileId),
		"name":                   llx.StringDataPtr(profile.Name),
		"region":                 llx.StringData(region),
		"enabled":                llx.BoolDataPtr(profile.Enabled),
		"sessionPolicy":          llx.StringData(convert.ToValue(profile.SessionPolicy)),
		"sessionDurationSeconds": llx.IntDataPtr(profile.DurationSeconds),
		"acceptsRoleSessionName": llx.BoolDataPtr(profile.AcceptRoleSessionName),
		"createdAt":              llx.TimeDataPtr(profile.CreatedAt),
		"updatedAt":              llx.TimeDataPtr(profile.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	mqlProfile := res.(*mqlAwsRolesanywhereProfile)
	mqlProfile.cacheRoleArns = profile.RoleArns
	mqlProfile.cacheManagedPolicyArns = profile.ManagedPolicyArns
	return mqlProfile, nil
}

func (a *mqlAwsRolesanywhereProfile) iamRoles() ([]any, error) {
	return resourcesByArn(a.MqlRuntime, ResourceAwsIamRole, a.cacheRoleArns)
}

func (a *mqlAwsRolesanywhereProfile) managedPolicies() ([]any, error) {
	return resourcesByArn(a.MqlRuntime, ResourceAwsIamPolicy, a.cacheManagedPolicyArns)
}

// resourcesByArn resolves each ARN to the resource it names.
func resourcesByArn(runtime *plugin.Runtime, resourceName string, arns []string) ([]any, error) {
	res := make([]any, 0, len(arns))
	for _, arn := range arns {
		r, err := NewResource(runtime, resourceName, map[string]*llx.RawData{"arn": llx.StringData(arn)})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsRolesanywhereProfile) sessionPolicyStatements() ([]any, error) {
	return policyStatementsFromString(a.MqlRuntime, a.Arn.Data+"/sessionPolicy", a.GetSessionPolicy())
}

func (a *mqlAwsRolesanywhereProfile) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return rolesanywhereTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func rolesanywhereTags(runtime *plugin.Runtime, region, arn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	resp, err := conn.RolesAnywhere(region).ListTagsForResource(context.Background(), &rolesanywhere.ListTagsForResourceInput{ResourceArn: &arn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, errTagsUnreadable
		}
		return nil, err
	}
	tags := map[string]any{}
	for _, tag := range resp.Tags {
		tags[convert.ToValue(tag.Key)] = convert.ToValue(tag.Value)
	}
	return tags, nil
}
