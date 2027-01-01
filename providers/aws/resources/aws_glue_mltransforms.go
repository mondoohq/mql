// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/glue"
	glue_types "github.com/aws/aws-sdk-go-v2/service/glue/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

type mqlAwsGlueMlTransformInternal struct {
	lazyTags
	cacheRole                      string
	cacheKmsKeyId                  string
	cacheSecurityConfigurationName string
}

func (a *mqlAwsGlue) mlTransforms() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "glue", "glue:GetMLTransforms", &a.MlTransforms, func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := glue.NewGetMLTransformsPaginator(conn.Glue(region), &glue.GetMLTransformsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, transform := range page.Transforms {
				mqlTransform, err := newMqlAwsGlueMlTransform(a.MqlRuntime, region, conn.AccountId(), transform)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlTransform)
			}
		}
		return res, nil
	})
}

func newMqlAwsGlueMlTransform(runtime *plugin.Runtime, region, accountID string, transform glue_types.MLTransform) (*mqlAwsGlueMlTransform, error) {
	// The Glue API does not return the ARN.
	arn := fmt.Sprintf("arn:%s:glue:%s:%s:mlTransform/%s", kmsPartitionForRegion(region), region, accountID, convert.ToValue(transform.TransformId))
	var encryptionMode *string
	var kmsKeyId, securityConfiguration string
	if encryption := transform.TransformEncryption; encryption != nil {
		securityConfiguration = convert.ToValue(encryption.TaskRunSecurityConfigurationName)
		if encryption.MlUserDataEncryption != nil {
			encryptionMode = nonEmptyEnum(encryption.MlUserDataEncryption.MlUserDataEncryptionMode)
			kmsKeyId = convert.ToValue(encryption.MlUserDataEncryption.KmsKeyId)
		}
	}
	res, err := CreateResource(runtime, ResourceAwsGlueMlTransform, map[string]*llx.RawData{
		"__id":                   llx.StringData(arn),
		"arn":                    llx.StringData(arn),
		"id":                     llx.StringDataPtr(transform.TransformId),
		"name":                   llx.StringDataPtr(transform.Name),
		"description":            llx.StringDataPtr(transform.Description),
		"region":                 llx.StringData(region),
		"status":                 llx.StringDataPtr(nonEmptyEnum(transform.Status)),
		"glueVersion":            llx.StringDataPtr(transform.GlueVersion),
		"userDataEncryptionMode": llx.StringDataPtr(encryptionMode),
		"createdAt":              llx.TimeDataPtr(transform.CreatedOn),
		"updatedAt":              llx.TimeDataPtr(transform.LastModifiedOn),
	})
	if err != nil {
		return nil, err
	}
	mqlTransform := res.(*mqlAwsGlueMlTransform)
	mqlTransform.cacheRole = convert.ToValue(transform.Role)
	mqlTransform.cacheKmsKeyId = kmsKeyId
	mqlTransform.cacheSecurityConfigurationName = securityConfiguration
	return mqlTransform, nil
}

func (a *mqlAwsGlueMlTransform) iamRole() (*mqlAwsIamRole, error) {
	if a.cacheRole == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, glueRoleLookupArgs(a.cacheRole))
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsGlueMlTransform) kmsKey() (*mqlAwsKmsKey, error) {
	return kmsKeyFromRef(a.MqlRuntime, a.Region.Data, a.cacheKmsKeyId, &a.KmsKey.State)
}

func (a *mqlAwsGlueMlTransform) glueSecurityConfiguration() (*mqlAwsGlueSecurityConfiguration, error) {
	if a.cacheSecurityConfigurationName != "" {
		res, err := findGlueSecurityConfiguration(a.MqlRuntime, a.Region.Data, a.cacheSecurityConfigurationName)
		if err != nil || res != nil {
			return res, err
		}
	}
	a.GlueSecurityConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsGlueMlTransform) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		resp, err := conn.Glue(a.Region.Data).GetTags(context.Background(), &glue.GetTagsInput{ResourceArn: &a.Arn.Data})
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		return toInterfaceMap(resp.Tags), nil
	})
}
