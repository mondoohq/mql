// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/amplify"
	amplifytypes "github.com/aws/aws-sdk-go-v2/service/amplify/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsAmplify) id() (string, error) {
	return "aws.amplify", nil
}

func (a *mqlAwsAmplify) apps() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "amplify", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := amplify.NewListAppsPaginator(conn.Amplify(region), &amplify.ListAppsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, item := range page.Apps {
				mqlItem, err := newMqlAwsAmplifyApp(a.MqlRuntime, region, item)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlItem)
			}
		}
		return res, nil
	})
}

// The basic auth credentials that ListApps returns are left out on purpose:
// they are the user name and password of the app.
func newMqlAwsAmplifyApp(runtime *plugin.Runtime, region string, app amplifytypes.App) (plugin.Resource, error) {
	res, err := CreateResource(runtime, ResourceAwsAmplifyApp, map[string]*llx.RawData{
		"__id":                 llx.StringDataPtr(app.AppArn),
		"arn":                  llx.StringDataPtr(app.AppArn),
		"id":                   llx.StringDataPtr(app.AppId),
		"name":                 llx.StringDataPtr(app.Name),
		"description":          llx.StringDataPtr(app.Description),
		"region":               llx.StringData(region),
		"platform":             llx.StringDataPtr(nonEmptyEnum(app.Platform)),
		"repository":           llx.StringDataPtr(app.Repository),
		"defaultDomain":        llx.StringDataPtr(app.DefaultDomain),
		"environmentVariables": llx.MapData(toInterfaceMap(app.EnvironmentVariables), types.String),
		"buildSpec":            llx.StringDataPtr(app.BuildSpec),
		"basicAuthEnabled":     llx.BoolDataPtr(app.EnableBasicAuth),
		"tags":                 llx.MapData(toInterfaceMap(app.Tags), types.String),
		"createdAt":            llx.TimeDataPtr(app.CreateTime),
		"updatedAt":            llx.TimeDataPtr(app.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	mqlApp := res.(*mqlAwsAmplifyApp)
	mqlApp.cacheServiceRoleArn = app.IamServiceRoleArn
	mqlApp.cacheComputeRoleArn = app.ComputeRoleArn
	return mqlApp, nil
}

type mqlAwsAmplifyAppInternal struct {
	cacheServiceRoleArn *string
	cacheComputeRoleArn *string
}

func (a *mqlAwsAmplifyApp) iamServiceRole() (*mqlAwsIamRole, error) {
	return optionalIamRole(a.MqlRuntime, a.cacheServiceRoleArn, &a.IamServiceRole)
}

func (a *mqlAwsAmplifyApp) computeRole() (*mqlAwsIamRole, error) {
	return optionalIamRole(a.MqlRuntime, a.cacheComputeRoleArn, &a.ComputeRole)
}

func (a *mqlAwsAmplifyApp) branches() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := amplify.NewListBranchesPaginator(conn.Amplify(a.Region.Data), &amplify.ListBranchesInput{AppId: &a.Id.Data})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return readError(err, "amplify:ListBranches", &a.Branches)
		}
		for _, branch := range page.Branches {
			mqlBranch, err := newMqlAwsAmplifyBranch(a.MqlRuntime, a.Region.Data, branch)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlBranch)
		}
	}
	return res, nil
}

func newMqlAwsAmplifyBranch(runtime *plugin.Runtime, region string, branch amplifytypes.Branch) (plugin.Resource, error) {
	res, err := CreateResource(runtime, ResourceAwsAmplifyBranch, map[string]*llx.RawData{
		"__id":                 llx.StringDataPtr(branch.BranchArn),
		"arn":                  llx.StringDataPtr(branch.BranchArn),
		"name":                 llx.StringDataPtr(branch.BranchName),
		"description":          llx.StringDataPtr(branch.Description),
		"region":               llx.StringData(region),
		"stage":                llx.StringDataPtr(nonEmptyEnum(branch.Stage)),
		"environmentVariables": llx.MapData(toInterfaceMap(branch.EnvironmentVariables), types.String),
		"buildSpec":            llx.StringDataPtr(branch.BuildSpec),
		"basicAuthEnabled":     llx.BoolDataPtr(branch.EnableBasicAuth),
		"autoBuildEnabled":     llx.BoolDataPtr(branch.EnableAutoBuild),
		"tags":                 llx.MapData(toInterfaceMap(branch.Tags), types.String),
		"createdAt":            llx.TimeDataPtr(branch.CreateTime),
		"updatedAt":            llx.TimeDataPtr(branch.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	mqlBranch := res.(*mqlAwsAmplifyBranch)
	mqlBranch.cacheComputeRoleArn = branch.ComputeRoleArn
	return mqlBranch, nil
}

type mqlAwsAmplifyBranchInternal struct {
	cacheComputeRoleArn *string
}

func (a *mqlAwsAmplifyBranch) computeRole() (*mqlAwsIamRole, error) {
	return optionalIamRole(a.MqlRuntime, a.cacheComputeRoleArn, &a.ComputeRole)
}

// optionalIamRole resolves the role behind an ARN, or marks the field null when
// the resource has no role.
func optionalIamRole(runtime *plugin.Runtime, roleArn *string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
	if roleArn == nil || *roleArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringDataPtr(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}
