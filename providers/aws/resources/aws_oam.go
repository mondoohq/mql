// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/oam"
	oamtypes "github.com/aws/aws-sdk-go-v2/service/oam/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsOam) id() (string, error) {
	return "aws.oam", nil
}

func (a *mqlAwsOam) sinks() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "oam", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := oam.NewListSinksPaginator(conn.Oam(region), &oam.ListSinksInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, item := range page.Items {
				mqlItem, err := newMqlAwsOamSink(a.MqlRuntime, region, item)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlItem)
			}
		}
		return res, nil
	})
}

func newMqlAwsOamSink(runtime *plugin.Runtime, region string, s oamtypes.ListSinksItem) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceAwsOamSink, map[string]*llx.RawData{
		"__id":   llx.StringDataPtr(s.Arn),
		"arn":    llx.StringDataPtr(s.Arn),
		"id":     llx.StringDataPtr(s.Id),
		"name":   llx.StringDataPtr(s.Name),
		"region": llx.StringData(region),
	})
}

func (a *mqlAwsOamSink) policy() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.Oam(a.Region.Data).GetSinkPolicy(context.Background(), &oam.GetSinkPolicyInput{
		SinkIdentifier: &a.Arn.Data,
	})
	if err != nil {
		// OAM answers ResourceNotFoundException for a sink without a policy.
		if _, ok := errors.AsType[*oamtypes.ResourceNotFoundException](err); ok {
			return "", nil
		}
		return readError(err, "oam:GetSinkPolicy", &a.Policy)
	}
	return convert.ToValue(out.Policy), nil
}

func (a *mqlAwsOamSink) policyStatements() ([]any, error) {
	policy := a.GetPolicy()
	if policyUnread(policy) {
		a.PolicyStatements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return policyStatementsFromString(a.MqlRuntime, a.Arn.Data, policy)
}

// hasWildcardPolicy reports whether the policy grants a wildcard principal
// access that no source condition scopes.
func (a *mqlAwsOamSink) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the sink's own
// that the policy names as principals. It is null when policyStatements is,
// which is the policy nobody was allowed to read.
func (a *mqlAwsOamSink) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}
