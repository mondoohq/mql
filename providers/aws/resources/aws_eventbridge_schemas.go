// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/schemas"
	schemastypes "github.com/aws/aws-sdk-go-v2/service/schemas/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsEventbridge) schemaRegistries() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "schemas", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := schemas.NewListRegistriesPaginator(conn.Schemas(region), &schemas.ListRegistriesInput{
			// LOCAL leaves out the registries that AWS manages.
			Scope: convert.ToPtr("LOCAL"),
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, item := range page.Registries {
				mqlItem, err := newMqlAwsEventbridgeSchemaRegistry(a.MqlRuntime, region, item)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlItem)
			}
		}
		return res, nil
	})
}

func newMqlAwsEventbridgeSchemaRegistry(runtime *plugin.Runtime, region string, r schemastypes.RegistrySummary) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceAwsEventbridgeSchemaRegistry, map[string]*llx.RawData{
		"__id":   llx.StringDataPtr(r.RegistryArn),
		"arn":    llx.StringDataPtr(r.RegistryArn),
		"name":   llx.StringDataPtr(r.RegistryName),
		"region": llx.StringData(region),
		"tags":   llx.MapData(toInterfaceMap(r.Tags), types.String),
	})
}

func (a *mqlAwsEventbridgeSchemaRegistry) policy() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.Schemas(a.Region.Data).GetResourcePolicy(context.Background(), &schemas.GetResourcePolicyInput{
		RegistryName: &a.Name.Data,
	})
	if err != nil {
		// EventBridge answers NotFoundException for a registry without a policy.
		if _, ok := errors.AsType[*schemastypes.NotFoundException](err); ok {
			return "", nil
		}
		if isSchemasAccessDenied(err) {
			return refusedRead(err, "schemas:GetResourcePolicy", &a.Policy)
		}
		return "", err
	}
	return convert.ToValue(out.Policy), nil
}

// isSchemasAccessDenied reports whether EventBridge Schemas refused a call. The
// service answers a missing permission with ForbiddenException, which
// Is400AccessDeniedError does not know.
func isSchemasAccessDenied(err error) bool {
	if _, ok := errors.AsType[*schemastypes.ForbiddenException](err); ok {
		return true
	}
	return Is400AccessDeniedError(err)
}

func (a *mqlAwsEventbridgeSchemaRegistry) policyStatements() ([]any, error) {
	policy := a.GetPolicy()
	if policyUnread(policy) {
		a.PolicyStatements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return policyStatementsFromString(a.MqlRuntime, a.Arn.Data, policy)
}

// hasWildcardPolicy reports whether the policy grants a wildcard principal
// access that no source condition scopes.
func (a *mqlAwsEventbridgeSchemaRegistry) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the registry's own
// that the policy names as principals. It is null when policyStatements is,
// which is the policy nobody was allowed to read.
func (a *mqlAwsEventbridgeSchemaRegistry) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}
