// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/servicecatalog"
	sctypes "github.com/aws/aws-sdk-go-v2/service/servicecatalog/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsServicecatalog) id() (string, error) {
	return "aws.servicecatalog", nil
}

func (a *mqlAwsServicecatalog) portfolios() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "servicecatalog", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := servicecatalog.NewListPortfoliosPaginator(conn.ServiceCatalog(region), &servicecatalog.ListPortfoliosInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, item := range page.PortfolioDetails {
				mqlItem, err := newMqlAwsServicecatalogPortfolio(a.MqlRuntime, region, item)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlItem)
			}
		}
		return res, nil
	})
}

func newMqlAwsServicecatalogPortfolio(runtime *plugin.Runtime, region string, p sctypes.PortfolioDetail) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceAwsServicecatalogPortfolio, map[string]*llx.RawData{
		"__id":         llx.StringDataPtr(p.ARN),
		"arn":          llx.StringDataPtr(p.ARN),
		"id":           llx.StringDataPtr(p.Id),
		"name":         llx.StringDataPtr(p.DisplayName),
		"description":  llx.StringDataPtr(p.Description),
		"providerName": llx.StringDataPtr(p.ProviderName),
		"region":       llx.StringData(region),
		"createdAt":    llx.TimeDataPtr(p.CreatedTime),
	})
}

func (a *mqlAwsServicecatalogPortfolio) accountShares() ([]any, error) {
	res, err := a.sharesOfType(sctypes.DescribePortfolioShareTypeAccount)
	if err != nil {
		return readError(err, "servicecatalog:DescribePortfolioShares", &a.AccountShares)
	}
	return res, nil
}

// organizationShareTypes are the recipients that a portfolio reaches through
// AWS Organizations.
var organizationShareTypes = []sctypes.DescribePortfolioShareType{
	sctypes.DescribePortfolioShareTypeOrganization,
	sctypes.DescribePortfolioShareTypeOrganizationalUnit,
	sctypes.DescribePortfolioShareTypeOrganizationMemberAccount,
}

// organizationShares is a refused read in every account but the management
// account and a delegated administrator: Service Catalog answers these share
// types with AccessDeniedException there, whatever IAM allows.
func (a *mqlAwsServicecatalogPortfolio) organizationShares() ([]any, error) {
	res := []any{}
	for _, shareType := range organizationShareTypes {
		shares, err := a.sharesOfType(shareType)
		if err != nil {
			return readError(err, "servicecatalog:DescribePortfolioShares", &a.OrganizationShares)
		}
		res = append(res, shares...)
	}
	return res, nil
}

// sharesOfType lists the shares of one type; the API takes one type per call.
func (a *mqlAwsServicecatalogPortfolio) sharesOfType(shareType sctypes.DescribePortfolioShareType) ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := servicecatalog.NewDescribePortfolioSharesPaginator(conn.ServiceCatalog(a.Region.Data), &servicecatalog.DescribePortfolioSharesInput{
		PortfolioId: &a.Id.Data,
		Type:        shareType,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, err
		}
		for _, share := range page.PortfolioShareDetails {
			mqlShare, err := CreateResource(a.MqlRuntime, ResourceAwsServicecatalogPortfolioShare, map[string]*llx.RawData{
				"__id":             llx.StringData(portfolioShareID(a.Arn.Data, share)),
				"type":             llx.StringDataPtr(nonEmptyEnum(share.Type)),
				"principalId":      llx.StringDataPtr(share.PrincipalId),
				"accepted":         llx.BoolData(share.Accepted),
				"sharesPrincipals": llx.BoolData(share.SharePrincipals),
				"sharesTagOptions": llx.BoolData(share.ShareTagOptions),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlShare)
		}
	}
	return res, nil
}

// portfolioShareID names a share. One account can hold a direct share and one
// through the organization, so the type is part of it.
func portfolioShareID(portfolioArn string, share sctypes.PortfolioShareDetail) string {
	return fmt.Sprintf("%s/shares/%s/%s", portfolioArn, share.Type, convert.ToValue(share.PrincipalId))
}
