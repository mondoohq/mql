// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	web "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appservice/armappservice/v6"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

type mqlAzureSubscriptionWebServiceAiGatewayInternal struct {
	cacheSystemData any
}

func (a *mqlAzureSubscriptionWebServiceAiGateway) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionWebServiceAiGateway) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// aiGateways lists the App Service AI gateways of the subscription.
func (a *mqlAzureSubscriptionWebService) aiGateways() ([]any, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	client, err := web.NewAIGatewaysClient(a.SubscriptionId.Data, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	pager := client.NewListBySubscriptionPager(nil)
	res := []any{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return aiGatewaysFailure(err)
		}
		for _, gw := range page.Value {
			r, err := aiGatewayToMql(a.MqlRuntime, gw)
			if err != nil {
				return nil, err
			}
			if r != nil {
				res = append(res, r)
			}
		}
	}
	return res, nil
}

// aiGatewaysFailure decides what a failed AI gateway list reports. The
// resource type is new and not offered in every cloud or subscription, and ARM
// answers one that cannot have it with a 404 or a "not supported" code. That is
// an absence: an empty list in v13 behavior, NotApplicable with structured
// errors. A refusal is never an absence and stays an error.
func aiGatewaysFailure(err error) ([]any, error) {
	if isAzureFeatureUnavailable(err) {
		if !plugin.StructuredErrors() {
			log.Debug().Err(err).Msg("azure> app service ai gateways not available, reporting an empty list")
			return []any{}, nil
		}
		return nil, llx.NotApplicable(err)
	}
	return nil, classifyAzureRefusal(err, "Microsoft.Web/aigateways/read")
}

// aiGatewayToMql builds one AI gateway. An entry without an ARM ID has no
// cache key and is skipped (nil, nil).
func aiGatewayToMql(runtime *plugin.Runtime, gw *web.AIGateway) (*mqlAzureSubscriptionWebServiceAiGateway, error) {
	if gw == nil || gw.ID == nil || *gw.ID == "" {
		return nil, nil
	}
	var gatewayID *string
	if gw.Properties != nil {
		gatewayID = gw.Properties.AIGatewayID
	}
	r, err := CreateResource(runtime, ResourceAzureSubscriptionWebServiceAiGateway,
		map[string]*llx.RawData{
			"id":          llx.StringDataPtr(gw.ID),
			"name":        llx.StringDataPtr(gw.Name),
			"location":    llx.StringDataPtr(gw.Location),
			"type":        llx.StringDataPtr(gw.Type),
			"tags":        llx.MapData(convert.PtrMapStrToInterface(gw.Tags), types.String),
			"aiGatewayId": llx.StringDataPtr(gatewayID),
		})
	if err != nil {
		return nil, err
	}
	mqlGw := r.(*mqlAzureSubscriptionWebServiceAiGateway)
	sysData, err := convert.JsonToDict(gw.SystemData)
	if err != nil {
		return nil, err
	}
	mqlGw.cacheSystemData = sysData
	return mqlGw, nil
}
