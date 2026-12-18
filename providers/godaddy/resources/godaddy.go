// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/godaddy/connection"
)

func (r *mqlGodaddy) id() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	return "godaddy/" + conn.AccountID(), nil
}

// shopperResponse is GET /v1/shoppers/{shopperId}. Names and the email
// address are left out on purpose: the resource models the account, not the
// person behind it.
type shopperResponse struct {
	ShopperID  string `json:"shopperId"`
	CustomerID string `json:"customerId"`
	MarketID   string `json:"marketId"`
}

type mqlGodaddyInternal struct {
	shopperLock    sync.Mutex
	shopperFetched bool
	shopperData    *shopperResponse
	shopperErr     error
}

// fetchShopper reads the configured shopper once. It returns nil, nil when no
// shopper id is configured.
func (r *mqlGodaddy) fetchShopper() (*shopperResponse, error) {
	r.shopperLock.Lock()
	defer r.shopperLock.Unlock()
	if r.shopperFetched {
		return r.shopperData, r.shopperErr
	}
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	r.shopperData, r.shopperErr = getShopper(context.Background(), conn)
	r.shopperFetched = true
	return r.shopperData, r.shopperErr
}

func getShopper(ctx context.Context, conn *connection.GodaddyConnection) (*shopperResponse, error) {
	shopperID := conn.ShopperID()
	if shopperID == "" {
		return nil, nil
	}
	var res shopperResponse
	q := url.Values{"includes": {"customerId"}}
	if err := conn.Get(ctx, "/v1/shoppers/"+url.PathEscape(shopperID), q, &res); err != nil {
		return nil, err
	}
	if res.ShopperID == "" {
		res.ShopperID = shopperID
	}
	return &res, nil
}

func (r *mqlGodaddy) shopper() (*mqlGodaddyShopper, error) {
	s, err := r.fetchShopper()
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Shopper.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "godaddy.shopper", map[string]*llx.RawData{
		"__id":       llx.StringData("godaddy.shopper/" + s.ShopperID),
		"id":         llx.StringData(s.ShopperID),
		"customerId": llx.StringData(s.CustomerID),
		"marketId":   llx.StringData(s.MarketID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGodaddyShopper), nil
}

// customerID resolves the customer id the v2 endpoints are scoped to. It
// needs the shopper id: GoDaddy has no endpoint that returns it for the key.
func customerID(runtime *plugin.Runtime) (string, error) {
	obj, err := CreateResource(runtime, "godaddy", nil)
	if err != nil {
		return "", err
	}
	s, err := obj.(*mqlGodaddy).fetchShopper()
	if err != nil {
		return "", err
	}
	if s == nil || s.CustomerID == "" {
		return "", errShopperRequired
	}
	return s.CustomerID, nil
}

func (r *mqlGodaddy) domains() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.GodaddyConnection)
	list, err := listDomains(context.Background(), conn)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for i := range list {
		d, err := newDomainResource(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}
