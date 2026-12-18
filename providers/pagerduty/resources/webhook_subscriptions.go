// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
	"go.mondoo.com/mql/types"
)

// webhookSubscriptionRecord is a v3 webhook subscription as GET
// /webhook_subscriptions returns it.
type webhookSubscriptionRecord struct {
	ID             string               `json:"id"`
	Description    *string              `json:"description"`
	Active         *bool                `json:"active"`
	Events         []string             `json:"events"`
	Filter         *webhookFilterRecord `json:"filter"`
	DeliveryMethod *deliveryRecord      `json:"delivery_method"`
}

type webhookFilterRecord struct {
	Type string  `json:"type"`
	ID   *string `json:"id"`
}

// deliveryRecord is the delivery method of a subscription. It has no field for
// the signing secret, and a custom header keeps only its name: header values
// are often credentials for the receiver. The URL is reduced to its scheme and
// host as soon as it is read.
type deliveryRecord struct {
	Type                string  `json:"type"`
	URL                 *string `json:"url"`
	TemporarilyDisabled *bool   `json:"temporarily_disabled"`
	CustomHeaders       []struct {
		Name string `json:"name"`
	} `json:"custom_headers"`
}

type mqlPagerdutyWebhookSubscriptionInternal struct {
	filterServiceID string
	filterTeamID    string
}

func (r *mqlPagerduty) webhookSubscriptions() ([]any, error) {
	recs, err := connection.ListAll[webhookSubscriptionRecord](context.Background(), client(r.MqlRuntime),
		"/webhook_subscriptions", "webhook_subscriptions", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		events := make([]any, 0, len(rec.Events))
		for _, ev := range rec.Events {
			events = append(events, ev)
		}
		var filterType *string
		var serviceID, teamID string
		if f := rec.Filter; f != nil {
			filterType = &f.Type
			if f.ID != nil {
				switch f.Type {
				case "service_reference":
					serviceID = *f.ID
				case "team_reference":
					teamID = *f.ID
				}
			}
		}
		var methodType, scheme, host *string
		var disabled *bool
		headerNames := []any{}
		if d := rec.DeliveryMethod; d != nil {
			methodType = &d.Type
			scheme, host = urlSchemeHost(d.URL)
			disabled = d.TemporarilyDisabled
			for _, h := range d.CustomHeaders {
				headerNames = append(headerNames, h.Name)
			}
		}
		created, err := CreateResource(r.MqlRuntime, "pagerduty.webhookSubscription", map[string]*llx.RawData{
			"__id":                        llx.StringData(rec.ID),
			"id":                          llx.StringData(rec.ID),
			"description":                 llx.StringDataPtr(rec.Description),
			"active":                      llx.BoolDataPtr(rec.Active),
			"events":                      llx.ArrayData(events, types.String),
			"filterType":                  llx.StringDataPtr(filterType),
			"deliveryMethodType":          llx.StringDataPtr(methodType),
			"deliveryUrlScheme":           llx.StringDataPtr(scheme),
			"deliveryUrlHost":             llx.StringDataPtr(host),
			"deliveryTemporarilyDisabled": llx.BoolDataPtr(disabled),
			"customHeaderNames":           llx.ArrayData(headerNames, types.String),
		})
		if err != nil {
			return nil, err
		}
		w := created.(*mqlPagerdutyWebhookSubscription)
		w.filterServiceID = serviceID
		w.filterTeamID = teamID
		res = append(res, w)
	}
	return res, nil
}

func (w *mqlPagerdutyWebhookSubscription) service() (*mqlPagerdutyService, error) {
	s, ok, err := singleRef[*mqlPagerdutyService](w.MqlRuntime, w.filterServiceID, servicesByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		w.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (w *mqlPagerdutyWebhookSubscription) team() (*mqlPagerdutyTeam, error) {
	t, ok, err := singleRef[*mqlPagerdutyTeam](w.MqlRuntime, w.filterTeamID, teamsByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		w.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
