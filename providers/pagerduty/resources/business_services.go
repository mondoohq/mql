// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// businessServiceRecord is a business service as GET /business_services
// returns it.
type businessServiceRecord struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Description    *string `json:"description"`
	PointOfContact *string `json:"point_of_contact"`
	HTMLURL        *string `json:"html_url"`
	Team           *ref    `json:"team"`
}

type mqlPagerdutyBusinessServiceInternal struct {
	teamID string
}

func (r *mqlPagerduty) businessServices() ([]any, error) {
	recs, err := connection.ListAll[businessServiceRecord](context.Background(), client(r.MqlRuntime),
		"/business_services", "business_services", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(r.MqlRuntime, "pagerduty.businessService", map[string]*llx.RawData{
			"__id":           llx.StringData(rec.ID),
			"id":             llx.StringData(rec.ID),
			"name":           llx.StringData(rec.Name),
			"description":    llx.StringDataPtr(rec.Description),
			"pointOfContact": llx.StringDataPtr(rec.PointOfContact),
			"htmlUrl":        llx.StringDataPtr(rec.HTMLURL),
		})
		if err != nil {
			return nil, err
		}
		b := created.(*mqlPagerdutyBusinessService)
		b.teamID = refID(rec.Team)
		res = append(res, b)
	}
	return res, nil
}

func (b *mqlPagerdutyBusinessService) team() (*mqlPagerdutyTeam, error) {
	t, ok, err := singleRef[*mqlPagerdutyTeam](b.MqlRuntime, b.teamID, teamsByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		b.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
