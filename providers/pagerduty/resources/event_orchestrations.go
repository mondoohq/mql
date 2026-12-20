// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// eventOrchestrationRecord is a global event orchestration as GET
// /event_orchestrations returns it. It has no field for the integrations: their
// routing keys accept events and are never decoded.
type eventOrchestrationRecord struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Routes      int64   `json:"routes"`
	Team        *ref    `json:"team"`
	CreatedAt   *string `json:"created_at"`
	UpdatedAt   *string `json:"updated_at"`
}

type mqlPagerdutyEventOrchestrationInternal struct {
	teamID string
}

func (r *mqlPagerduty) eventOrchestrations() ([]any, error) {
	recs, err := connection.ListAll[eventOrchestrationRecord](context.Background(), client(r.MqlRuntime),
		"/event_orchestrations", "orchestrations", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(r.MqlRuntime, "pagerduty.eventOrchestration", map[string]*llx.RawData{
			"__id":        llx.StringData(rec.ID),
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringDataPtr(rec.Description),
			"routeCount":  llx.IntData(rec.Routes),
			"createdAt":   llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"updatedAt":   llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		o := created.(*mqlPagerdutyEventOrchestration)
		o.teamID = refID(rec.Team)
		res = append(res, o)
	}
	return res, nil
}

func (o *mqlPagerdutyEventOrchestration) team() (*mqlPagerdutyTeam, error) {
	t, ok, err := singleRef[*mqlPagerdutyTeam](o.MqlRuntime, o.teamID, teamsByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		o.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
