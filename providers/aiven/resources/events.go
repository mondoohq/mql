// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/aiven/connection"
)

const (
	// eventWindow is how far back organization events are read. It is also the
	// API's own default.
	eventWindow = 30 * 24 * time.Hour
	// eventPageSize is the largest page the API accepts.
	eventPageSize = 1000
	// maxEventPages bounds the read on a busy organization: with the page size
	// it gives the 10,000 events the schema documents.
	maxEventPages = 10
)

// listOrgEvents reads an organization's events since the given time, newest
// first, following the cursor for at most maxEventPages pages.
func listOrgEvents(conn *connection.AivenConnection, orgID string, since time.Time) ([]organization.EventOut, error) {
	limit := eventPageSize
	in := &organization.OrganizationEventLogsGetIn{
		FromTime: &since,
		Limit:    &limit,
		OrderBy:  organization.OrderByTypeCreateTimeDesc,
	}
	seen := map[string]struct{}{}
	var events []organization.EventOut
	for page := 1; ; page++ {
		out, err := conn.Client().OrganizationEventLogsGet(context.Background(), orgID, in)
		if err != nil {
			return nil, connection.Classify(err, permEventLogsRead)
		}
		if out == nil {
			return events, nil
		}
		events = append(events, out.Events...)
		next := strPtr(out.Next)
		if next == "" {
			return events, nil
		}
		if _, dup := seen[next]; dup {
			return nil, fmt.Errorf("aiven: event log of organization %q repeated a page cursor", orgID)
		}
		seen[next] = struct{}{}
		if page == maxEventPages {
			log.Debug().Str("organization", orgID).Int("events", len(events)).Msg("aiven> older events exist and are not read")
			return events, nil
		}
		// The cursor carries the window and the order; the API refuses them
		// next to it.
		in = &organization.OrganizationEventLogsGetIn{Cursor: &next, Limit: &limit}
	}
}

type mqlAivenOrganizationEventInternal struct {
	orgID       string
	actorUserID string
	unitID      string
}

func (o *mqlAivenOrganization) events() ([]any, error) {
	since := time.Now().UTC().Add(-eventWindow).Truncate(time.Second)
	events, err := listOrgEvents(aivenConn(o.MqlRuntime), o.Id.Data, since)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(events))
	for i := range events {
		e := &events[i]
		// The metadata map is free-form and not read: nothing bounds what an
		// event type puts in it.
		r, err := CreateResource(o.MqlRuntime, "aiven.organization.event", map[string]*llx.RawData{
			"__id":        llx.StringData(o.Id.Data + "/" + e.LogEntryId),
			"id":          llx.StringData(e.LogEntryId),
			"actor":       llx.StringData(strPtr(e.Actor)),
			"type":        llx.StringData(e.EventType),
			"description": llx.StringData(e.Summary),
			"projectName": llx.StringData(strPtr(e.ProjectId)),
			"serviceName": llx.StringData(strPtr(e.ServiceId)),
			"createdAt":   timeData(e.CreateTime),
		})
		if err != nil {
			return nil, err
		}
		ev := r.(*mqlAivenOrganizationEvent)
		ev.orgID = o.Id.Data
		ev.actorUserID = strPtr(e.ActorUserId)
		ev.unitID = strPtr(e.UnitId)
		res = append(res, ev)
	}
	return res, nil
}

func (e *mqlAivenOrganizationEvent) user() (*mqlAivenOrganizationUser, error) {
	u, err := orgUserByID(e.MqlRuntime, e.orgID, e.actorUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&e.User)
	}
	return u, nil
}

func (e *mqlAivenOrganizationEvent) project() (*mqlAivenProject, error) {
	p, err := projectByName(e.MqlRuntime, e.ProjectName.Data)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&e.Project)
	}
	return p, nil
}

func (e *mqlAivenOrganizationEvent) service() (*mqlAivenService, error) {
	s, err := serviceByName(e.MqlRuntime, e.ProjectName.Data, e.ServiceName.Data)
	if err != nil {
		return nil, err
	}
	if s == nil {
		setNull(&e.Service)
	}
	return s, nil
}

func (e *mqlAivenOrganizationEvent) unit() (*mqlAivenOrganizationUnit, error) {
	u, err := unitByID(e.MqlRuntime, e.orgID, e.unitID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&e.Unit)
	}
	return u, nil
}
