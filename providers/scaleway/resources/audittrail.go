// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	audit "github.com/scaleway/scaleway-sdk-go/api/audit_trail/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// auditTrailRetention is how far back Audit Trail keeps events: exports
// cover "event logs from the past 90 days"
// (https://www.scaleway.com/en/docs/audit-trail/concepts/).
const auditTrailRetention = 90 * 24 * time.Hour

type mqlScalewayAuditTrailEventInternal struct {
	cacheProjectID   string
	cachePrincipalID string
}

func (r *mqlScalewayIamUser) lastActivity() (*mqlScalewayAuditTrailEvent, error) {
	return setLastActivity(r.MqlRuntime, &r.LastActivity, r.Id.Data)
}

func (r *mqlScalewayIamApplication) lastActivity() (*mqlScalewayAuditTrailEvent, error) {
	return setLastActivity(r.MqlRuntime, &r.LastActivity, r.Id.Data)
}

func setLastActivity(runtime *plugin.Runtime, field *plugin.TValue[*mqlScalewayAuditTrailEvent], principalID string) (*mqlScalewayAuditTrailEvent, error) {
	c := conn(runtime)
	api := audit.NewAPI(c.Client())
	since := time.Now().Add(-auditTrailRetention)
	events, err := listAllRegions(runtime, api.Regions(), permAuditTrailReadOnly, func(region scw.Region) ([]*audit.Event, error) {
		return newestPrincipalEvent(api, region, c.OrganizationID(), principalID, since)
	})
	if err != nil {
		return nil, err
	}
	e := newestEvent(events)
	if e == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(runtime, "scaleway.auditTrail.event", auditEventArgs(e))
	if err != nil {
		return nil, err
	}
	ev := res.(*mqlScalewayAuditTrailEvent)
	ev.cacheProjectID = strPtr(e.ProjectID)
	if e.Principal != nil {
		ev.cachePrincipalID = e.Principal.ID
	}
	return ev, nil
}

// newestPrincipalEvent asks one region for the principal's newest event
// recorded after since. The API sorts newest first, so one event is enough.
func newestPrincipalEvent(api *audit.API, region scw.Region, orgID, principalID string, since time.Time) ([]*audit.Event, error) {
	if principalID == "" {
		return nil, nil
	}
	resp, err := api.ListEvents(&audit.ListEventsRequest{
		Region:         region,
		OrganizationID: orgID,
		PrincipalID:    &principalID,
		RecordedAfter:  &since,
		OrderBy:        audit.ListEventsRequestOrderByRecordedAtDesc,
		PageSize:       scw.Uint32Ptr(1),
	})
	if err != nil {
		return nil, err
	}
	for _, e := range resp.Events {
		if e != nil {
			return []*audit.Event{e}, nil
		}
	}
	return nil, nil
}

// newestEvent picks the most recently recorded event across regions. An
// event without a timestamp cannot be ordered and is ignored.
func newestEvent(events []*audit.Event) *audit.Event {
	var newest *audit.Event
	for _, e := range events {
		if e == nil || e.RecordedAt == nil {
			continue
		}
		if newest == nil || e.RecordedAt.After(*newest.RecordedAt) {
			newest = e
		}
	}
	return newest
}

// auditEventArgs maps an event. The request body is deliberately not read:
// it can carry the values the call submitted, secrets included.
func auditEventArgs(e *audit.Event) map[string]*llx.RawData {
	sourceIP := ""
	if len(e.SourceIP) > 0 {
		sourceIP = e.SourceIP.String()
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.auditTrail.event/" + e.ID),
		"id":          llx.StringData(e.ID),
		"recordedAt":  llx.TimeDataPtr(e.RecordedAt),
		"locality":    llx.StringData(e.Locality),
		"productName": llx.StringData(e.ProductName),
		"serviceName": llx.StringData(e.ServiceName),
		"methodName":  llx.StringData(e.MethodName),
		"statusCode":  llx.IntData(int64(e.StatusCode)),
		"sourceIp":    llx.StringData(sourceIP),
		"userAgent":   llx.StringData(strPtr(e.UserAgent)),
	}
}

func (r *mqlScalewayAuditTrailEvent) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayAuditTrailEvent) user() (*mqlScalewayIamUser, error) {
	u, ok, err := userByID(r.MqlRuntime, r.cachePrincipalID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlScalewayAuditTrailEvent) application() (*mqlScalewayIamApplication, error) {
	a, ok, err := applicationByID(r.MqlRuntime, r.cachePrincipalID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Application.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}
