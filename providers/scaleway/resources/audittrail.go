// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	audit "github.com/scaleway/scaleway-sdk-go/api/audit_trail/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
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

// ---- settings ----

type mqlScalewayAuditTrailInternal struct {
	cacheCockpitProjectID string
}

type regionTrail struct {
	region scw.Region
	trail  *audit.Trail
}

func (r *mqlScaleway) auditTrails() ([]any, error) {
	c := conn(r.MqlRuntime)
	api := audit.NewAPI(c.Client())
	orgID := c.OrganizationID()
	trails, err := listAllRegions(r.MqlRuntime, api.Regions(), permAuditTrailReadOnly, func(region scw.Region) ([]regionTrail, error) {
		t, err := api.GetTrail(&audit.GetTrailRequest{Region: region, OrganizationID: orgID})
		if err != nil {
			return nil, err
		}
		return []regionTrail{{region: region, trail: t}}, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(trails))
	for _, t := range trails {
		args, projectID := trailArgs(orgID, t.region, t.trail)
		res, err := CreateResource(r.MqlRuntime, "scaleway.auditTrail", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayAuditTrail).cacheCockpitProjectID = projectID
		out = append(out, res)
	}
	return out, nil
}

// trailArgs maps a region's trail and returns the Cockpit project it
// forwards to, "" when forwarding is disabled.
func trailArgs(orgID string, region scw.Region, t *audit.Trail) (map[string]*llx.RawData, string) {
	projectID := ""
	if t != nil && t.Cockpit != nil {
		projectID = t.Cockpit.TargetProjectID
	}
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("scaleway.auditTrail/" + orgID + "/" + region.String()),
		"region":                   llx.StringData(region.String()),
		"cockpitForwardingEnabled": llx.BoolData(projectID != ""),
	}, projectID
}

func (r *mqlScalewayAuditTrail) cockpitProject() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.CockpitProject, r.cacheCockpitProjectID)
}

func (r *mqlScalewayAuditTrail) api() (*audit.API, scw.Region, string) {
	c := conn(r.MqlRuntime)
	return audit.NewAPI(c.Client()), scw.Region(r.Region.Data), c.OrganizationID()
}

func (r *mqlScalewayAuditTrail) alertRules() ([]any, error) {
	api, region, orgID := r.api()
	resp, err := api.ListAlertRules(&audit.ListAlertRulesRequest{Region: region, OrganizationID: orgID}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permAuditTrailReadOnly)
	}
	out := make([]any, 0, len(resp.AlertRules))
	for _, a := range resp.AlertRules {
		if a == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.auditTrail.alertRule", alertRuleArgs(a, region))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// alertRuleArgs maps a predefined rule. Its id names the rule, not the
// organization's copy of it, so the region is part of the resource id.
func alertRuleArgs(a *audit.AlertRule, region scw.Region) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.auditTrail.alertRule/" + region.String() + "/" + a.ID),
		"id":          llx.StringData(a.ID),
		"name":        llx.StringData(a.Name),
		"description": llx.StringData(a.Description),
		"status":      llx.StringData(enumString(a.Status)),
		"enabled":     llx.BoolData(a.Status == audit.AlertRuleStatusEnabled),
		"region":      llx.StringData(region.String()),
	}
}

func (r *mqlScalewayAuditTrail) customAlertRules() ([]any, error) {
	api, region, orgID := r.api()
	resp, err := api.ListCustomAlertRules(&audit.ListCustomAlertRulesRequest{Region: region, OrganizationID: orgID}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permAuditTrailReadOnly)
	}
	out := make([]any, 0, len(resp.CustomAlertRules))
	for _, a := range resp.CustomAlertRules {
		if a == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.auditTrail.customAlertRule", customAlertRuleArgs(a, region))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func customAlertRuleArgs(a *audit.CustomAlertRule, region scw.Region) map[string]*llx.RawData {
	window := llx.NilData
	if a.EvaluationWindow != nil {
		window = llx.IntData(durationSeconds(a.EvaluationWindow))
	}
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("scaleway.auditTrail.customAlertRule/" + region.String() + "/" + a.ID),
		"id":                      llx.StringData(a.ID),
		"name":                    llx.StringData(a.Name),
		"description":             llx.StringData(strPtr(a.Description)),
		"status":                  llx.StringData(enumString(a.Status)),
		"enabled":                 llx.BoolData(a.Status == audit.CustomAlertRuleStatusEnabled),
		"query":                   llx.StringData(a.Query),
		"evaluationWindowSeconds": window,
		"occurrences":             llx.IntData(int64(a.Occurrences)),
		"severity":                llx.StringData(enumString(a.Severity)),
		"createdAt":               llx.TimeDataPtr(a.CreatedAt),
		"updatedAt":               llx.TimeDataPtr(a.UpdatedAt),
		"region":                  llx.StringData(region.String()),
	}
}

type mqlScalewayAuditTrailExportJobInternal struct {
	cacheBucketName   string
	cacheBucketRegion string
}

func (r *mqlScalewayAuditTrail) exportJobs() ([]any, error) {
	api, region, orgID := r.api()
	resp, err := api.ListExportJobs(&audit.ListExportJobsRequest{Region: region, OrganizationID: orgID}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permAuditTrailReadOnly)
	}
	out := make([]any, 0, len(resp.ExportJobs))
	for _, j := range resp.ExportJobs {
		if j == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.auditTrail.exportJob", exportJobArgs(j, region))
		if err != nil {
			return nil, err
		}
		if j.S3 != nil {
			job := res.(*mqlScalewayAuditTrailExportJob)
			job.cacheBucketName = j.S3.Bucket
			job.cacheBucketRegion = j.S3.Region.String()
		}
		out = append(out, res)
	}
	return out, nil
}

func exportJobArgs(j *audit.ExportJob, region scw.Region) map[string]*llx.RawData {
	lastStatus := llx.NilData
	if j.LastStatus != nil {
		lastStatus = llx.StringData(enumString(j.LastStatus.Code))
	}
	prefix := ""
	if j.S3 != nil {
		prefix = strPtr(j.S3.Prefix)
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData("scaleway.auditTrail.exportJob/" + j.ID),
		"id":         llx.StringData(j.ID),
		"name":       llx.StringData(j.Name),
		"region":     llx.StringData(region.String()),
		"tags":       llx.ArrayData(tagsToAny(j.Tags), types.String),
		"createdAt":  llx.TimeDataPtr(j.CreatedAt),
		"lastRunAt":  llx.TimeDataPtr(j.LastRunAt),
		"lastStatus": lastStatus,
		"prefix":     llx.StringData(prefix),
	}
}

func (r *mqlScalewayAuditTrailExportJob) bucket() (*mqlScalewayObjectBucket, error) {
	b, ok, err := bucketByName(r.MqlRuntime, r.cacheBucketName, r.cacheBucketRegion)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Bucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return b, nil
}

// bucketByName finds one of the organization's buckets. Bucket names are
// unique per region, so the region is part of the key.
func bucketByName(runtime *plugin.Runtime, name, region string) (*mqlScalewayObjectBucket, bool, error) {
	if name == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	buckets := rt.GetObjectBuckets()
	if buckets.Error != nil {
		return nil, false, buckets.Error
	}
	return lookupByID(runtime, buckets.Data, bucketKey(region, name), func(b *mqlScalewayObjectBucket) string {
		return bucketKey(b.Region.Data, b.Name.Data)
	})
}

func bucketKey(region, name string) string { return region + "/" + name }
