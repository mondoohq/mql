// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// logExportTotal returns the total a log export list reports, or -1 when the
// response carries no pagination block. These endpoints report their size in
// the body and set no links, so the shared link-following paginate would stop
// after the first page.
func logExportTotal(p *godo.InsightsLogExportPagination) int {
	if p == nil {
		return -1
	}
	return p.Total
}

// listLogExportDestinations walks every log export destination.
func listLogExportDestinations(ctx context.Context, svc godo.InsightsService) ([]godo.InsightsLogExportDestination, error) {
	return paginateOffset(ctx, listPerPage,
		func(d godo.InsightsLogExportDestination) string { return d.UUID },
		func(ctx context.Context, page int) ([]godo.InsightsLogExportDestination, int, error) {
			list, _, err := svc.ListLogExportDestinations(ctx, &godo.InsightsLogExportDestinationListOptions{Page: page, PerPage: listPerPage})
			if err != nil {
				return nil, 0, err
			}
			if list == nil {
				return nil, -1, nil
			}
			return list.Destinations, logExportTotal(list.Pagination), nil
		})
}

// listLogExportPolicies walks every log export policy.
func listLogExportPolicies(ctx context.Context, svc godo.InsightsService) ([]godo.InsightsLogExportPolicy, error) {
	return paginateOffset(ctx, listPerPage,
		func(p godo.InsightsLogExportPolicy) string { return p.UUID },
		func(ctx context.Context, page int) ([]godo.InsightsLogExportPolicy, int, error) {
			list, _, err := svc.ListLogExportPolicies(ctx, &godo.InsightsLogExportPolicyListOptions{Page: page, PerPage: listPerPage})
			if err != nil {
				return nil, 0, err
			}
			if list == nil {
				return nil, -1, nil
			}
			return list.Policies, logExportTotal(list.Pagination), nil
		})
}

// ----- destinations -----

// logExportEndpoint returns the lower-cased scheme and the host (with port)
// of a destination endpoint, or two empty strings when the endpoint is not a
// hierarchical http or https URL. Nothing else leaves this function: the path,
// query, and userinfo of the URL can carry a credential. An opaque URL is
// rejected because a value such as "user:secret@host" parses with the user
// name as its scheme.
func logExportEndpoint(raw string) (scheme, host string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Opaque != "" || u.Host == "" {
		return "", ""
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ""
	}
	return scheme, strings.ToLower(u.Host)
}

// logExportHeaderNames returns the names of a destination's headers and,
// separately, the names of those stored as secrets. Header values are never
// read: a non-secret header is returned in plaintext by the API and may still
// carry a credential someone did not mark secret.
func logExportHeaderNames(headers []godo.InsightsLogExportDestinationHeader) (all, secret []any) {
	all, secret = []any{}, []any{}
	for _, h := range headers {
		if h.Name == "" {
			continue
		}
		all = append(all, h.Name)
		if h.Secret {
			secret = append(secret, h.Name)
		}
	}
	return all, secret
}

// logExportDestinationArgs maps a destination to its MQL fields.
func logExportDestinationArgs(d *godo.InsightsLogExportDestination) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.logExportDestination", d.UUID)
	if err != nil {
		return nil, err
	}
	scheme, host := logExportEndpoint(d.Endpoint)
	headerNames, secretHeaderNames := logExportHeaderNames(d.Headers)
	deliveryStatus := llx.NilData
	if d.Status != nil && d.Status.DeliveryStatus != "" {
		deliveryStatus = llx.StringData(d.Status.DeliveryStatus)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(id),
		"id":                llx.StringData(d.UUID),
		"name":              llx.StringData(d.Name),
		"endpointScheme":    llx.StringData(scheme),
		"endpointHost":      llx.StringData(host),
		"headerNames":       llx.ArrayData(headerNames, types.String),
		"secretHeaderNames": llx.ArrayData(secretHeaderNames, types.String),
		"enabled":           llx.BoolData(d.Enabled),
		"deliveryStatus":    deliveryStatus,
		"createdAt":         llx.TimeDataPtr(timePtr(d.CreatedAt)),
		"updatedAt":         llx.TimeDataPtr(timePtr(d.UpdatedAt)),
	}, nil
}

// optionalTime returns t, or nil when it is absent or zero.
func optionalTime(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	return t
}

// logExportRegionStatusArgs maps one region's delivery status to its MQL
// fields. The error message is left out: it is free text the endpoint may
// have echoed back.
func logExportRegionStatusArgs(destinationID string, s *godo.InsightsLogExportRegionStatus) map[string]*llx.RawData {
	errorCode, errorHTTPStatus := llx.NilData, llx.NilData
	if s.Error != nil {
		if s.Error.Code != "" {
			errorCode = llx.StringData(s.Error.Code)
		}
		if s.Error.HTTPStatus != 0 {
			errorHTTPStatus = llx.IntData(int64(s.Error.HTTPStatus))
		}
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(destinationID + "/" + s.Region),
		"region":          llx.StringData(s.Region),
		"deliveryStatus":  llx.StringData(s.DeliveryStatus),
		"errorCode":       errorCode,
		"errorHttpStatus": errorHTTPStatus,
		"lastSuccessAt":   llx.TimeDataPtr(optionalTime(s.LastSuccessAt)),
		"lastReportAt":    llx.TimeDataPtr(optionalTime(s.LastReportAt)),
	}
}

// mqlDigitaloceanInsightsLogExportDestinationInternal keeps the per-region
// delivery statuses read with the destination.
type mqlDigitaloceanInsightsLogExportDestinationInternal struct {
	cacheRegionStatuses []godo.InsightsLogExportRegionStatus
}

func (r *mqlDigitalocean) insightsLogExportDestinations() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	destinations, err := listLogExportDestinations(context.Background(), conn.Client().Insights)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(destinations))
	for i := range destinations {
		d := &destinations[i]
		args, err := logExportDestinationArgs(d)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.logExportDestination", args)
		if err != nil {
			return nil, err
		}
		if d.Status != nil {
			res.(*mqlDigitaloceanInsightsLogExportDestination).cacheRegionStatuses = d.Status.Regions
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsLogExportDestination) id() (string, error) {
	return resourceID("digitalocean.insights.logExportDestination", r.Id.Data)
}

func (r *mqlDigitaloceanInsightsLogExportDestination) regionStatuses() ([]any, error) {
	out := make([]any, 0, len(r.cacheRegionStatuses))
	for i := range r.cacheRegionStatuses {
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.logExportDestination.regionStatus",
			logExportRegionStatusArgs(r.Id.Data, &r.cacheRegionStatuses[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// policies returns the log export policies that send to this destination,
// filtered from the policy listing.
func (r *mqlDigitaloceanInsightsLogExportDestination) policies() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := parent.GetInsightsLogExportPolicies()
	if all.Error != nil {
		return nil, all.Error
	}
	out := []any{}
	for _, p := range all.Data {
		mp := p.(*mqlDigitaloceanInsightsLogExportPolicy)
		if mp.cacheDestinationID == r.Id.Data {
			out = append(out, mp)
		}
	}
	return out, nil
}

// logExportDestinationByID resolves a destination from the account's
// destination listing, read once per scan.
func (r *mqlDigitalocean) logExportDestinationByID(id string) (*mqlDigitaloceanInsightsLogExportDestination, error) {
	r.logExportDestinationIndexOnce.Do(func() {
		destinations := r.GetInsightsLogExportDestinations()
		if destinations.Error != nil {
			r.logExportDestinationIndexErr = destinations.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanInsightsLogExportDestination, len(destinations.Data))
		for _, d := range destinations.Data {
			md := d.(*mqlDigitaloceanInsightsLogExportDestination)
			idx[md.Id.Data] = md
		}
		r.logExportDestinationIndex = idx
	})
	if r.logExportDestinationIndexErr != nil {
		return nil, r.logExportDestinationIndexErr
	}
	return r.logExportDestinationIndex[id], nil
}

// ----- policies -----

// logExportPolicyArgs maps a policy to its MQL fields.
func logExportPolicyArgs(p *godo.InsightsLogExportPolicy) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.insights.logExportPolicy", p.UUID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"id":           llx.StringData(p.UUID),
		"name":         llx.StringData(p.Name),
		"region":       llx.StringData(p.Region),
		"enabled":      llx.BoolData(p.Enabled),
		"resourceUrns": llx.ArrayData(toAnySlice(p.ResourceURNs), types.String),
		"createdAt":    llx.TimeDataPtr(timePtr(p.CreatedAt)),
		"updatedAt":    llx.TimeDataPtr(timePtr(p.UpdatedAt)),
	}, nil
}

// mqlDigitaloceanInsightsLogExportPolicyInternal keeps the id of the
// destination the policy sends to, which destination() resolves from the
// destination listing.
type mqlDigitaloceanInsightsLogExportPolicyInternal struct {
	cacheDestinationID string
}

func (r *mqlDigitalocean) insightsLogExportPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	policies, err := listLogExportPolicies(context.Background(), conn.Client().Insights)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(policies))
	for i := range policies {
		args, err := logExportPolicyArgs(&policies[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.insights.logExportPolicy", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanInsightsLogExportPolicy).cacheDestinationID = policies[i].DestinationUUID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsLogExportPolicy) id() (string, error) {
	return resourceID("digitalocean.insights.logExportPolicy", r.Id.Data)
}

// destination resolves the policy's destination. A destination the listing
// does not hold (deleted since) reads as null rather than as a destination
// with no fields.
func (r *mqlDigitaloceanInsightsLogExportPolicy) destination() (*mqlDigitaloceanInsightsLogExportDestination, error) {
	if r.cacheDestinationID == "" {
		r.Destination.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	d, err := parent.logExportDestinationByID(r.cacheDestinationID)
	if err != nil {
		return nil, err
	}
	if d == nil {
		r.Destination.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d, nil
}

// resourceUrnStrings returns the policy's resource URNs as strings.
func (r *mqlDigitaloceanInsightsLogExportPolicy) resourceUrnStrings() []string {
	out := make([]string, 0, len(r.ResourceUrns.Data))
	for _, u := range r.ResourceUrns.Data {
		if s, ok := u.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (r *mqlDigitaloceanInsightsLogExportPolicy) droplets() ([]any, error) {
	ids := []any{}
	for _, s := range r.resourceUrnStrings() {
		if id, ok := parseDropletID(s); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return []any{}, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(ids)
}

func (r *mqlDigitaloceanInsightsLogExportPolicy) databases() ([]any, error) {
	urns := r.resourceUrnStrings()
	out := []any{}
	if len(urns) == 0 {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, s := range urns {
		db, err := parent.databaseByID(doURNId(s))
		if err != nil {
			return nil, err
		}
		if db != nil {
			out = append(out, db)
		}
	}
	return out, nil
}

func (r *mqlDigitaloceanInsightsLogExportPolicy) kubernetesClusters() ([]any, error) {
	urns := r.resourceUrnStrings()
	out := []any{}
	if len(urns) == 0 {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, s := range urns {
		cluster, err := parent.kubernetesClusterByID(doURNId(s))
		if err != nil {
			return nil, err
		}
		if cluster != nil {
			out = append(out, cluster)
		}
	}
	return out, nil
}
