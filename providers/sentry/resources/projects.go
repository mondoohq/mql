// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
)

type mqlSentryProjectInternal struct {
	// teamSlugs names the project's teams. A slug is unique in the
	// organization and is what the team endpoints are addressed by.
	teamSlugs []string

	detailsLock    sync.Mutex
	detailsFetched bool
}

func (r *mqlSentryOrganization) projects() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	projects, err := conn.Client().Projects(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(projects))
	for _, p := range projects {
		platform := ""
		if p.Platform != nil {
			platform = *p.Platform
		}
		res, err := CreateResource(r.MqlRuntime, ResourceSentryProject, map[string]*llx.RawData{
			"id":        llx.StringData(string(p.ID)),
			"slug":      llx.StringData(p.Slug),
			"name":      optString(p.Name),
			"platform":  optString(platform),
			"createdAt": llx.TimeDataPtr(p.DateCreated),
		})
		if err != nil {
			return nil, err
		}
		proj := res.(*mqlSentryProject)
		proj.teamSlugs = proj.teamSlugs[:0]
		for _, t := range p.Teams {
			proj.teamSlugs = append(proj.teamSlugs, t.Slug)
		}
		out = append(out, proj)
	}
	return out, nil
}

func (r *mqlSentryProject) id() (string, error) {
	return "sentry.project/" + r.Id.Data, nil
}

func initSentryProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.project",
		by("id", func() (map[string]*mqlSentryProject, error) { return projectsByID(runtime) }),
		by("slug", func() (map[string]*mqlSentryProject, error) { return projectsBySlug(runtime) }),
	)
}

// teams resolves the project's teams through the cached team list.
func (r *mqlSentryProject) teams() ([]any, error) {
	teams, err := teamsBySlug(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(r.teamSlugs))
	for _, slug := range r.teamSlugs {
		if t, ok := teams[slug]; ok {
			out = append(out, t)
		}
	}
	return out, nil
}

// loadDetails reads the project's settings once and sets every field they
// feed. The project list does not carry them. A failed read is not kept, so
// the next field asks again.
func (r *mqlSentryProject) loadDetails() error {
	r.detailsLock.Lock()
	defer r.detailsLock.Unlock()
	if r.detailsFetched {
		return nil
	}
	conn := sentryConnection(r.MqlRuntime)
	d, err := conn.Client().ProjectDetails(context.Background(), conn.Organization(), r.Slug.Data)
	if err != nil {
		return err
	}
	r.detailsFetched = true
	setString(&r.Status, d.Status)
	setPtr(&r.DataScrubber, d.DataScrubber)
	setPtr(&r.DataScrubberDefaults, d.DataScrubberDefaults)
	setPtr(&r.ScrubIpAddresses, d.ScrubIPAddresses)
	setList(&r.SensitiveFields, d.SensitiveFields)
	setList(&r.SafeFields, d.SafeFields)
	setList(&r.AllowedDomains, d.AllowedDomains)
	setPtr(&r.ScrapeJavaScript, d.ScrapeJavaScript)
	setPtr(&r.SecurityTokenHeader, d.SecurityTokenHeader)
	setPtr(&r.VerifyTlsSsl, d.VerifySSL)
	setPtr(&r.StoreCrashReports, d.StoreCrashReports)
	setPtr(&r.ResolveAgeHours, d.ResolveAge)
	setList(&r.FilterBlockedIps, d.FilterList("filters:blacklisted_ips"))
	setList(&r.FilterReleases, d.FilterList("filters:releases"))
	setList(&r.FilterErrorMessages, d.FilterList("filters:error_messages"))
	setPtr(&r.SpikeProtection, d.SpikeProtection())
	return nil
}

// setPtr sets a field from an optional value; nil reads as null.
func setPtr[T any](tv *plugin.TValue[T], v *T) {
	if v == nil {
		var zero T
		*tv = plugin.TValue[T]{Data: zero, State: plugin.StateIsSet | plugin.StateIsNull}
		return
	}
	*tv = plugin.TValue[T]{Data: *v, State: plugin.StateIsSet}
}

// setString sets a string field; the empty string reads as null.
func setString(tv *plugin.TValue[string], v string) {
	if v == "" {
		setPtr(tv, nil)
		return
	}
	setPtr(tv, &v)
}

func setList(tv *plugin.TValue[[]any], v []string) {
	*tv = plugin.TValue[[]any]{Data: toAnySlice(v), State: plugin.StateIsSet}
}

func (r *mqlSentryProject) status() (string, error) {
	return r.Status.Data, r.loadDetails()
}

func (r *mqlSentryProject) dataScrubber() (bool, error) {
	return r.DataScrubber.Data, r.loadDetails()
}

func (r *mqlSentryProject) dataScrubberDefaults() (bool, error) {
	return r.DataScrubberDefaults.Data, r.loadDetails()
}

func (r *mqlSentryProject) scrubIpAddresses() (bool, error) {
	return r.ScrubIpAddresses.Data, r.loadDetails()
}

func (r *mqlSentryProject) sensitiveFields() ([]any, error) {
	return r.SensitiveFields.Data, r.loadDetails()
}

func (r *mqlSentryProject) safeFields() ([]any, error) {
	return r.SafeFields.Data, r.loadDetails()
}

func (r *mqlSentryProject) allowedDomains() ([]any, error) {
	return r.AllowedDomains.Data, r.loadDetails()
}

func (r *mqlSentryProject) scrapeJavaScript() (bool, error) {
	return r.ScrapeJavaScript.Data, r.loadDetails()
}

func (r *mqlSentryProject) securityTokenHeader() (string, error) {
	return r.SecurityTokenHeader.Data, r.loadDetails()
}

func (r *mqlSentryProject) verifyTlsSsl() (bool, error) {
	return r.VerifyTlsSsl.Data, r.loadDetails()
}

func (r *mqlSentryProject) storeCrashReports() (int64, error) {
	return r.StoreCrashReports.Data, r.loadDetails()
}

func (r *mqlSentryProject) resolveAgeHours() (int64, error) {
	return r.ResolveAgeHours.Data, r.loadDetails()
}

func (r *mqlSentryProject) filterBlockedIps() ([]any, error) {
	return r.FilterBlockedIps.Data, r.loadDetails()
}

func (r *mqlSentryProject) filterReleases() ([]any, error) {
	return r.FilterReleases.Data, r.loadDetails()
}

func (r *mqlSentryProject) filterErrorMessages() ([]any, error) {
	return r.FilterErrorMessages.Data, r.loadDetails()
}

func (r *mqlSentryProject) spikeProtection() (bool, error) {
	return r.SpikeProtection.Data, r.loadDetails()
}

func (r *mqlSentryProject) inboundFilters() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	filters, err := conn.Client().InboundFilters(context.Background(), conn.Organization(), r.Slug.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(filters))
	for _, f := range filters {
		active, subfilters := f.State()
		res, err := CreateResource(r.MqlRuntime, ResourceSentryProjectInboundFilter, map[string]*llx.RawData{
			"__id":       llx.StringData("sentry.project.inboundFilter/" + r.Id.Data + "/" + f.ID),
			"id":         llx.StringData(f.ID),
			"active":     llx.BoolData(active),
			"subfilters": stringList(subfilters),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlSentryProject) clientKeys() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	keys, err := conn.Client().ClientKeys(context.Background(), conn.Organization(), r.Slug.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryProjectClientKey, clientKeyArgs(r.Id.Data, k))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// clientKeyArgs maps a client key to the resource's fields. A key without a
// rate limit reads null for both rate limit fields.
func clientKeyArgs(projectID string, k connection.ClientKey) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                               llx.StringData("sentry.project.clientKey/" + projectID + "/" + k.ID),
		"id":                                 llx.StringData(k.ID),
		"name":                               optString(k.Name),
		"active":                             llx.BoolDataPtr(k.IsActive),
		"rateLimitCount":                     llx.NilData,
		"rateLimitWindowSeconds":             llx.NilData,
		"browserSdkVersion":                  optString(k.BrowserSdkVersion),
		"loaderDebugEnabled":                 llx.NilData,
		"loaderPerformanceMonitoringEnabled": llx.NilData,
		"loaderSessionReplayEnabled":         llx.NilData,
		"createdAt":                          llx.TimeDataPtr(k.DateCreated),
	}
	if k.RateLimit != nil {
		args["rateLimitCount"] = llx.IntDataPtr(k.RateLimit.Count)
		args["rateLimitWindowSeconds"] = llx.IntDataPtr(k.RateLimit.Window)
	}
	if o := k.DynamicSdkLoaderOptions; o != nil {
		args["loaderDebugEnabled"] = llx.BoolDataPtr(o.HasDebug)
		args["loaderPerformanceMonitoringEnabled"] = llx.BoolDataPtr(o.HasPerformance)
		args["loaderSessionReplayEnabled"] = llx.BoolDataPtr(o.HasReplay)
	}
	return args
}
