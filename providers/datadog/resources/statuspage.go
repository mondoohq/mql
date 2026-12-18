// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/datadog/connection"
)

const (
	statusPagePageSize = int64(100)
	// statusPageMaxPages bounds the offset walk, so a server that ignored
	// page[offset] could not keep it going forever.
	statusPageMaxPages = 100
)

// statusPageLister is the part of StatusPagesApi the walk needs.
type statusPageLister interface {
	ListStatusPages(ctx context.Context, o ...datadogV2.ListStatusPagesOptionalParameters) (datadogV2.StatusPageArray, *http.Response, error)
}

// listStatusPages walks every page of status pages by offset. The walk ends
// when Datadog reports no next offset on a short page, on an empty page, and
// on a page carrying no status page it has already seen.
func listStatusPages(ctx context.Context, api statusPageLister) ([]datadogV2.StatusPageData, *http.Response, error) {
	var all []datadogV2.StatusPageData
	seen := map[string]struct{}{}
	offset := int64(0)

	for range statusPageMaxPages {
		resp, httpResp, err := api.ListStatusPages(ctx,
			*datadogV2.NewListStatusPagesOptionalParameters().
				WithPageOffset(offset).
				WithPageLimit(statusPagePageSize))
		if err != nil {
			return nil, httpResp, err
		}
		if len(resp.Data) == 0 {
			return all, httpResp, nil
		}

		fresh := 0
		for _, p := range resp.Data {
			id := statusPageId(p)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			fresh++
			all = append(all, p)
		}
		if fresh == 0 {
			return all, httpResp, nil
		}

		var next *int64
		if meta, ok := resp.GetMetaOk(); ok && meta != nil {
			if page, ok := meta.GetPageOk(); ok && page != nil {
				next = page.NextOffset.Get()
			}
		}
		switch {
		case next != nil && *next > offset:
			offset = *next
		case int64(len(resp.Data)) < statusPagePageSize:
			return all, httpResp, nil
		default:
			offset += int64(len(resp.Data))
		}
	}
	log.Warn().Int("pages", statusPageMaxPages).Msg("datadog> stopped listing status pages at the page cap")
	return all, nil, nil
}

func statusPageId(p datadogV2.StatusPageData) string {
	if p.Id == nil || *p.Id == uuid.Nil {
		return ""
	}
	return p.Id.String()
}

func statusPageArgs(p datadogV2.StatusPageData) map[string]*llx.RawData {
	attrs := p.GetAttributes()
	var pageType *string
	if attrs.Type != nil {
		v := string(*attrs.Type)
		pageType = &v
	}
	return map[string]*llx.RawData{
		"id":                          llx.StringData(statusPageId(p)),
		"name":                        llx.StringDataPtr(attrs.Name),
		"type":                        llx.StringDataPtr(pageType),
		"enabled":                     llx.BoolDataPtr(attrs.Enabled),
		"pageUrl":                     llx.StringDataPtr(attrs.PageUrl),
		"domainPrefix":                llx.StringDataPtr(attrs.DomainPrefix),
		"customDomain":                llx.StringDataPtr(attrs.CustomDomain.Get()),
		"customDomainEnabled":         llx.BoolDataPtr(attrs.CustomDomainEnabled),
		"subscriptionsEnabled":        llx.BoolDataPtr(attrs.SubscriptionsEnabled),
		"emailNotificationsEnabled":   llx.BoolDataPtr(attrs.EmailNotificationsEnabled),
		"rssFeedEnabled":              llx.BoolDataPtr(attrs.RssFeedEnabled),
		"msTeamsSubscriptionsEnabled": llx.BoolDataPtr(attrs.MsTeamsSubscriptionsEnabled),
		"slackSubscriptionsEnabled":   llx.BoolDataPtr(attrs.SlackSubscriptionsEnabled),
		"createdAt":                   llx.TimeDataPtr(attrs.CreatedAt),
		"modifiedAt":                  llx.TimeDataPtr(attrs.ModifiedAt),
	}
}

// statusPageUserRefs reads the creator and last modifier IDs, each empty when
// the relationship is absent.
func statusPageUserRefs(p datadogV2.StatusPageData) (creator, modifier string) {
	rels, ok := p.GetRelationshipsOk()
	if !ok || rels == nil {
		return "", ""
	}
	if c := rels.CreatedByUser; c != nil {
		creator = c.Data.Id
	}
	if m := rels.LastModifiedByUser; m != nil {
		modifier = m.Data.Id
	}
	return creator, modifier
}

func (r *mqlDatadog) statusPages() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewStatusPagesApi(conn.ApiClient())

	pages, httpResp, err := listStatusPages(conn.AuthCtx(), api)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	all := make([]any, 0, len(pages))
	for _, p := range pages {
		res, err := CreateResource(r.MqlRuntime, "datadog.statusPage", statusPageArgs(p))
		if err != nil {
			return nil, err
		}
		page := res.(*mqlDatadogStatusPage)
		page.cacheCreatorId, page.cacheModifierId = statusPageUserRefs(p)
		page.cachePageId = *p.Id
		all = append(all, page)
	}
	return all, nil
}

type mqlDatadogStatusPageInternal struct {
	cachePageId     uuid.UUID
	cacheCreatorId  string
	cacheModifierId string
}

func (r *mqlDatadogStatusPage) id() (string, error) {
	return "datadog.statusPage/" + r.Id.Data, nil
}

func (r *mqlDatadogStatusPage) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheCreatorId, &r.CreatedBy)
}

func (r *mqlDatadogStatusPage) modifiedBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheModifierId, &r.ModifiedBy)
}

func statusPageEmailAccessPolicyArgs(p datadogV2.StatusPageEmailAccessPolicyData) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":        llx.StringData(p.Id.String()),
		"effect":    llx.StringData(string(p.Attributes.Effect)),
		"pattern":   llx.StringData(p.Attributes.Pattern),
		"createdAt": llx.TimeDataPtr(timePtr(p.Attributes.CreatedAt)),
	}
}

func (r *mqlDatadogStatusPage) emailAccessPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewStatusPagesApi(conn.ApiClient())

	resp, httpResp, err := api.ListEmailAccessPolicies(conn.AuthCtx(), r.cachePageId)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	all := make([]any, 0, len(resp.Data))
	for _, p := range resp.Data {
		if p.Id == uuid.Nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "datadog.statusPage.emailAccessPolicy", statusPageEmailAccessPolicyArgs(p))
		if err != nil {
			return nil, err
		}
		policy := res.(*mqlDatadogStatusPageEmailAccessPolicy)
		if userId := p.Relationships.CreatedByUser.Data.Id; userId != uuid.Nil {
			policy.cacheCreatorId = userId.String()
		}
		all = append(all, policy)
	}
	return all, nil
}

type mqlDatadogStatusPageEmailAccessPolicyInternal struct {
	cacheCreatorId string
}

func (r *mqlDatadogStatusPageEmailAccessPolicy) id() (string, error) {
	return "datadog.statusPage.emailAccessPolicy/" + r.Id.Data, nil
}

func (r *mqlDatadogStatusPageEmailAccessPolicy) createdBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheCreatorId, &r.CreatedBy)
}
