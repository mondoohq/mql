// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/packages/pagination"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

func (c *mqlCloudflareOneCasbPosturePolicy) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOneCasbPosturePolicyRemediation) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOneCasbPosturePolicyWebhook) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

// nextCasbCursor returns the cursor for the page after page, or "" when page
// is the last one. The endpoint documents the cursor as `result_info.cursor`
// while the SDK paginator reads `result_info.cursors.after`; both are
// accepted so a response using either spelling is walked to the end. A cursor
// equal to the one that produced this page is treated as the end, so a server
// that repeats its cursor cannot loop the walk forever.
func nextCasbCursor(page *pagination.CursorPaginationAfter[zero_trust.CasbPosturePolicyListResponse], current string) string {
	if page == nil || len(page.Result) == 0 {
		return ""
	}
	next := page.ResultInfo.Cursors.After
	if next == "" {
		var info struct {
			Cursor string `json:"cursor"`
		}
		if raw := page.JSON.ResultInfo.Raw(); raw != "" {
			_ = json.Unmarshal([]byte(raw), &info)
		}
		next = info.Cursor
	}
	if next == current {
		return ""
	}
	return next
}

func (c *mqlCloudflareOne) casbPosturePolicies() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	cursor := ""
	for {
		params := zero_trust.CasbPosturePolicyListParams{
			AccountID: cloudflare.F(c.AccountID),
		}
		if cursor != "" {
			params.Cursor = cloudflare.F(cursor)
		}
		page, err := conn.Cf.ZeroTrust.Casb.Posture.Policies.List(context.TODO(), params)
		if err != nil {
			return degradedList(err)
		}
		if page == nil {
			break
		}

		for _, rec := range page.Result {
			res, err := newCasbPosturePolicy(c, rec)
			if err != nil {
				return nil, err
			}
			result = append(result, res)
		}

		cursor = nextCasbCursor(page, cursor)
		if cursor == "" {
			break
		}
	}

	return result, nil
}

func newCasbPosturePolicy(c *mqlCloudflareOne, rec zero_trust.CasbPosturePolicyListResponse) (any, error) {
	remediations := make([]any, 0, len(rec.Actions.RemediationTypes))
	for _, rt := range rec.Actions.RemediationTypes {
		r, err := CreateResource(c.MqlRuntime, "cloudflare.one.casbPosturePolicy.remediation", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudflare.one.casbPosturePolicy.remediation@" + rec.ID + "/" + rt.RemediationTypeID),
			"id":          llx.StringData(rt.RemediationTypeID),
			"type":        llx.StringData(rt.RemediationType),
			"displayName": llx.StringData(rt.DisplayName),
		})
		if err != nil {
			return nil, err
		}
		remediations = append(remediations, r)
	}

	webhooks := make([]any, 0, len(rec.Actions.WebhookConfigs))
	for _, wh := range rec.Actions.WebhookConfigs {
		r, err := CreateResource(c.MqlRuntime, "cloudflare.one.casbPosturePolicy.webhook", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudflare.one.casbPosturePolicy.webhook@" + rec.ID + "/" + wh.WebhookConfigID),
			"id":          llx.StringData(wh.WebhookConfigID),
			"displayName": llx.StringData(wh.DisplayName),
		})
		if err != nil {
			return nil, err
		}
		webhooks = append(webhooks, r)
	}

	integrationIDs := make([]any, 0, len(rec.IntegrationIDs))
	for _, id := range rec.IntegrationIDs {
		integrationIDs = append(integrationIDs, id)
	}

	res, err := CreateResource(c.MqlRuntime, "cloudflare.one.casbPosturePolicy", map[string]*llx.RawData{
		"__id":                     llx.StringData("cloudflare.one.casbPosturePolicy@" + rec.ID),
		"id":                       llx.StringData(rec.ID),
		"displayName":              llx.StringData(rec.DisplayName),
		"description":              llx.StringData(rec.Description),
		"enabled":                  llx.BoolData(rec.Enabled),
		"findingTypeId":            llx.StringData(rec.FindingTypeID),
		"appliesToAllIntegrations": llx.BoolData(rec.AppliesToAllIntegrations),
		"integrationIds":           llx.ArrayData(integrationIDs, types.String),
		"remediations":             llx.ArrayData(remediations, types.Resource("cloudflare.one.casbPosturePolicy.remediation")),
		"webhooks":                 llx.ArrayData(webhooks, types.Resource("cloudflare.one.casbPosturePolicy.webhook")),
		"lastTriggeredAt":          timeOrNil(rec.LastTriggeredAt),
		"createdAt":                timeOrNil(rec.CreatedAt),
		"updatedAt":                timeOrNil(rec.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	policy := res.(*mqlCloudflareOneCasbPosturePolicy)
	policy.parent = c
	policy.cacheIntegrationIDs = rec.IntegrationIDs
	policy.cacheAppliesToAll = rec.AppliesToAllIntegrations
	return policy, nil
}

type mqlCloudflareOneCasbPosturePolicyInternal struct {
	parent              *mqlCloudflareOne
	cacheIntegrationIDs []string
	cacheAppliesToAll   bool
}

// integrations resolves the policy's integrations against the account's
// already listed CASB integrations. A policy that applies to every integration
// returns all of them.
func (c *mqlCloudflareOneCasbPosturePolicy) integrations() ([]any, error) {
	if c.parent == nil {
		return []any{}, nil
	}
	list := c.parent.GetCasbIntegrations()
	if list.Error != nil {
		return nil, list.Error
	}
	return selectCasbIntegrations(list.Data, c.cacheIntegrationIDs, c.cacheAppliesToAll), nil
}

// selectCasbIntegrations picks the integrations with the given ids, in the
// order the account lists them, or every integration when all is true.
func selectCasbIntegrations(listed []any, ids []string, all bool) []any {
	if all {
		return listed
	}
	want := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		want[id] = struct{}{}
	}
	out := []any{}
	for _, item := range listed {
		integ, ok := item.(*mqlCloudflareOneCasbIntegration)
		if !ok {
			continue
		}
		if _, ok := want[integ.Id.Data]; ok {
			out = append(out, integ)
		}
	}
	return out
}

// casbIntegrationPageSize is the page size requested from the integrations
// list. The SDK models the endpoint as a single page, but it pages with
// page and page_size.
const casbIntegrationPageSize = 100

// casbIntegrationConfig converts the vendor-specific configuration into a
// dict. Only the GitLab group and project selection is read; nothing that can
// hold a credential is decoded. Null when the integration has none.
func casbIntegrationConfig(rec zero_trust.CasbIntegrationListResponse) *llx.RawData {
	if rec.JSON.Config.IsNull() || rec.Config.JSON.Gitlab.IsNull() {
		return llx.NilData
	}
	entries := func(n int, get func(int) (string, string, string)) []any {
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			id, name, path := get(i)
			out = append(out, map[string]any{"id": id, "displayName": name, "path": path})
		}
		return out
	}
	g := rec.Config.Gitlab
	return llx.DictData(map[string]any{
		"gitlab": map[string]any{
			"groups": entries(len(g.Groups), func(i int) (string, string, string) {
				return g.Groups[i].ID, g.Groups[i].DisplayName, g.Groups[i].Path
			}),
			"projects": entries(len(g.Projects), func(i int) (string, string, string) {
				return g.Projects[i].ID, g.Projects[i].DisplayName, g.Projects[i].Path
			}),
		},
	})
}

func (c *mqlCloudflareOne) casbIntegrations() ([]any, error) {
	if c.AccountID == "" {
		return nil, errNoAccountBound
	}
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	seen := map[string]struct{}{}
	// The cap guards against a server that never reports the end.
	for page := int64(1); page <= 1000; page++ {
		resp, err := conn.Cf.ZeroTrust.Casb.Integrations.List(context.TODO(), zero_trust.CasbIntegrationListParams{
			AccountID: cloudflare.F(c.AccountID),
			Page:      cloudflare.F(page),
			PageSize:  cloudflare.F(int64(casbIntegrationPageSize)),
		})
		if err != nil {
			return degradedList(err)
		}
		if resp == nil || len(resp.Result) == 0 {
			break
		}
		repeated := false
		for _, rec := range resp.Result {
			if _, dup := seen[rec.ID]; dup {
				repeated = true
				break
			}
			seen[rec.ID] = struct{}{}

			authMethod := llx.NilData
			if !rec.JSON.AuthMethod.IsNull() && rec.AuthMethod.DisplayName != "" {
				authMethod = llx.StringData(rec.AuthMethod.DisplayName)
			}
			application := make(map[string]any, len(rec.Application))
			for k, v := range rec.Application {
				application[k] = v
			}

			res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneCasbIntegration, map[string]*llx.RawData{
				"__id":        llx.StringData("cloudflare.one.casbIntegration@" + c.AccountID + "/" + rec.ID),
				"id":          llx.StringData(rec.ID),
				"name":        llx.StringData(rec.Name),
				"application": llx.MapData(application, types.String),
				"status":      llx.StringData(rec.Status),
				"isPaused":    llx.BoolData(rec.IsPaused),
				"useCases":    llx.ArrayData(strAnySlice(rec.UseCases), types.String),
				"authMethod":  authMethod,
				"config":      casbIntegrationConfig(rec),
				"createdAt":   timeOrNil(rec.Created),
				"updatedAt":   timeOrNil(rec.Updated),
			})
			if err != nil {
				return nil, err
			}
			result = append(result, res)
		}
		if repeated || len(resp.Result) < casbIntegrationPageSize {
			break
		}
	}
	return result, nil
}
