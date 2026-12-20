// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strings"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// openai.webhookEndpoint

// urlHostScheme splits a delivery URL into its lower-cased host name and
// scheme. The rest of the URL (user info, port, path, query) is dropped,
// because a delivery URL is where users embed credentials. Both are "" when
// the URL does not parse.
func urlHostScheme(raw string) (host, scheme string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	return strings.ToLower(u.Hostname()), strings.ToLower(u.Scheme)
}

// webhookEndpointArgs maps a webhook endpoint onto resource arguments. The
// API sends updated_at as null for endpoints created before it recorded the
// field, which decodes to 0 and reads as null rather than 1970.
func webhookEndpointArgs(e openai.OrganizationWebhookEndpoint) map[string]*llx.RawData {
	host, scheme := urlHostScheme(e.URL)
	return map[string]*llx.RawData{
		"__id":              llx.StringData(e.ID),
		"id":                llx.StringData(e.ID),
		"name":              llx.StringDataPtr(emptyToNil(e.Name)),
		"eventTypes":        llx.ArrayData(convertStringSlice(e.EventTypes), types.String),
		"urlHost":           llx.StringDataPtr(emptyToNil(host)),
		"urlScheme":         llx.StringDataPtr(emptyToNil(scheme)),
		"signingSecretHint": llx.StringDataPtr(emptyToNil(e.SigningSecretHint)),
		"createdAt":         llx.TimeDataPtr(unixToNullableTime(e.CreatedAt)),
		"updatedAt":         llx.TimeDataPtr(unixToNullableTime(e.UpdatedAt)),
	}
}

func (r *mqlOpenai) webhookEndpoints() ([]any, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.webhookEndpoints")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Admin.Organization.Webhooks.ListAutoPaging(context.Background(),
			openai.AdminOrganizationWebhookListParams{Limit: openai.Int(100)}),
		func(e openai.OrganizationWebhookEndpoint) string { return e.ID },
		func(e openai.OrganizationWebhookEndpoint) error {
			mqlEndpoint, err := CreateResource(r.MqlRuntime, "openai.webhookEndpoint", webhookEndpointArgs(e))
			if err != nil {
				return err
			}
			res = append(res, mqlEndpoint)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "webhook endpoint list")
	}
	return res, nil
}

func (r *mqlOpenai) webhookEventTypes() ([]any, error) {
	client, err := adminPlaneClient(openaiConn(r.MqlRuntime), "openai.webhookEventTypes")
	if err != nil {
		return nil, err
	}
	if client == nil {
		r.WebhookEventTypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := client.Admin.Organization.Webhooks.EventTypes.List(context.Background())
	if err != nil {
		return nil, classifyReportError(err, "webhook event types")
	}
	return convertStringSlice(list.Data), nil
}
