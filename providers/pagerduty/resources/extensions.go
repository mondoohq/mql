// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// extensionRecord is an extension as GET /extensions returns it. It has no
// field for config, which can hold credentials for the receiving system; the
// endpoint URL is reduced to its scheme and host as soon as it is read.
type extensionRecord struct {
	ID                  string  `json:"id"`
	Name                string  `json:"name"`
	Summary             string  `json:"summary"`
	HTMLURL             *string `json:"html_url"`
	EndpointURL         *string `json:"endpoint_url"`
	TemporarilyDisabled *bool   `json:"temporarily_disabled"`
	ExtensionSchema     *ref    `json:"extension_schema"`
	ExtensionObjects    []ref   `json:"extension_objects"`
}

type mqlPagerdutyExtensionInternal struct {
	serviceIDs []string
}

func (r *mqlPagerduty) extensions() ([]any, error) {
	recs, err := connection.ListAll[extensionRecord](context.Background(), client(r.MqlRuntime),
		"/extensions", "extensions", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		scheme, host := urlSchemeHost(rec.EndpointURL)
		var schemaName *string
		if rec.ExtensionSchema != nil && rec.ExtensionSchema.Summary != "" {
			schemaName = &rec.ExtensionSchema.Summary
		}
		name := rec.Name
		if name == "" {
			name = rec.Summary
		}
		created, err := CreateResource(r.MqlRuntime, "pagerduty.extension", map[string]*llx.RawData{
			"__id":                llx.StringData(rec.ID),
			"id":                  llx.StringData(rec.ID),
			"name":                llx.StringData(name),
			"schemaName":          llx.StringDataPtr(schemaName),
			"htmlUrl":             llx.StringDataPtr(rec.HTMLURL),
			"endpointUrlScheme":   llx.StringDataPtr(scheme),
			"endpointUrlHost":     llx.StringDataPtr(host),
			"temporarilyDisabled": llx.BoolDataPtr(rec.TemporarilyDisabled),
		})
		if err != nil {
			return nil, err
		}
		e := created.(*mqlPagerdutyExtension)
		for _, o := range rec.ExtensionObjects {
			if o.Type == "service" || o.Type == "service_reference" {
				e.serviceIDs = append(e.serviceIDs, o.ID)
			}
		}
		res = append(res, e)
	}
	return res, nil
}

func (e *mqlPagerdutyExtension) services() ([]any, error) {
	return servicesByID(e.MqlRuntime, e.serviceIDs)
}
