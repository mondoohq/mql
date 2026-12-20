// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/newrelic/connection"
	"go.mondoo.com/mql/types"
)

// -----------------------------------------------------------------------------
// wire types
// -----------------------------------------------------------------------------
//
// Synthetic monitors and secure credentials are both read through entity
// search. The SDK's entity outlines are not used: they carry golden metrics,
// service levels and a dozen other unions this provider never selects, and
// their epoch fields are pointers to a type without an absent-safe decoder.

type apiEntityTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type apiSyntheticMonitor struct {
	GUID           string `json:"guid"`
	Name           string `json:"name"`
	AccountID      int    `json:"accountId"`
	MonitorID      string `json:"monitorId"`
	MonitorType    string `json:"monitorType"`
	MonitoredURL   string `json:"monitoredUrl"`
	Period         int    `json:"period"`
	MonitorSummary *struct {
		Status           string   `json:"status"`
		SuccessRate      *float64 `json:"successRate"`
		LocationsFailing int      `json:"locationsFailing"`
		LocationsRunning int      `json:"locationsRunning"`
	} `json:"monitorSummary"`
	Tags []apiEntityTag `json:"tags"`
}

type apiSecureCredential struct {
	GUID                    string `json:"guid"`
	Name                    string `json:"name"`
	AccountID               int    `json:"accountId"`
	Description             string `json:"description"`
	UpdatedAt               nrTime `json:"updatedAt"`
	SecureCredentialSummary *struct {
		MonitorCount        int `json:"monitorCount"`
		FailingMonitorCount int `json:"failingMonitorCount"`
	} `json:"secureCredentialSummary"`
}

const syntheticMonitorsQuery = `query($query: String!, $cursor: String) {
  actor { entitySearch(query: $query) {
    results(cursor: $cursor) {
      nextCursor
      entities {
        guid
        name
        accountId
        tags { key values }
        ... on SyntheticMonitorEntityOutline {
          monitorId
          monitorType
          monitoredUrl
          period
          monitorSummary { status successRate locationsFailing locationsRunning }
        }
      }
    }
  } }
}`

// secureCredentialsQuery selects no value: New Relic never returns a secure
// credential's value through the API, and the entity carries only its key.
const secureCredentialsQuery = `query($query: String!, $cursor: String) {
  actor { entitySearch(query: $query) {
    results(cursor: $cursor) {
      nextCursor
      entities {
        guid
        name
        accountId
        ... on SecureCredentialEntityOutline {
          description
          updatedAt
          secureCredentialSummary { monitorCount failingMonitorCount }
        }
      }
    }
  } }
}`

func syntheticsSearch(entityType string, accountID int) string {
	return "domain = 'SYNTH' AND type = '" + entityType + "' AND accountId = " + strconv.Itoa(accountID)
}

// searchEntities walks one entity search and decodes every entity into T.
func searchEntities[T any](ctx context.Context, client *connection.Client, what, query, search string) ([]T, error) {
	var out []T
	err := walkPages(what, func(cursor string) (string, error) {
		var resp struct {
			Actor struct {
				EntitySearch struct {
					Results struct {
						NextCursor string `json:"nextCursor"`
						Entities   []T    `json:"entities"`
					} `json:"results"`
				} `json:"entitySearch"`
			} `json:"actor"`
		}
		vars := cursorVars(cursor, map[string]any{"query": search})
		if err := client.Query(ctx, query, vars, &resp); err != nil {
			return "", err
		}
		out = append(out, resp.Actor.EntitySearch.Results.Entities...)
		return resp.Actor.EntitySearch.Results.NextCursor, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func fetchSyntheticMonitors(ctx context.Context, client *connection.Client, accountID int) ([]apiSyntheticMonitor, error) {
	return searchEntities[apiSyntheticMonitor](ctx, client, "synthetic monitors", syntheticMonitorsQuery, syntheticsSearch("MONITOR", accountID))
}

func fetchSecureCredentials(ctx context.Context, client *connection.Client, accountID int) ([]apiSecureCredential, error) {
	return searchEntities[apiSecureCredential](ctx, client, "secure credentials", secureCredentialsQuery, syntheticsSearch("SECURE_CRED", accountID))
}

func cachedSyntheticMonitors(runtime *plugin.Runtime) ([]apiSyntheticMonitor, error) {
	return memoized(runtime, "syntheticMonitors", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiSyntheticMonitor, error) {
		return fetchSyntheticMonitors(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedSecureCredentials(runtime *plugin.Runtime) ([]apiSecureCredential, error) {
	return memoized(runtime, "secureCredentials", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiSecureCredential, error) {
		return fetchSecureCredentials(ctx, conn.Client(), conn.AccountID())
	})
}

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

// tagValues returns the values of one tag key, or an empty list.
func tagValues(tags []apiEntityTag, key string) []string {
	for _, t := range tags {
		if t.Key == key {
			return t.Values
		}
	}
	return nil
}

// firstTagValue returns the first value of one tag key, or the empty string.
func firstTagValue(tags []apiEntityTag, key string) string {
	values := tagValues(tags, key)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// monitorRuntime reads the runtime a monitor runs on from its entity tags. A
// monitor tagged legacyRuntime=true reports no runtime type or version, since
// the tags left on it describe nothing that still runs; this is how the
// Terraform provider reads them as well.
func monitorRuntime(tags []apiEntityTag) (legacy bool, runtimeType, runtimeVersion string) {
	for _, v := range tagValues(tags, "legacyRuntime") {
		if v == "true" {
			return true, "", ""
		}
	}
	return false, firstTagValue(tags, "runtimeType"), firstTagValue(tags, "runtimeTypeVersion")
}

func tagsDict(tags []apiEntityTag) map[string]any {
	res := make(map[string]any, len(tags))
	for _, t := range tags {
		res[t.Key] = stringsToAny(t.Values)
	}
	return res
}

func stringsToAny(in []string) []any {
	res := make([]any, 0, len(in))
	for _, s := range in {
		res = append(res, s)
	}
	return res
}

// sanitizeMonitoredURL drops the parts of a URL that can carry a secret: user
// information, the query string and the fragment. A value that does not parse
// as an absolute URL is dropped entirely rather than reported verbatim, since
// nothing can then be said about which part of it is safe.
func sanitizeMonitoredURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return clean.String()
}

// -----------------------------------------------------------------------------
// synthetic monitor
// -----------------------------------------------------------------------------

type mqlNewrelicSyntheticMonitorInternal struct {
	cachedAccountID int
}

// monitorSummaryData renders the monitor summary fields. A monitor New Relic
// reports no summary for gets typed nulls for all four, so a missing summary is
// not read as an empty status and zero failing locations.
func monitorSummaryData(m apiSyntheticMonitor) (status, successRate, failing, running *llx.RawData) {
	status = &llx.RawData{Type: types.String}
	successRate = &llx.RawData{Type: types.Float}
	failing = &llx.RawData{Type: types.Int}
	running = &llx.RawData{Type: types.Int}
	if m.MonitorSummary == nil {
		return status, successRate, failing, running
	}
	status = llx.StringData(m.MonitorSummary.Status)
	if m.MonitorSummary.SuccessRate != nil {
		successRate = llx.FloatData(*m.MonitorSummary.SuccessRate)
	}
	failing = llx.IntData(int64(m.MonitorSummary.LocationsFailing))
	running = llx.IntData(int64(m.MonitorSummary.LocationsRunning))
	return status, successRate, failing, running
}

func newSyntheticMonitorResource(runtime *plugin.Runtime, m apiSyntheticMonitor) (*mqlNewrelicSyntheticMonitor, error) {
	status, successRate, failing, running := monitorSummaryData(m)

	legacy, runtimeType, runtimeVersion := monitorRuntime(m.Tags)

	res, err := CreateResource(runtime, "newrelic.syntheticMonitor", map[string]*llx.RawData{
		"__id":               llx.StringData("syntheticMonitor/" + m.GUID),
		"id":                 llx.StringData(m.MonitorID),
		"guid":               llx.StringData(m.GUID),
		"name":               llx.StringData(m.Name),
		"type":               llx.StringData(m.MonitorType),
		"status":             status,
		"periodMinutes":      llx.IntData(int64(m.Period)),
		"uri":                llx.StringData(sanitizeMonitoredURL(m.MonitoredURL)),
		"locationsPublic":    llx.ArrayData(stringsToAny(tagValues(m.Tags, "publicLocation")), types.String),
		"legacyRuntime":      llx.BoolData(legacy),
		"runtimeType":        llx.StringData(runtimeType),
		"runtimeTypeVersion": llx.StringData(runtimeVersion),
		"scriptLanguage":     llx.StringData(firstTagValue(m.Tags, "scriptLanguage")),
		"successRate":        successRate,
		"locationsFailing":   failing,
		"locationsRunning":   running,
		"tags":               llx.DictData(tagsDict(m.Tags)),
	})
	if err != nil {
		return nil, err
	}
	mqlMonitor := res.(*mqlNewrelicSyntheticMonitor)
	mqlMonitor.cachedAccountID = m.AccountID
	return mqlMonitor, nil
}

func (r *mqlNewrelic) syntheticMonitors() ([]any, error) {
	list, err := cachedSyntheticMonitors(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, m := range list {
		mqlMonitor, err := newSyntheticMonitorResource(r.MqlRuntime, m)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlMonitor)
	}
	return res, nil
}

// initNewrelicSyntheticMonitor resolves a monitor selected by id or guid
// against the account's monitor list.
func initNewrelicSyntheticMonitor(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.syntheticMonitor", []string{"id", "guid"}, cachedSyntheticMonitors,
		func(m apiSyntheticMonitor, key string) string {
			if key == "guid" {
				return m.GUID
			}
			return m.MonitorID
		},
		func(m apiSyntheticMonitor) (plugin.Resource, error) { return newSyntheticMonitorResource(runtime, m) })
}

func (r *mqlNewrelicSyntheticMonitor) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccountOrConnected(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}

// -----------------------------------------------------------------------------
// secure credential
// -----------------------------------------------------------------------------

type mqlNewrelicSecureCredentialInternal struct {
	cachedAccountID int
}

// credentialSummaryData renders the credential usage counts, or typed nulls
// when New Relic reports no summary, so a missing summary is not read as an
// unused credential.
func credentialSummaryData(c apiSecureCredential) (monitors, failing *llx.RawData) {
	if c.SecureCredentialSummary == nil {
		return &llx.RawData{Type: types.Int}, &llx.RawData{Type: types.Int}
	}
	return llx.IntData(int64(c.SecureCredentialSummary.MonitorCount)),
		llx.IntData(int64(c.SecureCredentialSummary.FailingMonitorCount))
}

func newSecureCredentialResource(runtime *plugin.Runtime, c apiSecureCredential) (*mqlNewrelicSecureCredential, error) {
	monitors, failing := credentialSummaryData(c)

	res, err := CreateResource(runtime, "newrelic.secureCredential", map[string]*llx.RawData{
		"__id":                llx.StringData("secureCredential/" + c.GUID),
		"key":                 llx.StringData(c.Name),
		"guid":                llx.StringData(c.GUID),
		"description":         llx.StringData(c.Description),
		"updatedAt":           llx.TimeDataPtr(c.UpdatedAt.Time()),
		"monitorCount":        monitors,
		"failingMonitorCount": failing,
	})
	if err != nil {
		return nil, err
	}
	mqlCred := res.(*mqlNewrelicSecureCredential)
	mqlCred.cachedAccountID = c.AccountID
	return mqlCred, nil
}

func (r *mqlNewrelic) secureCredentials() ([]any, error) {
	list, err := cachedSecureCredentials(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, c := range list {
		mqlCred, err := newSecureCredentialResource(r.MqlRuntime, c)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCred)
	}
	return res, nil
}

// initNewrelicSecureCredential resolves a credential selected by key against
// the account's credential list.
func initNewrelicSecureCredential(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initFromCache(runtime, args, "newrelic.secureCredential", []string{"key"}, cachedSecureCredentials,
		func(c apiSecureCredential, _ string) string { return c.Name },
		func(c apiSecureCredential) (plugin.Resource, error) { return newSecureCredentialResource(runtime, c) })
}

func (r *mqlNewrelicSecureCredential) account() (*mqlNewrelicAccount, error) {
	account, found, err := resolveAccountOrConnected(r.MqlRuntime, r.cachedAccountID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Account.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return account, nil
}
