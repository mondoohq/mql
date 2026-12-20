// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/types"
)

// --- OAuth clients -------------------------------------------------------

// oauthClientRecord leaves out secret on purpose: secrets are never read.
type oauthClientRecord struct {
	ID                     int64    `json:"id"`
	Name                   *string  `json:"name"`
	Identifier             *string  `json:"identifier"`
	Company                *string  `json:"company"`
	Description            *string  `json:"description"`
	Kind                   *string  `json:"kind"`
	Global                 zBool    `json:"global"`
	EnforceTokenExpiration zBool    `json:"enforce_token_expiration"`
	RedirectURI            zStrings `json:"redirect_uri"`
	Scopes                 []string `json:"scopes"`
	Scope                  zStrings `json:"scope"`
	UserID                 *int64   `json:"user_id"`
	CreatedAt              zTime    `json:"created_at"`
	UpdatedAt              zTime    `json:"updated_at"`
}

// scopeList prefers the scopes array and falls back to the space-separated
// scope string.
func (c oauthClientRecord) scopeList() []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	return c.Scope
}

type mqlZendeskOauthClientInternal struct {
	cacheUserID *int64
}

func (r *mqlZendesk) oauthClients() ([]any, error) {
	list, err := connection.GetList[oauthClientRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/oauth/clients", nil, "clients", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, c := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.oauthClient", map[string]*llx.RawData{
			"__id":                    llx.StringData(idString(c.ID)),
			"id":                      llx.IntData(c.ID),
			"name":                    llx.StringDataPtr(c.Name),
			"identifier":              llx.StringDataPtr(c.Identifier),
			"company":                 llx.StringDataPtr(c.Company),
			"description":             llx.StringDataPtr(c.Description),
			"kind":                    llx.StringDataPtr(c.Kind),
			"global":                  llx.BoolDataPtr(c.Global.Ptr()),
			"tokenExpirationEnforced": llx.BoolDataPtr(c.EnforceTokenExpiration.Ptr()),
			"redirectUris":            llx.ArrayData(strSliceToAny(c.RedirectURI), types.String),
			"scopes":                  llx.ArrayData(strSliceToAny(c.scopeList()), types.String),
			"createdAt":               llx.TimeDataPtr(c.CreatedAt.Time()),
			"updatedAt":               llx.TimeDataPtr(c.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		client := res.(*mqlZendeskOauthClient)
		client.cacheUserID = c.UserID
		out = append(out, client)
	}
	return out, nil
}

func (r *mqlZendeskOauthClient) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskOauthClient) user() (*mqlZendeskUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheUserID, &r.User)
}

// resolveUser resolves an optional user reference and marks the field null
// when there is none.
func resolveUser(runtime *plugin.Runtime, id *int64, field *plugin.TValue[*mqlZendeskUser]) (*mqlZendeskUser, error) {
	if id == nil || *id <= 0 {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	u, err := userByID(runtime, *id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

// --- OAuth tokens --------------------------------------------------------

// oauthTokenRecord leaves out token and refresh_token on purpose: token
// values are never read.
type oauthTokenRecord struct {
	ID                    int64    `json:"id"`
	ClientID              *int64   `json:"client_id"`
	UserID                *int64   `json:"user_id"`
	Scopes                []string `json:"scopes"`
	CreatedAt             zTime    `json:"created_at"`
	UsedAt                zTime    `json:"used_at"`
	ExpiresAt             zTime    `json:"expires_at"`
	RefreshTokenExpiresAt zTime    `json:"refresh_token_expires_at"`
}

type mqlZendeskOauthTokenInternal struct {
	cacheClientID *int64
	cacheUserID   *int64
}

func (r *mqlZendesk) oauthTokens() ([]any, error) {
	// all=true adds the tokens created in Admin Center, not only through the API.
	q := url.Values{"all": []string{"true"}}
	list, err := connection.GetList[oauthTokenRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/oauth/tokens", q, "tokens", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, t := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.oauthToken", map[string]*llx.RawData{
			"__id":                  llx.StringData(idString(t.ID)),
			"id":                    llx.IntData(t.ID),
			"scopes":                llx.ArrayData(strSliceToAny(t.Scopes), types.String),
			"createdAt":             llx.TimeDataPtr(t.CreatedAt.Time()),
			"lastUsedAt":            llx.TimeDataPtr(t.UsedAt.Time()),
			"expiresAt":             llx.TimeDataPtr(t.ExpiresAt.Time()),
			"refreshTokenExpiresAt": llx.TimeDataPtr(t.RefreshTokenExpiresAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		token := res.(*mqlZendeskOauthToken)
		token.cacheClientID = t.ClientID
		token.cacheUserID = t.UserID
		out = append(out, token)
	}
	return out, nil
}

func (r *mqlZendeskOauthToken) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskOauthToken) user() (*mqlZendeskUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheUserID, &r.User)
}

func (r *mqlZendeskOauthToken) client() (*mqlZendeskOauthClient, error) {
	if r.cacheClientID == nil {
		r.Client.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	c, err := oauthClientByID(r.MqlRuntime, *r.cacheClientID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		// A global client (an app from the marketplace) is not listed among
		// the account's own clients.
		r.Client.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

// --- webhooks ------------------------------------------------------------

// webhookRecord reads only the type and position of the authentication and
// the names of custom headers: credentials, header values and the signing
// secret are never read.
type webhookRecord struct {
	ID             string      `json:"id"`
	Name           *string     `json:"name"`
	Description    *string     `json:"description"`
	Endpoint       endpointURL `json:"endpoint"`
	HTTPMethod     *string     `json:"http_method"`
	RequestFormat  *string     `json:"request_format"`
	Status         *string     `json:"status"`
	Subscriptions  []string    `json:"subscriptions"`
	Authentication *struct {
		Type        *string `json:"type"`
		AddPosition *string `json:"add_position"`
	} `json:"authentication"`
	CustomHeaders map[string]headerName `json:"custom_headers"`
	CreatedAt     zTime                 `json:"created_at"`
	UpdatedAt     zTime                 `json:"updated_at"`
}

// headerName discards a custom header's value while decoding, so the value
// never reaches memory the provider keeps.
type headerName struct{}

func (headerName) UnmarshalJSON([]byte) error { return nil }

func (w webhookRecord) headerNames() []string {
	names := make([]string, 0, len(w.CustomHeaders))
	for k := range w.CustomHeaders {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// endpointURL keeps only the host and the scheme of a webhook endpoint while
// decoding. The rest of the URL (user info, path, query) can carry
// credentials and never reaches memory the provider keeps. An absent or
// unparseable endpoint leaves both nil.
type endpointURL struct {
	host   *string
	scheme *string
}

func (e *endpointURL) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil || s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil
	}
	h, sc := u.Host, strings.ToLower(u.Scheme)
	e.host, e.scheme = &h, &sc
	return nil
}

// endpointParts returns the host and the scheme of the endpoint.
func (w webhookRecord) endpointParts() (host, scheme *string) {
	return w.Endpoint.host, w.Endpoint.scheme
}

// statusActive maps a webhook status to active: true for active, false for
// inactive, nil when absent or unknown.
func statusActive(status *string) *bool {
	if status == nil {
		return nil
	}
	var v bool
	switch *status {
	case "active":
		v = true
	case "inactive":
		v = false
	default:
		return nil
	}
	return &v
}

func (r *mqlZendesk) webhooks() ([]any, error) {
	list, err := connection.GetList[webhookRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/webhooks", nil, "webhooks", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, w := range list {
		host, scheme := w.endpointParts()
		var authType, authPos *string
		if w.Authentication != nil {
			authType = w.Authentication.Type
			authPos = w.Authentication.AddPosition
		}
		res, err := CreateResource(r.MqlRuntime, "zendesk.webhook", map[string]*llx.RawData{
			"__id":                      llx.StringData(w.ID),
			"id":                        llx.StringData(w.ID),
			"name":                      llx.StringDataPtr(w.Name),
			"description":               llx.StringDataPtr(w.Description),
			"urlHost":                   llx.StringDataPtr(host),
			"urlScheme":                 llx.StringDataPtr(scheme),
			"httpMethod":                llx.StringDataPtr(w.HTTPMethod),
			"requestFormat":             llx.StringDataPtr(w.RequestFormat),
			"active":                    llx.BoolDataPtr(statusActive(w.Status)),
			"subscriptions":             llx.ArrayData(strSliceToAny(w.Subscriptions), types.String),
			"authenticationType":        llx.StringDataPtr(authType),
			"authenticationAddPosition": llx.StringDataPtr(authPos),
			"customHeaderNames":         llx.ArrayData(strSliceToAny(w.headerNames()), types.String),
			"createdAt":                 llx.TimeDataPtr(w.CreatedAt.Time()),
			"updatedAt":                 llx.TimeDataPtr(w.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlZendeskWebhook) id() (string, error) {
	return r.Id.Data, nil
}
