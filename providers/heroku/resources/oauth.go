// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlHerokuOauthAuthorizationInternal struct {
	clientID          string
	clientName        string
	clientRedirectURI string
}

// newHerokuOAuthAuthorization reads the metadata of an authorization. The
// access, refresh and grant tokens the API returns are never copied.
func newHerokuOAuthAuthorization(runtime *plugin.Runtime, a *heroku.OAuthAuthorization) (*mqlHerokuOauthAuthorization, error) {
	expiresAt := llx.NilData
	if a.AccessToken != nil && a.AccessToken.ExpiresIn != nil {
		expiresAt = llx.TimeData(accessTokenExpiresAt(time.Now(), *a.AccessToken.ExpiresIn))
	}
	scope := a.Scope
	if scope == nil {
		scope = []string{}
	}
	obj, err := CreateResource(runtime, "heroku.oauthAuthorization", map[string]*llx.RawData{
		"__id":                 llx.StringData(a.ID),
		"id":                   llx.StringData(a.ID),
		"description":          llx.StringData(a.Description),
		"scopes":               llx.ArrayData(strSliceToAny(scope), types.String),
		"accessTokenExpiresAt": expiresAt,
		"createdAt":            timeData(a.CreatedAt),
		"updatedAt":            timeData(a.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	auth := obj.(*mqlHerokuOauthAuthorization)
	if a.Client != nil {
		auth.clientID = a.Client.ID
		auth.clientName = a.Client.Name
		auth.clientRedirectURI = a.Client.RedirectURI
	}
	return auth, nil
}

// accessTokenExpiresAt turns the API's seconds-until-expiry, counted from
// when the list was read, into a point in time.
func accessTokenExpiresAt(readAt time.Time, expiresIn int) time.Time {
	return readAt.Add(time.Duration(expiresIn) * time.Second).UTC().Truncate(time.Second)
}

// client resolves the client through the account's own client list. A client
// someone else registered is built from what the authorization carries. When
// the list could not be read, the fields only the list has return its error.
func (r *mqlHerokuOauthAuthorization) client() (*mqlHerokuOauthClient, error) {
	if r.clientID == "" {
		r.Client.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	unknown := llx.NilData
	if clients := root.GetOauthClients(); clients.Error != nil {
		unknown = &llx.RawData{Error: clients.Error}
	} else {
		for _, x := range clients.Data {
			if c := x.(*mqlHerokuOauthClient); c.Id.Data == r.clientID {
				return c, nil
			}
		}
	}
	redirectScheme, redirectHost := urlParts(r.clientRedirectURI)
	obj, err := CreateResource(r.MqlRuntime, "heroku.oauthClient", map[string]*llx.RawData{
		"__id":              llx.StringData(r.clientID),
		"id":                llx.StringData(r.clientID),
		"name":              llx.StringData(r.clientName),
		"redirectUrlScheme": stringData(redirectScheme),
		"redirectUrlHost":   stringData(redirectHost),
		"ignoresDelinquent": unknown,
		"createdAt":         unknown,
		"updatedAt":         unknown,
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlHerokuOauthClient), nil
}
