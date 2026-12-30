// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/oauth1"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- openstack.oauthConsumer ----

func (r *mqlOpenstackOauthConsumer) id() (string, error) {
	return "openstack.oauthConsumer/" + r.Id.Data, nil
}

// listOAuthConsumers reads the OAuth1 consumers registered with Keystone. A
// refusal is an error, so that it does not read as "no consumers".
func listOAuthConsumers(client *gophercloud.ServiceClient) ([]oauth1.Consumer, error) {
	pages, err := oauth1.ListConsumers(client).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return oauth1.ExtractConsumers(pages)
}

// oauthConsumerArgs maps a consumer onto the fields of openstack.oauthConsumer.
// The consumer secret (c.Secret) is deliberately not exposed.
func oauthConsumerArgs(c oauth1.Consumer) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("openstack.oauthConsumer/" + c.ID),
		"id":          llx.StringData(c.ID),
		"description": llx.StringData(c.Description),
	}
}

func (o *mqlOpenstack) oauthConsumers() ([]any, error) {
	client, err := conn(o.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	items, err := listOAuthConsumers(client)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, c := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.oauthConsumer", oauthConsumerArgs(c))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// listedOAuthConsumer returns the consumer with the given id from a consumer
// list, or nil when the list does not hold it.
func listedOAuthConsumer(list []any, id string) *mqlOpenstackOauthConsumer {
	for _, raw := range list {
		if c, ok := raw.(*mqlOpenstackOauthConsumer); ok && c.Id.Data == id {
			return c
		}
	}
	return nil
}

// ---- openstack.oauthAccessToken ----

type mqlOpenstackOauthAccessTokenInternal struct {
	// cacheUserID is the user the token was listed for. The roles of a token
	// are read under that user.
	cacheUserID            string
	cacheAuthorizingUserID string
	cacheConsumerID        string
	cacheProjectID         string

	rolesLock    sync.Mutex
	rolesFetched bool
	tokenRoles   []oauth1.AccessTokenRole
	rolesErr     error
}

func (r *mqlOpenstackOauthAccessToken) id() (string, error) {
	return "openstack.oauthAccessToken/" + r.Id.Data, nil
}

// listUserOAuthAccessTokens reads the OAuth1 access tokens a user has
// authorized. An empty user id sends no request, since it would not name a
// user. A refusal is an error, so that it does not read as "no tokens".
func listUserOAuthAccessTokens(client *gophercloud.ServiceClient, userID string) ([]oauth1.AccessToken, error) {
	if userID == "" {
		return nil, nil
	}
	pages, err := oauth1.ListAccessTokens(client, userID).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return oauth1.ExtractAccessTokens(pages)
}

// listOAuthAccessTokenRoles reads the roles an access token carries. A refusal
// is an error, so that it does not read as "a token without roles".
func listOAuthAccessTokenRoles(client *gophercloud.ServiceClient, userID, tokenID string) ([]oauth1.AccessTokenRole, error) {
	if userID == "" || tokenID == "" {
		return nil, nil
	}
	pages, err := oauth1.ListAccessTokenRoles(client, userID, tokenID).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return oauth1.ExtractAccessTokenRoles(pages)
}

// oauthAccessTokenArgs maps an access token onto the fields of
// openstack.oauthAccessToken. now is the time the expiry is judged against.
func oauthAccessTokenArgs(t oauth1.AccessToken, now time.Time) map[string]*llx.RawData {
	var expiresAt time.Time
	if t.ExpiresAt != nil {
		expiresAt = *t.ExpiresAt
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData("openstack.oauthAccessToken/" + t.ID),
		"id":        llx.StringData(t.ID),
		"expiresAt": llx.TimeDataPtr(timePtr(expiresAt)),
		"expired":   llx.BoolDataPtr(expiredAt(expiresAt, now)),
	}
}

// accessTokenRoleNamesAndIDs splits the roles of an access token into their
// names and their ids. A role without an id cannot be resolved and is left out
// of the ids.
func accessTokenRoleNamesAndIDs(roles []oauth1.AccessTokenRole) (names, ids []string) {
	names = make([]string, 0, len(roles))
	ids = make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, role.Name)
		if role.ID != "" {
			ids = append(ids, role.ID)
		}
	}
	return names, ids
}

func (r *mqlOpenstackUser) oauthAccessTokens() ([]any, error) {
	client, err := conn(r.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	items, err := listUserOAuthAccessTokens(client, r.Id.Data)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]any, 0, len(items))
	for _, t := range items {
		res, err := CreateResource(r.MqlRuntime, "openstack.oauthAccessToken", oauthAccessTokenArgs(t, now))
		if err != nil {
			return nil, err
		}
		mqlToken := res.(*mqlOpenstackOauthAccessToken)
		mqlToken.cacheUserID = r.Id.Data
		mqlToken.cacheAuthorizingUserID = t.AuthorizingUserID
		mqlToken.cacheConsumerID = t.ConsumerID
		mqlToken.cacheProjectID = t.ProjectID
		out = append(out, mqlToken)
	}
	return out, nil
}

// consumer resolves the consumer through the consumer list the connection
// already holds. A refused list is an error; a consumer the list does not
// hold is null.
func (r *mqlOpenstackOauthAccessToken) consumer() (*mqlOpenstackOauthConsumer, error) {
	null := func() (*mqlOpenstackOauthConsumer, error) {
		r.Consumer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if r.cacheConsumerID == "" {
		return null()
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetOauthConsumers()
	if list.Error != nil {
		return nil, list.Error
	}
	if c := listedOAuthConsumer(list.Data, r.cacheConsumerID); c != nil {
		return c, nil
	}
	return null()
}

func (r *mqlOpenstackOauthAccessToken) authorizingUser() (*mqlOpenstackUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheAuthorizingUserID, &r.AuthorizingUser)
}

func (r *mqlOpenstackOauthAccessToken) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

// fetchRoles reads the roles of the token once for roleNames and roles.
func (r *mqlOpenstackOauthAccessToken) fetchRoles() ([]oauth1.AccessTokenRole, error) {
	r.rolesLock.Lock()
	defer r.rolesLock.Unlock()
	if r.rolesFetched {
		return r.tokenRoles, r.rolesErr
	}
	r.rolesFetched = true
	client, err := conn(r.MqlRuntime).IdentityClient()
	if err != nil {
		r.rolesErr = err
		return nil, err
	}
	r.tokenRoles, r.rolesErr = listOAuthAccessTokenRoles(client, r.cacheUserID, r.Id.Data)
	return r.tokenRoles, r.rolesErr
}

func (r *mqlOpenstackOauthAccessToken) roleNames() ([]any, error) {
	roles, err := r.fetchRoles()
	if err != nil {
		return nil, err
	}
	names, _ := accessTokenRoleNamesAndIDs(roles)
	return stringSlice(names), nil
}

func (r *mqlOpenstackOauthAccessToken) roles() ([]any, error) {
	roles, err := r.fetchRoles()
	if err != nil {
		return nil, err
	}
	_, ids := accessTokenRoleNamesAndIDs(roles)
	return rolesByID(r.MqlRuntime, ids)
}
