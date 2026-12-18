// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/types"
)

func (o *mqlOkta) identityProviders() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	idps, resp, err := client.IdentityProviderAPI.ListIdentityProviders(ctx).Limit(queryLimit).Execute()
	if err != nil {
		return nil, err
	}

	list := []any{}
	appendEntry := func(entries []okta.IdentityProvider) error {
		for i := range entries {
			r, err := newMqlOktaIdentityProvider(o.MqlRuntime, &entries[i])
			if err != nil {
				return err
			}
			list = append(list, r)
		}
		return nil
	}

	if err := appendEntry(idps); err != nil {
		return nil, err
	}

	for resp != nil && resp.HasNextPage() {
		var page []okta.IdentityProvider
		resp, err = resp.Next(&page)
		if err != nil {
			return nil, err
		}
		if err := appendEntry(page); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func newMqlOktaIdentityProvider(runtime *plugin.Runtime, entry *okta.IdentityProvider) (any, error) {
	protocol, err := convert.JsonToDict(entry.Protocol)
	if err != nil {
		return nil, err
	}

	policy, err := convert.JsonToDict(entry.Policy)
	if err != nil {
		return nil, err
	}

	return CreateResource(runtime, "okta.identityProvider", map[string]*llx.RawData{
		"id":          llx.StringData(oktaStr(entry.Id)),
		"name":        llx.StringData(oktaStr(entry.Name)),
		"type":        llx.StringData(oktaStr(entry.Type)),
		"status":      llx.StringData(oktaStr(entry.Status)),
		"issuerMode":  llx.StringData(oktaStr(entry.IssuerMode)),
		"protocol":    llx.DictData(protocol),
		"policy":      llx.DictData(policy),
		"created":     llx.TimeDataPtr(entry.Created),
		"lastUpdated": llx.TimeDataPtr(entry.LastUpdated),
	})
}

func (o *mqlOktaIdentityProvider) id() (string, error) {
	return "okta.identityProvider/" + o.Id.Data, o.Id.Error
}

func (o *mqlOktaIdentityProvider) signingKeys() ([]any, error) {
	if o.Id.Error != nil {
		return nil, o.Id.Error
	}
	if o.Id.Data == "" {
		return []any{}, nil
	}

	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	keys, resp, err := client.IdentityProviderSigningKeysAPI.ListIdentityProviderSigningKeys(ctx, o.Id.Data).Execute()
	if err != nil {
		return nil, err
	}

	all, err := oktaCollectPages(keys, resp)
	if err != nil {
		return nil, err
	}
	return newMqlOktaIdentityProviderKeys(o.MqlRuntime, o.Id.Data, all)
}

// identityProviderKeys lists the org-wide IdP key store: the certificates Okta
// trusts to verify what identity providers send it.
func (o *mqlOkta) identityProviderKeys() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)
	client := conn.Client()

	ctx := context.Background()
	keys, resp, err := client.IdentityProviderKeysAPI.ListIdentityProviderKeys(ctx).Limit(queryLimit).Execute()
	if err != nil {
		return nil, oktaClassifiedError(resp, err, "okta.idps.read")
	}
	all, err := oktaCollectPages(keys, resp)
	if err != nil {
		return nil, err
	}
	// A trust key belongs to the org rather than to one identity provider, and
	// several identity providers may select the same one.
	return newMqlOktaIdentityProviderKeys(o.MqlRuntime, "", all)
}

func newMqlOktaIdentityProviderKeys(runtime *plugin.Runtime, idpId string, entries []okta.IdPKeyCredential) ([]any, error) {
	list := make([]any, 0, len(entries))
	for i := range entries {
		k := entries[i]
		r, err := CreateResource(runtime, "okta.identityProvider.key", map[string]*llx.RawData{
			"identityProviderId": llx.StringData(idpId),
			"kid":                llx.StringData(oktaStr(k.Kid)),
			"status":             llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["status"])),
			"alg":                llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["alg"])),
			"kty":                llx.StringData(oktaStr(k.Kty)),
			"use":                llx.StringData(oktaStr(k.Use)),
			"keyOps":             oktaStrListDataFrom(k.AdditionalProperties["key_ops"]),
			"created":            llx.TimeDataPtr(k.Created),
			"lastUpdated":        llx.TimeDataPtr(k.LastUpdated),
			"expiresAt":          llx.TimeDataPtr(k.ExpiresAt),
			"x5c":                llx.ArrayData(convert.SliceAnyToInterface(k.X5c), types.String),
			"x5t":                llx.StringDataPtr(oktaStrPtrFrom(k.AdditionalProperties["x5t"])),
			"x5tS256":            llx.StringData(oktaStr(k.X5tS256)),
			"n":                  llx.StringData(oktaStr(k.N)),
			"e":                  llx.StringData(oktaStr(k.E)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

// identityProviderTrust reads the trust block out of the protocol dict, where
// SAML2 and X509 identity providers carry it as credentials.trust.
func identityProviderTrust(protocol any) map[string]any {
	p, ok := protocol.(map[string]any)
	if !ok {
		return nil
	}
	creds, ok := p["credentials"].(map[string]any)
	if !ok {
		return nil
	}
	trust, _ := creds["trust"].(map[string]any)
	return trust
}

// identityProviderTrustKid returns the kid of the identity provider's trust key.
func identityProviderTrustKid(protocol any) string {
	kid, _ := identityProviderTrust(protocol)["kid"].(string)
	return kid
}

// identityProviderAdditionalTrustKids returns the kids a SAML identity provider
// lists beside its trust key.
func identityProviderAdditionalTrustKids(protocol any) []string {
	list, _ := identityProviderTrust(protocol)["additionalKids"].([]any)
	return oktaStringList(list)
}

// orgIdentityProviderKeys returns the org-wide IdP key store, fetched once and
// shared by every identity provider.
func orgIdentityProviderKeys(runtime *plugin.Runtime) ([]any, error) {
	root, err := NewResource(runtime, "okta", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	keys := root.(*mqlOkta).GetIdentityProviderKeys()
	return keys.Data, keys.Error
}

// findIdentityProviderKey returns the key with the given kid, or nil.
func findIdentityProviderKey(keys []any, kid string) *mqlOktaIdentityProviderKey {
	for _, k := range keys {
		key, ok := k.(*mqlOktaIdentityProviderKey)
		if ok && key.Kid.Data == kid {
			return key
		}
	}
	return nil
}

func (o *mqlOktaIdentityProvider) trustKey() (*mqlOktaIdentityProviderKey, error) {
	if o.Protocol.Error != nil {
		return nil, o.Protocol.Error
	}
	kid := identityProviderTrustKid(o.Protocol.Data)
	if kid == "" {
		o.TrustKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	keys, err := orgIdentityProviderKeys(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if key := findIdentityProviderKey(keys, kid); key != nil {
		return key, nil
	}
	o.TrustKey.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (o *mqlOktaIdentityProvider) additionalTrustKeys() ([]any, error) {
	if o.Protocol.Error != nil {
		return nil, o.Protocol.Error
	}
	kids := identityProviderAdditionalTrustKids(o.Protocol.Data)
	if len(kids) == 0 {
		return []any{}, nil
	}
	keys, err := orgIdentityProviderKeys(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, kid := range kids {
		if key := findIdentityProviderKey(keys, kid); key != nil {
			res = append(res, key)
		}
	}
	return res, nil
}

func (o *mqlOktaIdentityProviderKey) id() (string, error) {
	return "okta.identityProvider.key/" + o.IdentityProviderId.Data + "/" + o.Kid.Data, o.Kid.Error
}
