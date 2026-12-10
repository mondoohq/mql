// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"encoding/json"
	"sort"
	"strings"
)

// msalAccount declares only the keys of an MSAL account record that are read.
type msalAccount struct {
	HomeAccountID string `json:"home_account_id"`
	Realm         string `json:"realm"`
	Username      string `json:"username"`
}

// AzureTokenCache is a parsed `~/.azure/msal_token_cache.json`. Of
// RefreshToken only the map keys are decoded; every token record decodes
// into an empty struct and is discarded. AccessToken, IdToken and
// AppMetadata are not declared.
type AzureTokenCache struct {
	Account      map[string]msalAccount `json:"Account"`
	RefreshToken map[string]struct{}    `json:"RefreshToken"`
}

// ParseAzureTokenCache reads `~/.azure/msal_token_cache.json`, the
// plaintext token cache of the Azure CLI.
func ParseAzureTokenCache(data []byte) (*AzureTokenCache, error) {
	var c AzureTokenCache
	if err := json.Unmarshal(stripBOM(data), &c); err != nil {
		return nil, jsonError(KindAzureCLI, err)
	}
	return &c, nil
}

// hasRefreshToken reports whether the cache holds a refresh token of the
// account: one whose key starts with the account's home_account_id. A
// refresh token is not bound to a tenant, so one serves every tenant the
// account is in.
func (c *AzureTokenCache) hasRefreshToken(homeAccountID string) bool {
	if homeAccountID == "" {
		return false
	}
	prefix := strings.ToLower(homeAccountID) + "-"
	for rt := range c.RefreshToken {
		if strings.HasPrefix(strings.ToLower(rt), prefix) {
			return true
		}
	}
	return false
}

// userHasRefreshToken reports whether any account record of the user name
// has a refresh token.
func (c *AzureTokenCache) userHasRefreshToken(username string) bool {
	for _, a := range c.Account {
		if strings.EqualFold(a.Username, username) && c.hasRefreshToken(a.HomeAccountID) {
			return true
		}
	}
	return false
}

// azureSubscription is what is kept of one subscription of the profile.
type azureSubscription struct {
	ID       string `json:"id"`
	TenantID string `json:"tenantId"`
	User     struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"user"`
}

// AzureProfile is a parsed `~/.azure/azureProfile.json`. The file holds no
// secret.
type AzureProfile struct {
	Subscriptions []azureSubscription `json:"subscriptions"`
}

// ParseAzureProfile reads `~/.azure/azureProfile.json`.
func ParseAzureProfile(data []byte) (*AzureProfile, error) {
	var p AzureProfile
	if err := json.Unmarshal(stripBOM(data), &p); err != nil {
		return nil, jsonError(KindAzureCLI, err)
	}
	return &p, nil
}

// azureServicePrincipal declares only the keys of a service principal entry
// that are read. certificate is the path of a certificate file with its
// private key.
type azureServicePrincipal struct {
	ClientID        string  `json:"client_id"`
	Tenant          string  `json:"tenant"`
	ClientSecret    present `json:"client_secret"`
	Certificate     present `json:"certificate"`
	ClientAssertion present `json:"client_assertion"`
}

func (s azureServicePrincipal) hasSecret() bool {
	return bool(s.ClientSecret) || bool(s.Certificate) || bool(s.ClientAssertion)
}

// AzureServicePrincipals is a parsed
// `~/.azure/service_principal_entries.json`.
type AzureServicePrincipals struct {
	entries []azureServicePrincipal
}

// ParseAzureServicePrincipals reads
// `~/.azure/service_principal_entries.json`, where the Azure CLI keeps the
// credential of each service principal that signed in.
func ParseAzureServicePrincipals(data []byte) (*AzureServicePrincipals, error) {
	var s AzureServicePrincipals
	if err := json.Unmarshal(stripBOM(data), &s.entries); err != nil {
		return nil, jsonError(KindAzureCLI, err)
	}
	return &s, nil
}

// AzureFiles is what was read of the Azure CLI's files. A nil parsed file
// with a nil error is absent. CacheErr and ServicePrincipalsErr are set
// when the file exists and could not be evaluated: it is encrypted, or
// it does not parse.
type AzureFiles struct {
	ProfilePath string
	Profile     *AzureProfile

	CachePath string
	Cache     *AzureTokenCache
	CacheErr  error

	ServicePrincipalsPath string
	ServicePrincipals     *AzureServicePrincipals
	ServicePrincipalsErr  error
}

// AzureEntries returns one entry per identity and subscription of the
// Azure CLI: the signed-in user or service principal as principal, the
// subscription as account, and the tenant.
//
// Each subscription of the profile is one entry. hasSecret is true for a
// user with a cached refresh token and for a service principal with a
// stored secret, certificate or assertion. Cached users and stored service
// principals that no subscription names follow, with no account. When the
// file that decides hasSecret could not be evaluated, the entry carries
// that error instead.
func AzureEntries(f AzureFiles) []Entry {
	res := []Entry{}
	users := map[string]bool{}
	principals := map[string]bool{}
	seen := map[string]bool{}

	if f.Profile != nil {
		for i, s := range f.Profile.Subscriptions {
			e := Entry{
				Kind:      KindAzureCLI,
				File:      f.ProfilePath,
				Principal: identifier(s.User.Name),
				Account:   guid(s.ID),
				Tenant:    guid(s.TenantID),
			}
			e.Key = "subscription/" + entryKey("", e.Account, i) + "/" + e.Tenant
			if seen[e.Key] {
				continue
			}
			seen[e.Key] = true

			if strings.EqualFold(s.User.Type, "servicePrincipal") {
				principals[strings.ToLower(s.User.Name+"/"+s.TenantID)] = true
				switch {
				case f.ServicePrincipalsErr != nil:
					e.HasSecretErr = f.ServicePrincipalsErr
				case f.ServicePrincipals != nil:
					for _, sp := range f.ServicePrincipals.entries {
						if strings.EqualFold(sp.ClientID, s.User.Name) && strings.EqualFold(sp.Tenant, s.TenantID) {
							e.HasSecret = e.HasSecret || sp.hasSecret()
						}
					}
				}
			} else {
				users[strings.ToLower(s.User.Name)] = true
				switch {
				case f.CacheErr != nil:
					e.HasSecretErr = f.CacheErr
				case f.Cache != nil:
					e.HasSecret = f.Cache.userHasRefreshToken(s.User.Name)
				}
			}
			res = append(res, e)
		}
	}

	if f.Cache != nil {
		keys := make([]string, 0, len(f.Cache.Account))
		for k := range f.Cache.Account {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			a := f.Cache.Account[k]
			if users[strings.ToLower(a.Username)] {
				continue
			}
			e := Entry{
				Kind:      KindAzureCLI,
				File:      f.CachePath,
				Principal: identifier(a.Username),
				Tenant:    guid(a.Realm),
				HasSecret: f.Cache.hasRefreshToken(a.HomeAccountID),
			}
			e.Key = "account/" + entryKey("", e.Principal, i) + "/" + e.Tenant
			if seen[e.Key] {
				continue
			}
			seen[e.Key] = true
			res = append(res, e)
		}
	}

	if f.ServicePrincipals != nil {
		for i, sp := range f.ServicePrincipals.entries {
			if principals[strings.ToLower(sp.ClientID+"/"+sp.Tenant)] {
				continue
			}
			e := Entry{
				Kind:      KindAzureCLI,
				File:      f.ServicePrincipalsPath,
				Principal: identifier(sp.ClientID),
				Tenant:    guid(sp.Tenant),
				HasSecret: sp.hasSecret(),
			}
			e.Key = "service-principal/" + entryKey("", e.Principal, i) + "/" + e.Tenant
			if seen[e.Key] {
				for j := range res {
					if res[j].Key == e.Key {
						res[j].HasSecret = res[j].HasSecret || e.HasSecret
					}
				}
				continue
			}
			seen[e.Key] = true
			res = append(res, e)
		}
	}
	return res
}
