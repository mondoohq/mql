// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/azure/connection"
)

// keyVaultKeyURI builds the canonical Key Vault key identifier from the parts
// ARM reports on a resource's customer-managed-key settings.
//
// ARM returns the vault URI WITH a trailing slash
// ("https://myvault.vault.azure.net/"), so appending "/keys/" naively yields a
// doubled separator that parseKeyVaultId's regex rejects -- the key then reads
// as an error on exactly the resources that use a customer-managed key. Trim
// the separator rather than assuming ARM's shape.
//
// Returns "" when either required part is missing, which callers surface as a
// null reference rather than a broken URI.
func keyVaultKeyURI(vaultURI, keyName, keyVersion string) string {
	vaultURI = strings.TrimSuffix(strings.TrimSpace(vaultURI), "/")
	keyName = strings.TrimSpace(keyName)
	if vaultURI == "" || keyName == "" {
		return ""
	}
	uri := vaultURI + "/keys/" + keyName
	if keyVersion = strings.TrimSpace(keyVersion); keyVersion != "" {
		uri += "/" + keyVersion
	}
	return uri
}

// newKeyVaultKeyResource creates a typed azure.subscription.keyVaultService.key
// reference from a Key Vault key URI (e.g. https://myvault.vault.azure.net/keys/mykey/version).
// Returns nil resource if keyURI is empty.
func newKeyVaultKeyResource(runtime *plugin.Runtime, keyURI string) (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	if keyURI == "" {
		return nil, nil
	}

	// Use NewResource so that if the key is already cached it gets reused, and
	// so initAzureSubscriptionKeyVaultServiceKey resolves the rest of the key.
	// The KID field is the canonical identifier for key vault keys.
	//
	// managed and tags used to be passed as literals here. Nothing had read
	// them, so a certificate-backed key reported managed: false and every key
	// reached this way reported no tags -- both as fact.
	mqlKey, err := NewResource(runtime, "azure.subscription.keyVaultService.key",
		map[string]*llx.RawData{
			"kid": llx.StringData(keyURI),
		})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAzureSubscriptionKeyVaultServiceKey), nil
}

// newKeyVaultSecretResource creates a typed azure.subscription.keyVaultService.secret
// reference from a Key Vault secret URI (e.g. https://myvault.vault.azure.net/secrets/mysecret/version).
// Returns nil resource if secretURI is empty.
func newKeyVaultSecretResource(runtime *plugin.Runtime, secretURI string) (*mqlAzureSubscriptionKeyVaultServiceSecret, error) {
	if secretURI == "" {
		return nil, nil
	}

	// Use NewResource so that if the secret is already cached it gets reused, and
	// so initAzureSubscriptionKeyVaultServiceSecret resolves the rest of it.
	// The id field (the secret URI) is the canonical identifier for key vault secrets.
	mqlSecret, err := NewResource(runtime, "azure.subscription.keyVaultService.secret",
		map[string]*llx.RawData{
			"id": llx.StringData(secretURI),
		})
	if err != nil {
		return nil, err
	}
	return mqlSecret.(*mqlAzureSubscriptionKeyVaultServiceSecret), nil
}

// newKeyVaultVaultResource resolves a typed azure.subscription.keyVaultService.vault
// reference from the vault's ARM resource ID through the subscription's vault
// list. An empty ID sets field to null.
func newKeyVaultVaultResource(runtime *plugin.Runtime, vaultID string, field *plugin.TValue[*mqlAzureSubscriptionKeyVaultServiceVault]) (*mqlAzureSubscriptionKeyVaultServiceVault, error) {
	if vaultID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "azure.subscription.keyVaultService.vault",
		map[string]*llx.RawData{"id": llx.StringData(vaultID)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureSubscriptionKeyVaultServiceVault), nil
}

// keyVaultNameFromVaultURL returns the vault name of a vault URL such as
// https://myvault.vault.azure.net/, or "" when the URL does not point at a key
// vault.
func keyVaultNameFromVaultURL(vaultURL string) string {
	name, rest, found := strings.Cut(endpointHostname(vaultURL), ".")
	if !found || !strings.HasPrefix(rest, "vault.") {
		return ""
	}
	return name
}

// keyVaultNameFromKeyURL returns the vault name of a Key Vault key URL such as
// https://myvault.vault.azure.net/keys/mykey/<version>, or "" when the URL
// does not point at a key vault.
func keyVaultNameFromKeyURL(keyURL string) string {
	u, err := url.Parse(keyURL)
	if err != nil || u.Scheme != "https" {
		return ""
	}
	name, rest, found := strings.Cut(u.Hostname(), ".")
	if !found || !strings.HasPrefix(rest, "vault.") || !strings.HasPrefix(u.Path, "/keys/") {
		return ""
	}
	return name
}

// keyVaultByName finds a vault of the subscription by name in the vault list.
// A vault in another subscription is not in that list and resolves to null.
func keyVaultByName(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlAzureSubscriptionKeyVaultServiceVault]) (*mqlAzureSubscriptionKeyVaultServiceVault, error) {
	if name != "" {
		conn := runtime.Connection.(*connection.AzureConnection)
		res, err := NewResource(runtime, "azure.subscription.keyVaultService", map[string]*llx.RawData{
			"subscriptionId": llx.StringData(conn.SubId()),
		})
		if err != nil {
			return nil, err
		}
		vaults := res.(*mqlAzureSubscriptionKeyVaultService).GetVaults()
		if vaults.Error != nil {
			return nil, vaults.Error
		}
		for _, v := range vaults.Data {
			vault := v.(*mqlAzureSubscriptionKeyVaultServiceVault)
			if strings.EqualFold(vault.VaultName.Data, name) {
				return vault, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// keyVaultKeyURIs builds the key identifiers of a list of customer-managed
// key references, skipping the ones without a vault URI or key name.
func keyVaultKeyURIs[T any](refs []*T, parts func(*T) (vaultURI, keyName, keyVersion *string)) []string {
	res := []string{}
	for _, ref := range refs {
		if ref == nil {
			continue
		}
		vaultURI, keyName, keyVersion := parts(ref)
		if uri := keyVaultKeyURI(convert.ToValue(vaultURI), convert.ToValue(keyName), convert.ToValue(keyVersion)); uri != "" {
			res = append(res, uri)
		}
	}
	return res
}

// keyVaultKeyResources resolves a list of key identifiers to typed keys.
func keyVaultKeyResources(runtime *plugin.Runtime, keyURIs []string) ([]any, error) {
	res := make([]any, 0, len(keyURIs))
	for _, uri := range keyURIs {
		key, err := newKeyVaultKeyResource(runtime, uri)
		if err != nil {
			return nil, err
		}
		res = append(res, key)
	}
	return res, nil
}

// keyVaultKeyField resolves a singular key accessor from a key identifier. An
// empty identifier sets field to null.
func keyVaultKeyField(runtime *plugin.Runtime, keyURI string, field *plugin.TValue[*mqlAzureSubscriptionKeyVaultServiceKey]) (*mqlAzureSubscriptionKeyVaultServiceKey, error) {
	if keyURI == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newKeyVaultKeyResource(runtime, keyURI)
}
