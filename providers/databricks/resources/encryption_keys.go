// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"slices"

	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func (r *mqlDatabricks) customerManagedKeys() ([]any, error) {
	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	keys, err := acc.EncryptionKeys.List(context.Background())
	if err != nil {
		return nil, err
	}

	out := []any{}
	for i := range keys {
		res, err := newMqlDatabricksCustomerManagedKey(r.MqlRuntime, keys[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// newMqlDatabricksCustomerManagedKey maps a customer-managed encryption key to
// its resource. Shared by the list path and the init lookup so a key hydrated
// by id carries the same fields as a listed one.
func newMqlDatabricksCustomerManagedKey(runtime *plugin.Runtime, k provisioning.CustomerManagedKey) (*mqlDatabricksCustomerManagedKey, error) {
	useCases := make([]any, 0, len(k.UseCases))
	for _, uc := range k.UseCases {
		useCases = append(useCases, string(uc))
	}

	ids := customerManagedKeyIdentifiers(k)
	res, err := CreateResource(runtime, "databricks.customerManagedKey", map[string]*llx.RawData{
		"__id":                      llx.StringData("databricks.customerManagedKey/" + k.CustomerManagedKeyId),
		"id":                        llx.StringData(k.CustomerManagedKeyId),
		"useCases":                  llx.ArrayData(useCases, types.String),
		"creationTime":              llx.TimeDataPtr(epochMsTime(k.CreationTime)),
		"keyArn":                    llx.StringData(ids.keyArn),
		"keyAlias":                  llx.StringData(ids.keyAlias),
		"keyRegion":                 llx.StringData(ids.keyRegion),
		"reuseKeyForClusterVolumes": llx.BoolDataPtr(reuseKeyForClusterVolumes(k)),
		"kmsKeyId":                  llx.StringData(ids.kmsKeyId),
		"keyVaultUri":               llx.StringData(ids.keyVaultUri),
		"keyName":                   llx.StringData(ids.keyName),
		"keyVersion":                llx.StringData(ids.keyVersion),
		"keyVaultTenantId":          llx.StringData(ids.keyVaultTenantId),
		"diskEncryptionSetId":       llx.StringData(ids.diskEncryptionSetId),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDatabricksCustomerManagedKey), nil
}

// initDatabricksCustomerManagedKey resolves a single customer-managed key by id
// so typed references (such as databricks.workspace.storageCustomerManagedKey)
// can hydrate a full key from just its id.
func initDatabricksCustomerManagedKey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	idRaw, ok := args["id"]
	if !ok {
		return args, nil, nil
	}
	id, _ := idRaw.Value.(string)
	if id == "" {
		return nil, nil, fmt.Errorf("databricks.customerManagedKey requires a non-empty id")
	}

	acc, err := accountClient(runtime)
	if err != nil {
		return nil, nil, err
	}
	key, err := acc.EncryptionKeys.GetByCustomerManagedKeyId(context.Background(), id)
	if err != nil {
		return nil, nil, err
	}
	res, err := newMqlDatabricksCustomerManagedKey(runtime, *key)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

// cmkIdentifiers holds the cloud-specific identifiers of a customer-managed
// key. Only the fields of the key's own cloud are set; the rest stay empty.
type cmkIdentifiers struct {
	keyArn, keyAlias, keyRegion                                             string
	kmsKeyId                                                                string
	keyVaultUri, keyName, keyVersion, keyVaultTenantId, diskEncryptionSetId string
}

func customerManagedKeyIdentifiers(k provisioning.CustomerManagedKey) cmkIdentifiers {
	var ids cmkIdentifiers
	if k.AwsKeyInfo != nil {
		ids.keyArn = k.AwsKeyInfo.KeyArn
		ids.keyAlias = k.AwsKeyInfo.KeyAlias
		ids.keyRegion = k.AwsKeyInfo.KeyRegion
	}
	if k.AzureKeyInfo != nil {
		ids.keyVaultUri = k.AzureKeyInfo.KeyVaultUri
		ids.keyName = k.AzureKeyInfo.KeyName
		ids.keyVersion = k.AzureKeyInfo.Version
		ids.keyVaultTenantId = k.AzureKeyInfo.TenantId
		ids.diskEncryptionSetId = k.AzureKeyInfo.DiskEncryptionSetId
	}
	if k.GcpKeyInfo != nil {
		ids.kmsKeyId = k.GcpKeyInfo.KmsKeyId
	}
	return ids
}

// reuseKeyForClusterVolumes reports whether an AWS storage key also encrypts
// cluster EBS volumes. The account API treats an omitted
// reuse_key_for_cluster_volumes as true, so only an explicit false turns it
// off; the SDK records an explicit false in ForceSendFields. Returns nil for
// non-AWS keys and for AWS keys without the STORAGE use case, where the
// setting does not apply.
func reuseKeyForClusterVolumes(k provisioning.CustomerManagedKey) *bool {
	if k.AwsKeyInfo == nil || !slices.Contains(k.UseCases, provisioning.KeyUseCaseStorage) {
		return nil
	}
	v := k.AwsKeyInfo.ReuseKeyForClusterVolumes ||
		!slices.Contains(k.AwsKeyInfo.ForceSendFields, "ReuseKeyForClusterVolumes")
	return &v
}
