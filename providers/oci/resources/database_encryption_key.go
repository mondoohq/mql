// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/database"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// adbEncryptionKey is one Autonomous Database encryption key, decoded from
// the SDK's polymorphic key details into the provider name and the arguments
// of an oci.database.autonomousDatabase.encryptionKeyDetails resource.
type adbEncryptionKey struct {
	provider string
	args     map[string]*llx.RawData
	kmsKeyID string
	vaultID  string
}

// adbEncryptionKeyFromDetails decodes the key details of an Autonomous
// Database. It returns nil when OCI reported no key. activated is the time the
// key became active, known only for key history entries.
func adbEncryptionKeyFromDetails(details database.AutonomousDatabaseEncryptionKeyDetails, activated *common.SDKTime) *adbEncryptionKey {
	if details == nil {
		return nil
	}

	var timeActivated *time.Time
	if activated != nil {
		timeActivated = &activated.Time
	}

	var (
		kmsKeyID, vaultID                              *string
		okvURI, okvKmsKey, okvDir, okvCertDir, okvCert *string
		awsArn, awsEndpoint, awsRole, awsExternalID    *string
		azureVaultURI, azureKeyName                    *string
		gcpProject, gcpLocation, gcpKeyRing, gcpKey    *string
		gcpEndpoint                                    *string
	)

	var provider string
	switch d := details.(type) {
	case database.OracleManagedKeyDetails:
		provider = string(database.AutonomousDatabaseEncryptionKeyDetailsProviderOracleManaged)
	case database.OciKeyDetails:
		provider = string(database.AutonomousDatabaseEncryptionKeyDetailsProviderOci)
		kmsKeyID, vaultID = d.KmsKeyId, d.VaultId
	case database.OkvKeyDetails:
		provider = string(database.AutonomousDatabaseEncryptionKeyDetailsProviderOkv)
		okvURI, okvKmsKey, okvDir, okvCertDir, okvCert = d.OkvUri, d.OkvKmsKey, d.DirectoryName, d.CertificateDirectoryName, d.CertificateId
	case database.AwsKeyDetails:
		provider = string(database.AutonomousDatabaseEncryptionKeyDetailsProviderAws)
		awsArn, awsEndpoint, awsRole, awsExternalID = d.KeyArn, d.ServiceEndpointUri, d.ArnRole, d.ExternalId
	case database.AzureKeyDetails:
		provider = string(database.AutonomousDatabaseEncryptionKeyDetailsProviderAzure)
		azureVaultURI, azureKeyName = d.VaultUri, d.KeyName
	case database.GcpKeyDetails:
		provider = "GCP" // the SDK enum has no GCP constant
		gcpProject, gcpLocation, gcpKeyRing, gcpKey, gcpEndpoint = d.Project, d.Location, d.KeyRing, d.KeyName, d.KmsRestEndpoint
	default:
		// A provider this SDK version does not know decodes into the SDK's
		// unexported base type, which still carries the provider name.
		provider = encryptionKeyProviderName(details)
	}

	return &adbEncryptionKey{
		provider: provider,
		kmsKeyID: stringValue(kmsKeyID),
		vaultID:  stringValue(vaultID),
		args: map[string]*llx.RawData{
			"provider":                    llx.StringData(provider),
			"timeActivated":               llx.TimeDataPtr(timeActivated),
			"okvUri":                      llx.StringDataPtr(okvURI),
			"okvKmsKey":                   llx.StringDataPtr(okvKmsKey),
			"okvDirectoryName":            llx.StringDataPtr(okvDir),
			"okvCertificateDirectoryName": llx.StringDataPtr(okvCertDir),
			"okvCertificateId":            llx.StringDataPtr(okvCert),
			"awsKeyArn":                   llx.StringDataPtr(awsArn),
			"awsServiceEndpointUri":       llx.StringDataPtr(awsEndpoint),
			"awsRoleArn":                  llx.StringDataPtr(awsRole),
			"awsExternalId":               llx.StringDataPtr(awsExternalID),
			"azureVaultUri":               llx.StringDataPtr(azureVaultURI),
			"azureKeyName":                llx.StringDataPtr(azureKeyName),
			"gcpProject":                  llx.StringDataPtr(gcpProject),
			"gcpLocation":                 llx.StringDataPtr(gcpLocation),
			"gcpKeyRing":                  llx.StringDataPtr(gcpKeyRing),
			"gcpKeyName":                  llx.StringDataPtr(gcpKey),
			"gcpKmsRestEndpoint":          llx.StringDataPtr(gcpEndpoint),
		},
	}
}

// encryptionKeyProviderName reads the provider of key details whose concrete
// type is not one this code knows.
func encryptionKeyProviderName(details database.AutonomousDatabaseEncryptionKeyDetails) string {
	raw, err := json.Marshal(details)
	if err != nil {
		return ""
	}
	var v struct {
		Provider string `json:"provider"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return v.Provider
}

// adbEncryptionKeyHistory decodes the key history of an Autonomous Database,
// skipping entries that carry no key.
func adbEncryptionKeyHistory(entries []database.AutonomousDatabaseEncryptionKeyHistoryEntry) []*adbEncryptionKey {
	res := make([]*adbEncryptionKey, 0, len(entries))
	for i := range entries {
		if k := adbEncryptionKeyFromDetails(entries[i].EncryptionKey, entries[i].TimeActivated); k != nil {
			res = append(res, k)
		}
	}
	return res
}

type mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetailsInternal struct {
	cacheKmsKeyID string
	cacheVaultID  string
}

func newOciAdbEncryptionKeyDetails(runtime *plugin.Runtime, id string, key *adbEncryptionKey) (*mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetails, error) {
	args := make(map[string]*llx.RawData, len(key.args)+1)
	for k, v := range key.args {
		args[k] = v
	}
	args["__id"] = llx.StringData(id)
	res, err := CreateResource(runtime, "oci.database.autonomousDatabase.encryptionKeyDetails", args)
	if err != nil {
		return nil, err
	}
	r := res.(*mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetails)
	r.cacheKmsKeyID = key.kmsKeyID
	r.cacheVaultID = key.vaultID
	return r, nil
}

func (o *mqlOciDatabaseAutonomousDatabase) encryptionKey() (*mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetails, error) {
	if o.cacheEncryptionKey == nil {
		o.EncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newOciAdbEncryptionKeyDetails(o.MqlRuntime, o.Id.Data+"/encryptionKey", o.cacheEncryptionKey)
}

func (o *mqlOciDatabaseAutonomousDatabase) encryptionKeyHistory() ([]any, error) {
	res := make([]any, 0, len(o.cacheEncryptionKeyHistory))
	for i, key := range o.cacheEncryptionKeyHistory {
		r, err := newOciAdbEncryptionKeyDetails(o.MqlRuntime, o.Id.Data+"/encryptionKeyHistory/"+strconv.Itoa(i), key)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (o *mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetails) kmsKey() (*mqlOciKmsKey, error) {
	if o.cacheKmsKeyID == "" || !isOcid(o.cacheKmsKeyID) {
		o.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(o.MqlRuntime, "oci.kms.key", map[string]*llx.RawData{
		"id": llx.StringData(o.cacheKmsKeyID),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOciKmsKey), nil
}

func (o *mqlOciDatabaseAutonomousDatabaseEncryptionKeyDetails) kmsVault() (*mqlOciKmsVault, error) {
	if o.cacheVaultID == "" || !isOcid(o.cacheVaultID) {
		o.KmsVault.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(o.MqlRuntime, "oci.kms.vault", map[string]*llx.RawData{
		"id": llx.StringData(o.cacheVaultID),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOciKmsVault), nil
}
