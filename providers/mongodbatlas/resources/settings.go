// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

// isAccessDenied reports whether the API response indicates the credential is
// not authorized to read the resource (a feature-gated or elevated-privilege
// endpoint). Atlas answers 401 as well as 403 for a role that lacks the
// endpoint.
func isAccessDenied(resp *http.Response) bool {
	return resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden)
}

// nullOnDenied reports whether a refused read renders null, as it did before
// structured errors (ADR 046 §9). With structured errors on, a refusal is never
// a null: the call site returns atlasError instead.
func nullOnDenied(resp *http.Response) bool {
	return !plugin.StructuredErrors() && isAccessDenied(resp)
}

// atlasError classifies a failed Atlas call. A 403 is a refusal and becomes
// llx.Forbidden. A 401 stays unclassified: Atlas sends it both for a role that
// lacks the endpoint (its documented example is NOT_ORG_GROUP_CREATOR) and for
// a credential it does not accept, so neither Forbidden nor Unauthenticated is
// known to be true.
func atlasError(resp *http.Response, err error) error {
	if err == nil {
		return nil
	}
	if resp != nil && resp.StatusCode == http.StatusForbidden {
		return llx.Forbidden(err)
	}
	return err
}

// projectConfigFields maps the project settings payload onto the
// mongodbatlas.projectConfig fields.
//
// Every flag is read from its pointer field rather than the SDK's Get accessor.
// The accessors dereference a *bool and return the zero value when the pointer
// is nil, so a flag the API did not report would become a fabricated false. In
// MQL `null && null` evaluates to true, so a fabricated false on a flag whose
// secure reading is false (isDataExplorerEnabled and the generative AI flags)
// makes a "must be disabled" assertion pass on a project where the flag was
// never read at all.
func projectConfigFields(pid string, s *admin.GroupSettings) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                                            llx.StringData("mongodbatlas.projectConfig/" + pid),
		"isDataExplorerEnabled":                           llx.BoolDataPtr(s.IsDataExplorerEnabled),
		"isDataExplorerGenAIFeaturesEnabled":              llx.BoolDataPtr(s.IsDataExplorerGenAIFeaturesEnabled),
		"isExtendedStorageSizesEnabled":                   llx.BoolDataPtr(s.IsExtendedStorageSizesEnabled),
		"isPerformanceAdvisorEnabled":                     llx.BoolDataPtr(s.IsPerformanceAdvisorEnabled),
		"isRealtimePerformancePanelEnabled":               llx.BoolDataPtr(s.IsRealtimePerformancePanelEnabled),
		"isSchemaAdvisorEnabled":                          llx.BoolDataPtr(s.IsSchemaAdvisorEnabled),
		"isCollectDatabaseSpecificsStatisticsEnabled":     llx.BoolDataPtr(s.IsCollectDatabaseSpecificsStatisticsEnabled),
		"isDataExplorerGenAISampleDocumentPassingEnabled": llx.BoolDataPtr(s.IsDataExplorerGenAISampleDocumentPassingEnabled),
		"isClusterAiAssistantEnabled":                     llx.BoolDataPtr(s.IsClusterAiAssistantEnabled),
		"isNativeRerankingEnabled":                        llx.BoolDataPtr(s.IsNativeRerankingEnabled),
		"isDataValidationEnabled":                         llx.BoolDataPtr(s.IsDataValidationEnabled),
	}
}

func (r *mqlMongodbatlas) projectSettings() (*mqlMongodbatlasProjectConfig, error) {
	pid, err := projectID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	s, _, err := atlasClient(r.MqlRuntime).ProjectsAPI.GetGroupSettings(context.Background(), pid).Execute()
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "mongodbatlas.projectConfig", projectConfigFields(pid, s))
	if err != nil {
		return nil, err
	}
	return res.(*mqlMongodbatlasProjectConfig), nil
}

func (r *mqlMongodbatlas) auditing() (*mqlMongodbatlasAuditConfig, error) {
	pid, err := projectID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	a, httpResp, err := atlasClient(r.MqlRuntime).AuditingAPI.GetGroupAuditLog(context.Background(), pid).Execute()
	if err != nil {
		if nullOnDenied(httpResp) || (httpResp != nil && httpResp.StatusCode == http.StatusNotFound) {
			r.Auditing.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, atlasError(httpResp, err)
	}
	res, err := CreateResource(r.MqlRuntime, "mongodbatlas.auditConfig", map[string]*llx.RawData{
		"__id":                      llx.StringData("mongodbatlas.auditConfig/" + pid),
		"enabled":                   llx.BoolData(a.GetEnabled()),
		"auditAuthorizationSuccess": llx.BoolData(a.GetAuditAuthorizationSuccess()),
		"auditFilter":               llx.StringData(a.GetAuditFilter()),
		"configurationType":         llx.StringData(a.GetConfigurationType()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMongodbatlasAuditConfig), nil
}

// mqlMongodbatlasEncryptionConfigInternal keeps the cloud provider access role
// ids Atlas reports for the Azure and Google Cloud key configurations, resolved
// on demand against the project's role listing.
type mqlMongodbatlasEncryptionConfigInternal struct {
	cacheAzureRoleID string
	cacheGcpRoleID   string
}

// encryptionConfigFields maps the encryption-at-rest payload onto the
// mongodbatlas.encryptionConfig fields. The key references and networking flags
// are read from their pointer fields so a section Atlas did not report stays
// null instead of becoming an empty string or a fabricated false. The write-only
// credentials (AWS secret access key, Azure secret, Google Cloud service account
// key) are never read.
func encryptionConfigFields(pid string, e *admin.EncryptionAtRest) map[string]*llx.RawData {
	aws := e.AwsKms
	if aws == nil {
		aws = &admin.AWSKMSConfiguration{}
	}
	azure := e.AzureKeyVault
	if azure == nil {
		azure = &admin.AzureKeyVault{}
	}
	gcp := e.GoogleCloudKms
	if gcp == nil {
		gcp = &admin.GoogleCloudKMS{}
	}
	return map[string]*llx.RawData{
		"__id":                                  llx.StringData("mongodbatlas.encryptionConfig/" + pid),
		"awsKmsEnabled":                         llx.BoolData(aws.GetEnabled()),
		"awsKmsValid":                           llx.BoolData(aws.GetValid()),
		"awsKmsCustomerMasterKeyId":             llx.StringDataPtr(aws.CustomerMasterKeyID),
		"awsKmsRegion":                          llx.StringDataPtr(aws.Region),
		"awsKmsRequirePrivateNetworking":        llx.BoolDataPtr(aws.RequirePrivateNetworking),
		"azureKeyVaultEnabled":                  llx.BoolData(azure.GetEnabled()),
		"azureKeyVaultValid":                    llx.BoolData(azure.GetValid()),
		"azureKeyVaultKeyIdentifier":            llx.StringDataPtr(azure.KeyIdentifier),
		"azureKeyVaultName":                     llx.StringDataPtr(azure.KeyVaultName),
		"azureKeyVaultResourceGroupName":        llx.StringDataPtr(azure.ResourceGroupName),
		"azureKeyVaultSubscriptionId":           llx.StringDataPtr(azure.SubscriptionID),
		"azureKeyVaultTenantId":                 llx.StringDataPtr(azure.TenantID),
		"azureKeyVaultEnvironment":              llx.StringDataPtr(azure.AzureEnvironment),
		"azureKeyVaultRequirePrivateNetworking": llx.BoolDataPtr(azure.RequirePrivateNetworking),
		"googleCloudKmsEnabled":                 llx.BoolData(gcp.GetEnabled()),
		"googleCloudKmsValid":                   llx.BoolData(gcp.GetValid()),
		"googleCloudKmsKeyVersionResourceId":    llx.StringDataPtr(gcp.KeyVersionResourceID),
		"enabledForSearchNodes":                 llx.BoolData(e.GetEnabledForSearchNodes()),
	}
}

func (r *mqlMongodbatlas) encryptionAtRest() (*mqlMongodbatlasEncryptionConfig, error) {
	pid, err := projectID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	e, httpResp, err := atlasClient(r.MqlRuntime).EncryptionAtRestUsingCustomerKeyManagementAPI.GetEncryptionAtRest(context.Background(), pid).Execute()
	if err != nil {
		if nullOnDenied(httpResp) || (httpResp != nil && httpResp.StatusCode == http.StatusNotFound) {
			r.EncryptionAtRest.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, atlasError(httpResp, err)
	}
	res, err := CreateResource(r.MqlRuntime, "mongodbatlas.encryptionConfig", encryptionConfigFields(pid, e))
	if err != nil {
		return nil, err
	}
	cfg := res.(*mqlMongodbatlasEncryptionConfig)
	cfg.cacheAzureRoleID, cfg.cacheGcpRoleID = encryptionRoleIDs(e)
	return cfg, nil
}

// encryptionRoleIDs returns the cloud provider access role ids of the Azure Key
// Vault and Google Cloud KMS configurations, empty when a section or its role is
// absent. The AWS KMS role id is write-only in the Atlas API and never returned.
func encryptionRoleIDs(e *admin.EncryptionAtRest) (azure, gcp string) {
	if e.AzureKeyVault != nil {
		azure = e.AzureKeyVault.GetRoleId()
	}
	if e.GoogleCloudKms != nil {
		gcp = e.GoogleCloudKms.GetRoleId()
	}
	return azure, gcp
}

// azureKeyVaultAccessRole resolves the Azure service principal Atlas uses to
// reach the Key Vault key.
func (r *mqlMongodbatlasEncryptionConfig) azureKeyVaultAccessRole() (*mqlMongodbatlasCloudProviderAccessRole, error) {
	role, err := resolveAccessRole(r.MqlRuntime, r.cacheAzureRoleID)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.AzureKeyVaultAccessRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

// googleCloudKmsAccessRole resolves the Google Cloud service account Atlas uses
// to reach the Cloud KMS key.
func (r *mqlMongodbatlasEncryptionConfig) googleCloudKmsAccessRole() (*mqlMongodbatlasCloudProviderAccessRole, error) {
	role, err := resolveAccessRole(r.MqlRuntime, r.cacheGcpRoleID)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.GoogleCloudKmsAccessRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

// resolveAccessRole looks a cloud provider access role up by id in the
// project's cached role listing. It returns nil without an error when the id is
// empty or names no role in the project.
func resolveAccessRole(runtime *plugin.Runtime, roleID string) (*mqlMongodbatlasCloudProviderAccessRole, error) {
	if roleID == "" {
		return nil, nil
	}
	root, err := rootMongodbatlas(runtime)
	if err != nil {
		return nil, err
	}
	rolesByID, err := root.projectAccessRolesByID()
	if err != nil {
		return nil, err
	}
	return rolesByID[roleID], nil
}
