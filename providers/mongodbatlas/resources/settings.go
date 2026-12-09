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
	aws := e.GetAwsKms()
	azure := e.GetAzureKeyVault()
	gcp := e.GetGoogleCloudKms()
	res, err := CreateResource(r.MqlRuntime, "mongodbatlas.encryptionConfig", map[string]*llx.RawData{
		"__id":                  llx.StringData("mongodbatlas.encryptionConfig/" + pid),
		"awsKmsEnabled":         llx.BoolData(aws.GetEnabled()),
		"awsKmsValid":           llx.BoolData(aws.GetValid()),
		"azureKeyVaultEnabled":  llx.BoolData(azure.GetEnabled()),
		"azureKeyVaultValid":    llx.BoolData(azure.GetValid()),
		"googleCloudKmsEnabled": llx.BoolData(gcp.GetEnabled()),
		"googleCloudKmsValid":   llx.BoolData(gcp.GetValid()),
		"enabledForSearchNodes": llx.BoolData(e.GetEnabledForSearchNodes()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMongodbatlasEncryptionConfig), nil
}
