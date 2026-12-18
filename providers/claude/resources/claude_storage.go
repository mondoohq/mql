// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// claude.organization.externalStorage

type mqlClaudeOrganizationExternalStorageInternal struct {
	cacheUserProfileID string
}

func (r *mqlClaudeOrganization) externalStorages() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	storages, err := collectCursorPages(client.Beta.Organization.ExternalStorage.List(
		context.Background(), anthropic.BetaOrganizationExternalStorageListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing external storage: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(storages))
	for _, s := range storages {
		mqlStorage, err := CreateResource(r.MqlRuntime, "claude.organization.externalStorage", externalStorageArgs(s))
		if err != nil {
			return nil, err
		}
		mqlStorage.(*mqlClaudeOrganizationExternalStorage).cacheUserProfileID = s.UserProfileID
		res = append(res, mqlStorage)
	}
	return res, nil
}

// externalStorageArgs maps a customer-owned storage configuration onto
// resource arguments. The provider config and the status are both unions:
// the account of the other cloud, and the access check of a status that
// reports none, read as null rather than as an empty value or false, since
// `healthy == false` would claim a failed check that never ran.
func externalStorageArgs(s anthropic.BetaExternalStorage) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                 llx.StringData(s.ID),
		"id":                   llx.StringData(s.ID),
		"displayName":          llx.StringDataPtr(nullableString(s.DisplayName)),
		"provider":             llx.StringDataPtr(nullableString(s.ProviderConfig.Type)),
		"bucketName":           llx.StringDataPtr(nullableString(s.ProviderConfig.BucketName)),
		"region":               llx.StringDataPtr(nullableString(s.ProviderConfig.Region)),
		"awsAccountId":         llx.NilData,
		"gcpProjectNumber":     llx.NilData,
		"status":               llx.StringDataPtr(nullableString(s.Status.Type)),
		"healthy":              llx.NilData,
		"lastCheckedAt":        llx.NilData,
		"removalStarted":       llx.NilData,
		"setupTemplateVersion": llx.StringDataPtr(nullableString(s.SetupTemplateVersion)),
		"createdAt":            llx.TimeDataPtr(nullableTime(s.CreatedAt)),
		"updatedAt":            llx.TimeDataPtr(nullableTime(s.UpdatedAt)),
	}

	switch s.ProviderConfig.Type {
	case "aws":
		args["awsAccountId"] = llx.StringDataPtr(nullableString(s.ProviderConfig.AccountID))
	case "gcp":
		args["gcpProjectNumber"] = llx.StringDataPtr(nullableString(s.ProviderConfig.ProjectNumber))
	}

	if s.Status.JSON.Healthy.Valid() {
		args["healthy"] = llx.BoolData(s.Status.Healthy)
	}
	if s.Status.JSON.LastCheckedAt.Valid() {
		args["lastCheckedAt"] = llx.TimeDataPtr(nullableTime(s.Status.LastCheckedAt))
	}
	if s.Status.JSON.RemovalStarted.Valid() {
		args["removalStarted"] = llx.BoolData(s.Status.RemovalStarted)
	}

	return args
}

func (r *mqlClaudeOrganizationExternalStorage) userProfile() (*mqlClaudeUserProfile, error) {
	profile, ok, err := lookupUserProfile(r.MqlRuntime, r.cacheUserProfileID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.UserProfile.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return profile, nil
}
