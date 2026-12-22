// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
	"go.mondoo.com/mql/types"
)

type mqlHuggingfaceOrganizationServiceAccountInternal struct {
	orgName string
}

func (r *mqlHuggingfaceOrganization) serviceAccounts() ([]any, error) {
	accounts, err := hfConn(r.MqlRuntime).Client().ListServiceAccounts(context.Background(), r.Name.Data)
	if err != nil {
		return nil, classifyHFError(err)
	}

	res := make([]any, 0, len(accounts))
	for _, a := range accounts {
		sres, err := CreateResource(r.MqlRuntime, "huggingface.organization.serviceAccount", serviceAccountArgs(a))
		if err != nil {
			return nil, err
		}
		account := sres.(*mqlHuggingfaceOrganizationServiceAccount)
		account.orgName = r.Name.Data
		res = append(res, account)
	}
	return res, nil
}

// serviceAccountArgs maps a service account onto resource arguments. A service
// account belongs to one organization, so its Hub ID is unique.
func serviceAccountArgs(a hfmodels.ServiceAccount) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("huggingface.organization.serviceAccount/" + a.ID),
		"id":          llx.StringData(a.ID),
		"username":    llx.StringData(a.User),
		"name":        optionalString(a.Name),
		"email":       optionalString(a.Email),
		"description": optionalString(a.Description),
		"createdAt":   llx.TimeDataPtr(parseHFTime(a.CreatedAt)),
	}
}

func (r *mqlHuggingfaceOrganizationServiceAccount) id() (string, error) {
	return r.__id, nil
}

func (r *mqlHuggingfaceOrganizationServiceAccount) accessTokens() ([]any, error) {
	account, err := hfConn(r.MqlRuntime).Client().GetServiceAccount(context.Background(), r.orgName, r.Id.Data)
	if err != nil {
		return nil, classifyHFError(err)
	}

	res := make([]any, 0, len(account.AccessTokens))
	for _, t := range account.AccessTokens {
		token, err := CreateResource(r.MqlRuntime, "huggingface.organization.serviceAccount.accessToken", serviceAccountTokenArgs(t))
		if err != nil {
			return nil, err
		}
		res = append(res, token)
	}
	return res, nil
}

func serviceAccountTokenArgs(t hfmodels.ServiceAccountToken) map[string]*llx.RawData {
	list := func(s []string) *llx.RawData {
		return llx.ArrayData(stringsToInterface(s), types.String)
	}
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("huggingface.organization.serviceAccount.accessToken/" + t.ID),
		"id":                       llx.StringData(t.ID),
		"displayName":              llx.StringData(t.DisplayName),
		"role":                     optionalString(t.Role),
		"createdAt":                llx.TimeDataPtr(parseHFTime(t.CreatedAt)),
		"lastUsedAt":               llx.TimeDataPtr(parseHFTime(t.LastUsedAt)),
		"expiresAt":                llx.TimeDataPtr(parseHFTime(t.Expiration)),
		"permissions":              list(t.Permissions),
		"repositoryIds":            list(t.RepoIDs),
		"repositoryPermissions":    list(t.RepoPermissions),
		"resourceGroupIds":         list(t.ResourceGroupIDs),
		"resourceGroupPermissions": list(t.ResourceGroupPermissions),
		"userPermissions":          list(t.UserPermissions),
		"endpointPatterns":         list(t.EndpointPatterns),
		"networkSecuritySkipped":   llx.BoolDataPtr(t.SkipNetworkSecurity),
		"canReadGatedRepos":        llx.BoolDataPtr(t.CanReadGatedRepos),
	}
}

func (r *mqlHuggingfaceOrganizationServiceAccountAccessToken) id() (string, error) {
	return r.__id, nil
}
