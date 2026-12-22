// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

// ServiceAccount is one entry of GET /api/organizations/{name}/service-accounts.
// AccessTokens is set only by GET .../service-accounts/{serviceAccountId}.
type ServiceAccount struct {
	ID           string                `json:"_id"`
	User         string                `json:"user"`
	Name         string                `json:"name"`
	Email        string                `json:"email"`
	Description  string                `json:"description"`
	CreatedAt    string                `json:"createdAt"`
	AccessTokens []ServiceAccountToken `json:"accessTokens"`
}

// ServiceAccountToken is the metadata of one access token of a service
// account. The Hub also returns last4, the last characters of the token value,
// and s3AccessKey, an S3 access key; both are deliberately not decoded.
type ServiceAccountToken struct {
	ID                       string   `json:"_id"`
	DisplayName              string   `json:"displayName"`
	CreatedAt                string   `json:"createdAt"`
	LastUsedAt               string   `json:"lastUsedAt"`
	Expiration               string   `json:"expiration"`
	Role                     string   `json:"role"`
	Permissions              []string `json:"permissions"`
	RepoIDs                  []string `json:"repoIds"`
	RepoPermissions          []string `json:"repoPermissions"`
	ResourceGroupIDs         []string `json:"resourceGroupIds"`
	ResourceGroupPermissions []string `json:"resourceGroupPermissions"`
	UserPermissions          []string `json:"userPermissions"`
	EndpointPatterns         []string `json:"endpointPatterns"`
	SkipNetworkSecurity      *bool    `json:"skipNetworkSecurity"`
	CanReadGatedRepos        *bool    `json:"canReadGatedRepos"`
}
