// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/providers/tencentcloud/provider"
)

var Config = plugin.Provider{
	Name: "tencentcloud",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "tencentcloud",
	ID:      "go.mondoo.com/mql/providers/tencentcloud",
	Version: "14.0.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:    "tencentcloud",
			Use:     "tencentcloud",
			Aliases: []string{"tencent"},
			Short:   "a Tencent Cloud account",
			Long: `Use the tencentcloud provider to query the configuration of a Tencent Cloud account, including Cloud Access Management (CAM) users, groups, roles, and policies, CVM instances and images, CBS disks, VPC networks and security groups, COS buckets, CLB load balancers, TKE clusters, TencentDB for MySQL and PostgreSQL, KMS keys, CloudAudit, and SSL certificates.

Credentials are read from the flags below, then from the TENCENTCLOUD_SECRET_ID, TENCENTCLOUD_SECRET_KEY, and TENCENTCLOUD_SECURITY_TOKEN environment variables, then from the shared credentials file (~/.tencentcloud/credentials), and finally from the TKE workload identity variables (TKE_PROVIDER_ID, TKE_ROLE_ARN, TKE_WEB_IDENTITY_TOKEN_FILE). The credential needs read-only access, for example the ReadOnlyAccess preset policy.

With --oidc-provider-id, --role-arn, and --identity-token-file, the provider exchanges an OIDC token (from GitHub Actions, GitLab CI, or a Kubernetes service account) for a temporary credential of the CAM role, and renews it before it expires. These flags cannot be combined with a SecretId or SecretKey.

Examples:
  mql shell tencentcloud --secret-id <id> --secret-key <key>
  mql shell tencent
  mql shell tencentcloud --oidc-provider-id <idp-name> --role-arn <role-arn> --identity-token-file <path>
  cnspec scan tencentcloud --region ap-singapore
  cnspec scan tencentcloud --regions ap-guangzhou,ap-singapore
`,
			MinArgs:   0,
			MaxArgs:   0,
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    "secret-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Tencent Cloud SecretId",
				},
				{
					Long:    "secret-key",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Tencent Cloud SecretKey",
				},
				{
					Long:    "security-token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Security token, for temporary credentials",
				},
				{
					Long:    "oidc-provider-id",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Name of the CAM OIDC identity provider, for workload identity federation (or set TKE_PROVIDER_ID)",
				},
				{
					Long:    "role-arn",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "CAM role to assume with the identity token, for workload identity federation (or set TKE_ROLE_ARN)",
				},
				{
					Long:    "identity-token-file",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to the OIDC identity token file, for workload identity federation (or set TKE_WEB_IDENTITY_TOKEN_FILE)",
				},
				{
					Long:    "region",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Default region for global services (default: ap-guangzhou)",
				},
				{
					Long:    "regions",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Comma-separated list of regions to scan (default: all available regions)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=tencentcloud"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"account": nil,
			},
		},
	},
	Platforms: connection.Platforms,
}
