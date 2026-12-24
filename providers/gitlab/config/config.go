// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gitlab/provider"
)

var Config = plugin.Provider{
	Name: "gitlab",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	// A connection reports the concrete kind through ConnectRes.Root.
	Root:    "gitlab.group",
	ID:      "go.mondoo.com/mql/providers/gitlab",
	Version: "14.8.1",
	// Every root carries `asset`, which core owns (ADR 042). Parsed
	// certificates are network.certificate resources.
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.0.0"},
	},
	ConnectionTypes: []string{
		provider.ConnectionType,
		provider.GitlabGroupConnection,
		provider.GitlabProjectConnection,
		provider.GitlabInstanceConnection,
	},
	// Held low by gitlab.com's request rate limit. The IaC targets clone each
	// repository during connect, which the scanner still does one at a time, so
	// a higher number would not buy much there either.
	DefaultParallelism: 4,
	Platforms:          provider.Platforms,
	Connectors: []plugin.Connector{
		{
			Name:  "gitlab",
			Use:   "gitlab",
			Short: "a GitLab group or project",
			Long: `Use the gitlab provider to query resources within GitLab groups and projects.

Available commands:
  group                       GitLab group
  project                     GitLab project

Examples:
  cnspec scan gitlab --group <GROUP_NAME> --token <YOUR_TOKEN>
  cnspec scan gitlab --discover projects --token <YOUR_TOKEN>
  cnspec scan gitlab --group <GROUP_NAME> --project <PROJECT_NAME> --token <YOUR_TOKEN>
  cnspec scan gitlab --group <GROUP_NAME> --discover projects --token <YOUR_TOKEN>
  cnspec scan gitlab --discover terraform --token <YOUR_TOKEN>
  cnspec scan gitlab --url https://gitlab.example.com --discover instance --token <ADMIN_TOKEN>
  cnspec shell gitlab --group <GROUP_NAME> --token <YOUR_TOKEN>
  cnspec shell gitlab --group <GROUP_NAME> --project <PROJECT_NAME> --token <YOUR_TOKEN>

Notes:
  Mondoo needs a personal access token to scan a GitLab group or project. The token's level of access determines how much information Mondoo can retrieve. Instead of providing a token with every command, you can supply your personal access token to Mondoo by setting the GITLAB_TOKEN (or GITLAB_ACCESS_TOKEN) environment variable. Without either, Mondoo uses the token that 'glab auth login' saved for the GitLab host, unless glab keeps it in the OS keyring. GITLAB_HOST sets the GitLab instance when --url is not given. Discovery targets that clone repositories don't send the token to an http:// clone URL. For a GitLab server that only speaks http, set MONDOO_GIT_ALLOW_HTTP_TOKEN=true to allow it. To learn how, read https://mondoo.com/docs/cnspec/saas/gitlab.
`,
			Discovery: []string{
				provider.DiscoveryGroup,
				provider.DiscoveryProject,
				provider.DiscoveryInstance,
				provider.DiscoveryTerraform,
				provider.DiscoveryK8sManifests,
				provider.DiscoveryCloudformation,
				provider.DiscoveryDockerfiles,
				provider.DiscoveryBicep,
				provider.DiscoveryHelm,
				provider.DiscoveryKustomize,
			},
			Flags: []plugin.Flag{
				{
					Long:    "token",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GitLab personal access token (default: GITLAB_TOKEN, GITLAB_ACCESS_TOKEN, then the glab login)",
				},
				{
					Long:    "group",
					Type:    plugin.FlagType_String,
					Default: "",
					// Optional: without it discovery covers every group the
					// token can see, and the instance itself.
					Desc: "GitLab group to scan",
				},
				{
					Long:    "project",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "GitLab project to scan",
				},
				{
					Long:    "url",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Custom GitLab base URL (https://example.com/) (default: GITLAB_HOST)",
				},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=saas", "provider=gitlab"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"project":  nil,
				"group":    nil,
				"instance": nil,
			},
		},
	},
}
