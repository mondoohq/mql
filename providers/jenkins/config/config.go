// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jenkins/connection"
	"go.mondoo.com/mql/providers/jenkins/provider"
)

var Config = plugin.Provider{
	Name:    "jenkins",
	ID:      "go.mondoo.com/mql/providers/jenkins",
	Version: "14.1.1",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root: "jenkins",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "14.0.0"},
	},
	ConnectionTypes: []string{provider.DefaultConnectionType},
	Connectors: []plugin.Connector{
		{
			Name:  "jenkins",
			Use:   "jenkins",
			Short: "a Jenkins controller",
			Long: fmt.Sprintf(`
Use the jenkins provider to query the security configuration, installed
plugins, jobs, agents, and stored credential metadata of a Jenkins
controller.

Authentication uses a Jenkins username paired with a per-user API token
over HTTP Basic auth:

  mql shell jenkins --url https://jenkins.example.com --user <user> --token <token>

You can also use the jenkins-cli environment variables '%s', '%s',
and '%s' to provide your connection details.
`,
				connection.JENKINS_URL_VAR,
				connection.JENKINS_USER_ID_VAR,
				connection.JENKINS_API_TOKEN_VAR,
			),
			Discovery: []string{},
			Flags: []plugin.Flag{
				{
					Long:    connection.OPTION_URL,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Jenkins base URL (e.g. https://jenkins.example.com, or set JENKINS_URL)",
				},
				{
					Long:    connection.OPTION_USER,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Jenkins username (or set JENKINS_USER_ID)",
				},
				{
					Long:    connection.OPTION_TOKEN,
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Jenkins API token (or set JENKINS_API_TOKEN)",
				},
				{
					Long:        connection.OPTION_INSECURE,
					Short:       "k",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Skip TLS certificate verification",
					ConfigEntry: "-",
				},
			},
		},
	},
	Platforms: connection.Platforms,
}
