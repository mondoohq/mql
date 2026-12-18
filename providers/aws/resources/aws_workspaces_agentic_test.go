// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	workspacestypes "github.com/aws/aws-sdk-go-v2/service/workspaces/types"
	"github.com/stretchr/testify/assert"
)

func TestChunkIds(t *testing.T) {
	// Synthetic: batching around the size boundary.
	assert.Nil(t, chunkIds(nil, 2))
	assert.Equal(t, [][]string{{"a", "b"}}, chunkIds([]string{"a", "b"}, 2))
	assert.Equal(t, [][]string{{"a", "b"}, {"c"}}, chunkIds([]string{"a", "b", "c"}, 2))
}

func TestPickByRegionAndId(t *testing.T) {
	type ref struct{ region, id string }
	list := []any{ref{"us-east-1", "c1"}, ref{"eu-west-1", "c1"}, ref{"us-east-1", "c2"}}
	key := func(r any) (string, string) { v := r.(ref); return v.region, v.id }
	// Synthetic: identifiers repeat across regions, so only the asked region matches; order follows ids.
	got := pickByRegionAndId(list, "us-east-1", []string{"c2", "c1", "c2", "missing"}, key)
	assert.Equal(t, []any{ref{"us-east-1", "c2"}, ref{"us-east-1", "c1"}}, got)
	assert.Equal(t, []any{}, pickByRegionAndId(list, "ap-south-1", []string{"c1"}, key))
}

func TestWorkspacesAgenticConnectorArgs(t *testing.T) {
	summary := workspacestypes.AgenticConnectorSummary{
		Id:               aws.String("conn-1"),
		Name:             aws.String("jira"),
		ActivationStatus: workspacestypes.AgenticConnectorActivationStatusActivated,
		AuthType:         workspacestypes.AgenticConnectorAuthTypeOauth,
		ServerType:       workspacestypes.AgenticConnectorServerTypeHosted,
	}
	// Synthetic: a hosted OAuth connector with its detail.
	args, secrets := workspacesAgenticConnectorArgs("us-east-1", summary, map[string]workspacestypes.AgenticConnector{
		"conn-1": {
			Id:           aws.String("conn-1"),
			Url:          aws.String("https://u:p@mcp.example.com?token=abc"),
			Command:      aws.String("node server.js --key sk-123"),
			BlockedTools: []string{"delete_issue"},
			OAuthConfig: &workspacestypes.AgenticConnectorOAuthConfig{
				TokenUrl:        aws.String("https://auth.example.com/token"),
				ClientId:        aws.String("client-id"),
				ClientSecretArn: aws.String("arn:aws:secretsmanager:us-east-1:123456789012:secret:oauth"),
				Scopes:          []string{"read"},
			},
		},
	})
	assert.Equal(t, "aws.workspaces.agenticConnector/us-east-1/conn-1", args["__id"].Value)
	assert.Equal(t, "ACTIVATED", args["activationStatus"].Value)
	assert.Equal(t, "https://mcp.example.com", args["endpoint"].Value, "the URL reaches the resource reduced to its endpoint")
	assert.Equal(t, "node", args["commandExecutable"].Value, "only the executable of the command is reported")
	assert.Equal(t, []any{"delete_issue"}, args["blockedTools"].Value)
	assert.Equal(t, []any{}, args["allowedTools"].Value)
	assert.Equal(t, "https://auth.example.com/token", args["oauthTokenUrl"].Value)
	assert.Equal(t, "arn:aws:secretsmanager:us-east-1:123456789012:secret:oauth", secrets.oauthClient)
	assert.Empty(t, secrets.apiKey)
	for k, v := range args {
		assert.NotEqual(t, "client-id", v.Value, "the OAuth client ID must not be exposed (%s)", k)
	}

	// Synthetic: BatchGetAgenticConnector did not return the connector; detail-only fields are null, not empty.
	bare, _ := workspacesAgenticConnectorArgs("us-east-1", summary, nil)
	assert.Equal(t, "jira", bare["name"].Value)
	assert.Nil(t, bare["allowedTools"].Value)
	assert.Nil(t, bare["endpoint"].Value)
	assert.Nil(t, bare["commandExecutable"].Value)
}

func TestWorkspaceAgenticConfigurationArgs(t *testing.T) {
	// Synthetic: an agentic WorkSpace whose agent policy failed to apply.
	args, refs := workspaceAgenticConfigurationArgs("ws/agenticConfiguration", &workspacestypes.AgenticWorkspaceConfiguration{
		AgentRuntime:          &workspacestypes.WorkspaceAgentRuntime{Id: aws.String("rt-1"), Name: aws.String("default")},
		Models:                []workspacestypes.WorkspaceModel{{Id: aws.String("m-1")}},
		Connectors:            []workspacestypes.WorkspaceAgenticConnector{{Id: aws.String("conn-1")}, {Id: aws.String("conn-2")}},
		AgentEnforcedPolicy:   &workspacestypes.AgentEnforcedPolicyAssociation{PolicyId: aws.String("p-1"), SyncStatus: workspacestypes.EnforcedPolicySyncStatusFailed},
		AgenticRuntimeState:   &workspacestypes.AgenticRuntimeState{Status: workspacestypes.AgenticRuntimeStatusUnknown, ErrorMessage: aws.String("stopped")},
		AgenticManagementMode: workspacestypes.AgenticManagementModeSelfManaged,
	})
	assert.Equal(t, "SELF_MANAGED", args["agenticManagementMode"].Value)
	assert.Equal(t, "rt-1", args["agentRuntimeId"].Value)
	assert.Equal(t, []any{"m-1"}, args["modelIds"].Value)
	assert.Equal(t, "UNKNOWN", args["runtimeStatus"].Value)
	assert.Equal(t, "FAILED", args["agentEnforcedPolicySyncStatus"].Value)
	assert.Nil(t, args["workspaceEnforcedPolicySyncStatus"].Value, "no WorkSpace policy is associated")
	assert.Equal(t, []string{"conn-1", "conn-2"}, refs.connectorIds)
	assert.Equal(t, "p-1", refs.agentPolicyId)
	assert.Empty(t, refs.workspacePolicyId)

	// Synthetic: the service could not report the agent's health.
	none, _ := workspaceAgenticConfigurationArgs("ws2/agenticConfiguration", &workspacestypes.AgenticWorkspaceConfiguration{})
	assert.Nil(t, none["runtimeStatus"].Value)
	assert.Nil(t, none["agentRuntimeId"].Value)
	assert.Nil(t, none["agenticManagementMode"].Value)
}

func TestWorkspacesPersonaArgs(t *testing.T) {
	// Synthetic: an Amazon-managed persona configuration; no target showed this.
	args := workspacesPersonaArgs("us-east-1", workspacestypes.AgenticPersonaConfiguration{
		Id:                    aws.String("pc-1"),
		AgenticManagementMode: workspacestypes.AgenticManagementModeAmazonManaged,
	})
	assert.Equal(t, "AMAZON_MANAGED", args["agenticManagementMode"].Value)

	// Synthetic: a persona configuration that reports no management mode.
	args = workspacesPersonaArgs("us-east-1", workspacestypes.AgenticPersonaConfiguration{Id: aws.String("pc-2")})
	assert.Nil(t, args["agenticManagementMode"].Value)
}

func TestConnectorEndpoint(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want *string
	}{
		// Synthetic: user info, path, query, and fragment are all dropped; the port stays.
		{"full", "https://user:pw@h.example:8443/p?token=abc#f", aws.String("https://h.example:8443")},
		// Synthetic: a webhook-style URL carries its token in the path.
		{"webhook", "https://hooks.example/services/T1/B2/secret", aws.String("https://hooks.example")},
		// Synthetic: a bare query key is dropped.
		{"query key", "https://h/p?secretkey", aws.String("https://h")},
		// Synthetic: an opaque URL has no host to report.
		{"opaque", "mailto:a@b", nil},
		// Synthetic: text that is not a URL with a host.
		{"garbage", "not a url", nil},
		// Synthetic: text that fails to parse.
		{"unparseable", "https://user:pw@[::1/x?token=abc", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := connectorEndpoint(aws.String(c.in))
			if c.want == nil {
				assert.Nil(t, got)
				return
			}
			if assert.NotNil(t, got) {
				assert.Equal(t, *c.want, *got)
			}
		})
	}
	assert.Nil(t, connectorEndpoint(nil))
	assert.Nil(t, connectorEndpoint(aws.String("")))
}

func TestCommandExecutable(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want *string
	}{
		// Synthetic: a leading assignment with a secret is skipped, arguments dropped.
		{"assignment", "API_KEY=sk-123 node server.js", aws.String("node")},
		// Synthetic: env with an assignment, then a full path; only the base name is reported.
		{"env", "env TOKEN=x /usr/bin/python3 -m srv", aws.String("python3")},
		// Synthetic: a quoted assignment can't be split on whitespace.
		{"quoted", `API_KEY="a b" node x`, nil},
		// Synthetic: a command substitution before the executable.
		{"substitution", "TOKEN=$(cat f) node", nil},
		// Synthetic: only assignments, no executable.
		{"only assignment", "FOO=bar", nil},
		// Synthetic: a bare env.
		{"bare env", "env", nil},
		// Synthetic: blank.
		{"blank", "   ", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := commandExecutable(aws.String(c.in))
			if c.want == nil {
				assert.Nil(t, got)
				return
			}
			if assert.NotNil(t, got) {
				assert.Equal(t, *c.want, *got)
			}
		})
	}
	assert.Nil(t, commandExecutable(nil))
}
