// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/aws/resources"
)

func TestParseCLIValidForms(t *testing.T) {
	// Synthetic: one case per form the connector help documents.
	tests := []struct {
		name     string
		args     []string
		connType string
		host     string
		opts     map[string]string
		cred     vault.CredentialType
		credUser string
	}{
		{name: "account", args: nil, connType: "aws"},
		{name: "account, empty args", args: []string{}, connType: "aws"},
		{
			name: "instance-connect", args: []string{"ec2", "instance-connect", "ec2-user@i-0123456789abcdef0"},
			connType: "ssh", host: "i-0123456789abcdef0", opts: map[string]string{"instance": "i-0123456789abcdef0"},
			cred: vault.CredentialType_aws_ec2_instance_connect, credUser: "ec2-user",
		},
		{
			name: "ssm", args: []string{"ec2", "ssm", "ec2-user@i-0123456789abcdef0"},
			connType: "ssh", host: "i-0123456789abcdef0", opts: map[string]string{"instance": "i-0123456789abcdef0"},
			cred: vault.CredentialType_aws_ec2_ssm_session, credUser: "ec2-user",
		},
		{
			name: "ebs instance id", args: []string{"ec2", "ebs", "i-0123456789abcdef0"},
			connType: "ebs", host: "i-0123456789abcdef0", opts: map[string]string{"type": "instance", "id": "i-0123456789abcdef0"},
		},
		{
			name: "ebs instance", args: []string{"ec2", "ebs", "instance", "i-0123456789abcdef0"},
			connType: "ebs", host: "i-0123456789abcdef0", opts: map[string]string{"type": "instance", "id": "i-0123456789abcdef0"},
		},
		{
			name: "ebs volume", args: []string{"ec2", "ebs", "volume", "vol-0123456789abcdef0"},
			connType: "ebs", host: "vol-0123456789abcdef0", opts: map[string]string{"type": "volume", "id": "vol-0123456789abcdef0"},
		},
		{
			name: "ebs snapshot", args: []string{"ec2", "ebs", "snapshot", "snap-0123456789abcdef0"},
			connType: "ebs", host: "snap-0123456789abcdef0", opts: map[string]string{"type": "snapshot", "id": "snap-0123456789abcdef0"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "aws", Args: tc.args})
			require.NoError(t, err)
			require.NotNil(t, res.Asset)
			require.Len(t, res.Asset.Connections, 1)
			conn := res.Asset.Connections[0]
			assert.Equal(t, tc.connType, conn.Type)
			assert.Equal(t, tc.host, conn.Host)
			if tc.connType == "aws" {
				assert.Equal(t, []string{resources.DiscoveryAuto}, conn.Discover.Targets)
				return
			}
			assert.Equal(t, tc.opts, conn.Options)
			if tc.cred != vault.CredentialType_undefined {
				require.Len(t, conn.Credentials, 1)
				assert.Equal(t, tc.cred, conn.Credentials[0].Type)
				assert.Equal(t, tc.credUser, conn.Credentials[0].User)
			}
		})
	}
}

func TestParseCLIInvalidForms(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		reason string
	}{
		// Measured: the command from issue #3258; the aws 14.22.0 provider ran an account scan for it, 2026-12-04.
		{"ebs without ec2", []string{"ebs", "snapshot", "i-0123456789abcdef0"}, `unknown command "ebs"`},
		// Synthetic: the other wrong forms.
		{"unknown command", []string{"s3"}, `unknown command "s3"`},
		{"ec2 alone", []string{"ec2"}, "missing ec2 subcommand"},
		{"unknown ec2 subcommand", []string{"ec2", "instance", "i-0123456789abcdef0"}, `unknown ec2 subcommand "instance"`},
		{"ec2 subcommand without target", []string{"ec2", "ebs"}, "ec2 ebs takes"},
		{"ebs target type without id", []string{"ec2", "ebs", "snapshot"}, `missing id after "snapshot"`},
		{"ebs unknown target type", []string{"ec2", "ebs", "image", "ami-0123456789abcdef0"}, `unknown ebs target type "image"`},
		{"instance-connect without user", []string{"ec2", "instance-connect", "i-0123456789abcdef0"}, "expected <user@host>"},
		{"ssm with empty host", []string{"ec2", "ssm", "ec2-user@"}, "expected <user@host>"},
		{"ssm extra argument", []string{"ec2", "ssm", "ec2-user@i-0123456789abcdef0", "extra"}, "takes exactly one <user@host> argument"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "aws", Args: tc.args})
			require.Error(t, err)
			assert.Nil(t, res)
			assert.Contains(t, err.Error(), tc.reason)
			assert.Contains(t, err.Error(), validCommandForms)
		})
	}
}

func TestParseFlagsToOptionsSshAgent(t *testing.T) {
	on := parseFlagsToOptions(map[string]*llx.Primitive{resources.OptionSshAgent: llx.BoolPrimitive(true)})
	assert.Equal(t, "true", on[resources.OptionSshAgent])

	off := parseFlagsToOptions(map[string]*llx.Primitive{resources.OptionSshAgent: llx.BoolPrimitive(false)})
	assert.NotContains(t, off, resources.OptionSshAgent)
}

func TestParseCLIScope(t *testing.T) {
	// Synthetic: --scope is case-insensitive and reaches the asset options
	// upper-cased, the form aws.waf compares against.
	res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{
		Connector: "aws",
		Flags:     map[string]*llx.Primitive{"scope": llx.StringPrimitive("regional")},
	})
	require.NoError(t, err)
	assert.Equal(t, "REGIONAL", res.Asset.Options["scope"])

	res, err = (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "aws"})
	require.NoError(t, err)
	assert.NotContains(t, res.Asset.Options, "scope")

	_, err = (&Service{}).ParseCLI(&plugin.ParseCLIReq{
		Connector: "aws",
		Flags:     map[string]*llx.Primitive{"scope": llx.StringPrimitive("global")},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CLOUDFRONT and REGIONAL")
}
