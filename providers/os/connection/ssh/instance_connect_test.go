// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// failingInstanceConnect points the AWS SDK at an empty shared config and
// names a profile that isn't in it, so EC2 Instance Connect fails before any
// network call.
func failingInstanceConnect(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	require.NoError(t, os.WriteFile(cfg, nil, 0o600))
	t.Setenv("AWS_CONFIG_FILE", cfg)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", cfg)
	t.Setenv("SSH_AUTH_SOCK", "")
	return map[string]string{"profile": "does-not-exist", "region": "us-east-1", "instance": "i-0123456789abcdef0"}
}

func TestInstanceConnectFailureFallsThroughToOtherCredentials(t *testing.T) {
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
			{Type: vault.CredentialType_ssh_agent, User: "ec2-user"},
		},
	}

	_, _, err := prepareConnectionContext(context.Background(), conf)
	require.NoError(t, err)
	// the host is only rewritten when Instance Connect succeeds
	assert.Equal(t, "203.0.113.10", conf.Host)
}

func TestInstanceConnectFailureIsReturnedWhenItIsTheOnlyCredential(t *testing.T) {
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
		},
	}

	_, _, err := prepareConnectionContext(context.Background(), conf)
	require.Error(t, err)
}
