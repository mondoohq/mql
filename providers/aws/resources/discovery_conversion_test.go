// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	emrtypes "github.com/aws/aws-sdk-go-v2/service/emr/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// TestEc2InstanceIsDiscoverable pins which instance states become scan targets.
//
// A terminated instance stays visible to DescribeInstances for about an hour
// after it goes away, and it has no interfaces, volumes or SSM agent, so
// addConnectionInfoToEc2Asset gives it no connections and the scan reports it
// as an asset it could not connect to. Stopped instances must keep being
// discovered: they still hold their volumes and are reachable through EBS.
func TestEc2InstanceIsDiscoverable(t *testing.T) {
	cases := []struct {
		state string
		want  bool
	}{
		{string(types.InstanceStateNameRunning), true},
		{string(types.InstanceStateNamePending), true},
		{string(types.InstanceStateNameStopping), true},
		{string(types.InstanceStateNameStopped), true},
		{string(types.InstanceStateNameShuttingDown), false},
		{string(types.InstanceStateNameTerminated), false},
		// An unrecognized state errs toward discovering it: a state this code
		// has not seen is not evidence the instance is gone.
		{"some-future-state", true},
		{"", true},
	}

	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			assert.Equal(t, tc.want, ec2InstanceIsDiscoverable(tc.state))
		})
	}
}

// TestEc2InstanceIsDiscoverableAgreesWithStateMapping ties the two functions
// together: every state this drops must be one the state mapping already calls
// terminated, so the filter cannot drift from what the asset would report.
func TestEc2InstanceIsDiscoverableAgreesWithStateMapping(t *testing.T) {
	for _, state := range []string{
		string(types.InstanceStateNameRunning),
		string(types.InstanceStateNamePending),
		string(types.InstanceStateNameStopping),
		string(types.InstanceStateNameStopped),
		string(types.InstanceStateNameShuttingDown),
		string(types.InstanceStateNameTerminated),
	} {
		if !ec2InstanceIsDiscoverable(state) {
			assert.Equal(t, inventory.State_STATE_TERMINATED, mapEc2InstanceStateCode(state),
				"state %q is dropped from discovery but does not map to terminated", state)
		}
	}
}

func TestEmrClusterIsDiscoverable(t *testing.T) {
	cases := []struct {
		name   string
		status any
		want   bool
	}{
		{"starting", map[string]any{"State": string(emrtypes.ClusterStateStarting)}, true},
		{"running", map[string]any{"State": string(emrtypes.ClusterStateRunning)}, true},
		{"waiting", map[string]any{"State": string(emrtypes.ClusterStateWaiting)}, true},
		{"terminating", map[string]any{"State": string(emrtypes.ClusterStateTerminating)}, true},
		{"terminated", map[string]any{"State": string(emrtypes.ClusterStateTerminated)}, false},
		{"terminated with errors", map[string]any{"State": string(emrtypes.ClusterStateTerminatedWithErrors)}, false},
		{"no state", map[string]any{}, true},
		{"nil status", nil, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, emrClusterIsDiscoverable(tc.status))
		})
	}
}

func TestRegionalAssetName(t *testing.T) {
	// Synthetic: AWS creates a "primary" Athena workgroup in every region, so the
	// region is what tells two of them apart.
	assert.Equal(t, "primary (us-east-1)", regionalAssetName("primary", "us-east-1"))
	assert.Equal(t, "primary (eu-west-1)", regionalAssetName("primary", "eu-west-1"))
	// Synthetic: no region known, the name is left as is rather than "name ()".
	assert.Equal(t, "primary", regionalAssetName("primary", ""))
}

func credentialTypes(creds []*vault.Credential) []vault.CredentialType {
	out := make([]vault.CredentialType, len(creds))
	for i, c := range creds {
		out[i] = c.Type
	}
	return out
}

func TestEc2InstanceConnections(t *testing.T) {
	opts := map[string]string{"region": "us-east-1", "profile": "p", "instance": "i-0123456789abcdef0"}
	base := ec2ConnectionTarget{
		instanceId: "i-0123456789abcdef0",
		privateIp:  "10.0.0.5",
		user:       "ec2-user",
		options:    opts,
	}

	t.Run("public ip: instance connect only by default", func(t *testing.T) {
		target := base
		target.publicIp = "203.0.113.10"
		target.running = true

		conns := ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, "ssh", conns[0].Type)
		assert.Equal(t, "203.0.113.10", conns[0].Host)
		assert.Equal(t, []vault.CredentialType{
			vault.CredentialType_aws_ec2_instance_connect,
		}, credentialTypes(conns[0].Credentials))
	})

	t.Run("public ip with --ssh-agent: instance connect, then the ssh agent", func(t *testing.T) {
		target := base
		target.publicIp = "203.0.113.10"
		target.running = true
		target.sshAgent = true

		conns := ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, []vault.CredentialType{
			vault.CredentialType_aws_ec2_instance_connect,
			vault.CredentialType_ssh_agent,
		}, credentialTypes(conns[0].Credentials))
		for _, c := range conns[0].Credentials {
			assert.Equal(t, "ec2-user", c.User)
		}
	})

	t.Run("public ip and ssm online: ssm joins the ssh connection", func(t *testing.T) {
		target := base
		target.publicIp = "203.0.113.10"
		target.running = true
		target.ssmOnline = true

		conns := ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, []vault.CredentialType{
			vault.CredentialType_aws_ec2_instance_connect,
			vault.CredentialType_aws_ec2_ssm_session,
		}, credentialTypes(conns[0].Credentials))

		target.sshAgent = true
		conns = ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, []vault.CredentialType{
			vault.CredentialType_aws_ec2_instance_connect,
			vault.CredentialType_ssh_agent,
			vault.CredentialType_aws_ec2_ssm_session,
		}, credentialTypes(conns[0].Credentials))
	})

	t.Run("ssm only: --ssh-agent adds nothing without an ssh connection", func(t *testing.T) {
		target := base
		target.running = true
		target.ssmOnline = true
		target.sshAgent = true

		conns := ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, []vault.CredentialType{vault.CredentialType_aws_ec2_ssm_session}, credentialTypes(conns[0].Credentials))
	})

	t.Run("no public ip, ssm online: one ssm connection to the private ip", func(t *testing.T) {
		target := base
		target.running = true
		target.ssmOnline = true

		conns := ec2InstanceConnections(target)
		require.Len(t, conns, 1)
		assert.Equal(t, "aws_ec2", conns[0].Runtime)
		assert.Equal(t, "10.0.0.5", conns[0].Host)
		assert.Equal(t, []vault.CredentialType{vault.CredentialType_aws_ec2_ssm_session}, credentialTypes(conns[0].Credentials))
	})

	t.Run("stopped instance with a public ip and no ssm: no connection", func(t *testing.T) {
		target := base
		target.publicIp = "203.0.113.10"

		assert.Empty(t, ec2InstanceConnections(target))
	})

	t.Run("connections do not share the options map", func(t *testing.T) {
		target := base
		target.publicIp = "203.0.113.10"
		target.running = true

		conns := ec2InstanceConnections(target)
		conns[0].Options["instance"] = "changed"
		assert.Equal(t, "i-0123456789abcdef0", opts["instance"])
	})
}

func TestGetProbableUsernameFromImageName(t *testing.T) {
	// Expected users follow AWS's "Default user names" list in the EC2 user
	// guide, centos.org for CentOS Stream and Fedora CoreOS's docs for core.
	tests := []struct {
		name  string
		image string
		want  string
	}{
		// Measured: latest public AMI names in us-east-1 from
		// `aws ec2 describe-images`, 2026-12-07.
		{"ubuntu", "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20261205", "ubuntu"},
		{"debian", "debian-12-amd64-20261130-2678", "admin"},
		{"fedora cloud", "Fedora-Cloud-Base-AmazonEC2.x86_64-ELN-20261207.2", "fedora"},
		{"fedora coreos", "fedora-coreos-45.20261207.20.1-aarch64", "core"},
		{"rocky", "Rocky-9-EC2-Base-9.9-20261112.0.x86_64", "rocky"},
		{"centos stream 9", "CentOS Stream 9 aarch64 20261130", "ec2-user"},
		{"centos stream 10", "CentOS Stream 10 aarch64 20261130", "ec2-user"},
		{"almalinux", "AlmaLinux OS 9.9.20261130 x86_64", "ec2-user"},
		{"suse", "suse-sles-15-sp6-chost-byos-v20261116-hvm-ssd-arm64", "ec2-user"},
		{"freebsd", "FreeBSD 14.5-STABLE-arm64-20261203 UEFI-PREFERRED cloud-init UFS", "ec2-user"},

		// Synthetic: Bitnami's naming scheme, which names its Debian base; no
		// Bitnami AMI was listed.
		{"bitnami on debian", "bitnami-wordpress-6.6.2-r0-debian-12-amd64", "bitnami"},
		// Synthetic: CentOS 7 and Stream 8 names, both retired; their user is centos.
		{"centos 7", "CentOS Linux 7 x86_64 HVM EBS ENA 2002_01", "centos"},
		{"centos stream 8", "CentOS Stream 8 x86_64 20240101", "centos"},
		{"centos stream 8 lowercase", "centos-stream-8-x86_64", "centos"},
		// Synthetic: unknown or missing image name.
		{"amazon linux", "al2023-ami-2023.6.20241010.0-kernel-6.1-x86_64", "ec2-user"},
		{"empty", "", "ec2-user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getProbableUsernameFromImageName(tt.image))
		})
	}
}
