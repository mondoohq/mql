// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	transfertypes "github.com/aws/aws-sdk-go-v2/service/transfer/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestTransferLogGroupArn(t *testing.T) {
	const want = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/transfer/wf:*"
	// The documented form already carries ":*" and must not gain a second one.
	assert.Equal(t, want, transferLogGroupArn("arn:aws:logs:us-east-1:123456789012:log-group:/aws/transfer/wf:*"))
	// A bare ARN gains the suffix so it matches the log group's cached ARN.
	assert.Equal(t, want, transferLogGroupArn("arn:aws:logs:us-east-1:123456789012:log-group:/aws/transfer/wf"))
	assert.Equal(t, "", transferLogGroupArn(""))
	assert.Equal(t, "", transferLogGroupArn("  "))
}

func TestTransferWorkflowIds(t *testing.T) {
	assert.Nil(t, transferWorkflowIds(nil))
	assert.Empty(t, transferWorkflowIds(&transfertypes.WorkflowDetails{}))
	// Synthetic: one workflow on both triggers is listed once; an entry without an id is skipped.
	got := transferWorkflowIds(&transfertypes.WorkflowDetails{
		OnUpload: []transfertypes.WorkflowDetail{
			{WorkflowId: aws.String("w-1111")},
			{WorkflowId: aws.String("w-2222")},
		},
		OnPartialUpload: []transfertypes.WorkflowDetail{
			{WorkflowId: aws.String("w-1111")},
			{WorkflowId: nil},
			{WorkflowId: aws.String("w-3333")},
		},
	})
	assert.Equal(t, []string{"w-1111", "w-2222", "w-3333"}, got)
}

func TestTransferNextToken(t *testing.T) {
	// Synthetic: paging rules; no target needed more than one page of host keys.
	assert.False(t, transferNextToken(nil, nil), "last page")
	assert.False(t, transferNextToken(nil, aws.String("")), "empty token is the last page")
	assert.True(t, transferNextToken(nil, aws.String("t1")), "first page with more to come")
	assert.True(t, transferNextToken(aws.String("t1"), aws.String("t2")), "new token")
	assert.False(t, transferNextToken(aws.String("t1"), aws.String("t1")), "repeated token must stop the walk")
}

func TestTransferSecurityPolicyArgs(t *testing.T) {
	t.Run("server policy with post-quantum key exchange", func(t *testing.T) {
		// Measured: DescribeSecurityPolicy TransferSecurityPolicy-2025-03, us-east-1, 2026-12-03.
		args := transferSecurityPolicyArgs(&transfertypes.DescribedSecurityPolicy{
			SecurityPolicyName: aws.String("TransferSecurityPolicy-2025-03"),
			Fips:               aws.Bool(false),
			Type:               transfertypes.SecurityPolicyResourceTypeServer,
			Protocols:          []transfertypes.SecurityPolicyProtocol{"SFTP", "FTPS"},
			SshKexs: []string{
				"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
				"ecdh-sha2-nistp256", "curve25519-sha256",
			},
			SshCiphers: []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
			SshMacs:    []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"},
			TlsCiphers: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		})
		assert.Equal(t, "TransferSecurityPolicy-2025-03", args["name"].Value)
		assert.Equal(t, "SERVER", args["type"].Value)
		assert.Equal(t, false, args["fips"].Value)
		assert.Equal(t, []any{"SFTP", "FTPS"}, args["protocols"].Value)
		assert.Equal(t, []any{
			"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
			"ecdh-sha2-nistp256", "curve25519-sha256",
		}, args["sshKexs"].Value)
		assert.Equal(t, []any{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}, args["sshCiphers"].Value)
		assert.Equal(t, []any{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"}, args["sshMacs"].Value)
		assert.Equal(t, []any{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, args["tlsCiphers"].Value)
		// Measured: server policies return no host key algorithms.
		assert.Empty(t, args["sshHostKeyAlgorithms"].Value)
	})

	t.Run("connector policy", func(t *testing.T) {
		// Measured: DescribeSecurityPolicy TransferSFTPConnectorSecurityPolicy-2024-03, us-east-1, 2026-12-03.
		args := transferSecurityPolicyArgs(&transfertypes.DescribedSecurityPolicy{
			SecurityPolicyName:   aws.String("TransferSFTPConnectorSecurityPolicy-2024-03"),
			Fips:                 aws.Bool(false),
			Type:                 transfertypes.SecurityPolicyResourceTypeConnector,
			Protocols:            []transfertypes.SecurityPolicyProtocol{"SFTP"},
			SshKexs:              []string{"curve25519-sha256", "diffie-hellman-group16-sha512"},
			SshHostKeyAlgorithms: []string{"rsa-sha2-256", "ecdsa-sha2-nistp256"},
		})
		assert.Equal(t, "CONNECTOR", args["type"].Value)
		assert.Equal(t, []any{"rsa-sha2-256", "ecdsa-sha2-nistp256"}, args["sshHostKeyAlgorithms"].Value)
		assert.Empty(t, args["tlsCiphers"].Value)
	})

	t.Run("fips not reported", func(t *testing.T) {
		// Synthetic: Fips is optional in the API model; no target showed it absent.
		args := transferSecurityPolicyArgs(&transfertypes.DescribedSecurityPolicy{
			SecurityPolicyName: aws.String("TransferSecurityPolicy-2018-11"),
		})
		assert.Nil(t, args["fips"].Value, "absent fips is null, not false")
	})
}

func TestTransferHostKeyArgs(t *testing.T) {
	t.Run("default service-managed key", func(t *testing.T) {
		// Measured: ListHostKeys on a new SFTP server, us-east-1, 2026-12-03. The key
		// created with the server has no description.
		args, secretArn := transferHostKeyArgs(&transfertypes.ListedHostKey{
			Arn:         aws.String("arn:aws:transfer:us-east-1:123456789012:host-key/s-1ef97b15c75b4908a/hostkey-58b42639127241968"),
			HostKeyId:   aws.String("hostkey-58b42639127241968"),
			Type:        aws.String("ssh-rsa"),
			StorageType: transfertypes.HostKeyStorageTypeServiceManaged,
		})
		assert.Equal(t, "hostkey-58b42639127241968", args["hostKeyId"].Value)
		assert.Equal(t, "ssh-rsa", args["type"].Value)
		assert.Equal(t, "SERVICE_MANAGED", args["storageType"].Value)
		assert.Nil(t, args["description"].Value, "absent description is null, not empty")
		assert.Nil(t, args["importedAt"].Value)
		assert.Empty(t, secretArn)
	})

	t.Run("key stored in Secrets Manager", func(t *testing.T) {
		// Synthetic: SECRETS_MANAGER storage; the measured server only had service-managed keys.
		const secret = "arn:aws:secretsmanager:us-east-1:123456789012:secret:hostkey-AbCdEf"
		args, secretArn := transferHostKeyArgs(&transfertypes.ListedHostKey{
			Arn:         aws.String("arn:aws:transfer:us-east-1:123456789012:host-key/s-1/hostkey-2"),
			Type:        aws.String("ssh-ed25519"),
			StorageType: transfertypes.HostKeyStorageTypeSecretsManager,
			SecretId:    aws.String(secret),
		})
		assert.Equal(t, "SECRETS_MANAGER", args["storageType"].Value)
		assert.Equal(t, secret, secretArn)
	})
}

func transferConnectorWithDetail(c *transfertypes.DescribedConnector) *mqlAwsTransferConnector {
	a := &mqlAwsTransferConnector{}
	a.fetched = true
	a.descResp = &transfer.DescribeConnectorOutput{Connector: c}
	return a
}

func TestTransferConnectorProtocolSettings(t *testing.T) {
	t.Run("AS2 connector", func(t *testing.T) {
		// Measured: DescribeConnector on an AS2 connector created with these
		// settings, us-east-1, 2026-12-03.
		a := transferConnectorWithDetail(&transfertypes.DescribedConnector{
			As2Config: &transfertypes.As2ConnectorConfig{
				EncryptionAlgorithm: transfertypes.EncryptionAlgDesEde3Cbc,
				SigningAlgorithm:    transfertypes.SigningAlgSha1,
				MdnSigningAlgorithm: transfertypes.MdnSigningAlgDefault,
				MdnResponse:         transfertypes.MdnResponseNone,
				Compression:         transfertypes.CompressionEnumZlib,
				LocalProfileId:      aws.String("p-1111111111111111a"),
				PartnerProfileId:    aws.String("p-2222222222222222b"),
			},
		})
		for name, fn := range map[string]func() (string, error){
			"DES_EDE3_CBC":        a.as2EncryptionAlgorithm,
			"SHA1":                a.as2SigningAlgorithm,
			"DEFAULT":             a.as2MdnSigningAlgorithm,
			"NONE":                a.as2MdnResponse,
			"ZLIB":                a.as2Compression,
			"p-1111111111111111a": a.as2LocalProfileId,
			"p-2222222222222222b": a.as2PartnerProfileId,
		} {
			got, err := fn()
			require.NoError(t, err)
			assert.Equal(t, name, got)
		}
		keys, err := a.sftpTrustedHostKeys()
		require.NoError(t, err)
		assert.Nil(t, keys)
		assert.True(t, a.SftpTrustedHostKeys.IsNull())
	})

	t.Run("SFTP connector", func(t *testing.T) {
		// Measured: DescribeConnector on an SFTP connector, us-east-1,
		// 2026-12-03. The key was uploaded as "<host> <type> <body>"; AWS
		// returns it without the host name.
		const hostKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCxZwTGScO8dIXS9ouE0bQS9ooYLjzTd9D0sSguJMazw5qwcjVvBMqRuw+frFcXjILVDtn/JRyhm5frSh4orp1I="
		a := transferConnectorWithDetail(&transfertypes.DescribedConnector{
			SftpConfig: &transfertypes.SftpConnectorConfig{
				TrustedHostKeys: []string{hostKey},
			},
		})
		keys, err := a.sftpTrustedHostKeys()
		require.NoError(t, err)
		assert.Equal(t, []any{hostKey}, keys)
		assert.False(t, a.SftpTrustedHostKeys.IsNull())

		enc, err := a.as2EncryptionAlgorithm()
		require.NoError(t, err)
		assert.Equal(t, "", enc)
		assert.True(t, a.As2EncryptionAlgorithm.IsNull())
		_, err = a.as2PartnerProfileId()
		require.NoError(t, err)
		assert.True(t, a.As2PartnerProfileId.IsNull())
	})

	t.Run("SFTP connector without pinned host keys", func(t *testing.T) {
		// Synthetic: TrustedHostKeys is optional; no connector without one was created.
		a := transferConnectorWithDetail(&transfertypes.DescribedConnector{
			SftpConfig: &transfertypes.SftpConnectorConfig{},
		})
		keys, err := a.sftpTrustedHostKeys()
		require.NoError(t, err)
		assert.Equal(t, []any{}, keys)
		assert.False(t, a.SftpTrustedHostKeys.IsNull())
	})
}

func TestTransferServerIsPublic(t *testing.T) {
	// Synthetic: a PUBLIC endpoint has no endpoint details and is internet-facing.
	assert.True(t, transferServerIsPublic("PUBLIC", nil))

	// Synthetic: a VPC endpoint with Elastic IPs attached is internet-facing.
	assert.True(t, transferServerIsPublic("VPC", &transfertypes.EndpointDetails{
		VpcId:                aws.String("vpc-0a1b2c3d"),
		AddressAllocationIds: []string{"eipalloc-0123456789abcdef0"},
	}))

	// Synthetic: a VPC endpoint without Elastic IPs is reachable only from the VPC.
	assert.False(t, transferServerIsPublic("VPC", &transfertypes.EndpointDetails{
		VpcId:     aws.String("vpc-0a1b2c3d"),
		SubnetIds: []string{"subnet-0a1b2c3d"},
	}))

	// Synthetic: a VPC endpoint whose details were not returned is not reported public.
	assert.False(t, transferServerIsPublic("VPC", nil))

	// Synthetic: the legacy VPC_ENDPOINT type is private even when allocation ids are present.
	assert.False(t, transferServerIsPublic("VPC_ENDPOINT", &transfertypes.EndpointDetails{
		AddressAllocationIds: []string{"eipalloc-0123456789abcdef0"},
	}))
}

func TestTransferServerUsers(t *testing.T) {
	server := func(rt *plugin.Runtime, idp transfertypes.IdentityProviderType) *mqlAwsTransferServer {
		return &mqlAwsTransferServer{
			MqlRuntime:           rt,
			Region:               setString("us-east-1"),
			ServerId:             setString("s-0123456789abcdef0"),
			IdentityProviderType: setString(string(idp)),
		}
	}

	// Synthetic: two pages of users; no target showed this.
	t.Run("service managed", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*transfer.ListUsersInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			assert.Equal(t, "s-0123456789abcdef0", aws.ToString(in.ServerId))
			if in.NextToken == nil {
				return &transfer.ListUsersOutput{NextToken: aws.String("next"), Users: []transfertypes.ListedUser{{
					Arn:               aws.String("arn:aws:transfer:us-east-1:123456789012:user/s-0123456789abcdef0/alice"),
					UserName:          aws.String("alice"),
					Role:              aws.String("arn:aws:iam::123456789012:role/transfer"),
					HomeDirectory:     aws.String("/bucket/home/alice"),
					HomeDirectoryType: transfertypes.HomeDirectoryTypePath,
					SshPublicKeyCount: aws.Int32(2),
				}}}, nil
			}
			return &transfer.ListUsersOutput{Users: []transfertypes.ListedUser{
				{Arn: aws.String("arn:aws:transfer:us-east-1:123456789012:user/s-0123456789abcdef0/bob"), UserName: aws.String("bob")},
			}}, nil
		})
		got := server(rt, transfertypes.IdentityProviderTypeServiceManaged).GetUsers()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 2)
		alice := got.Data[0].(*mqlAwsTransferServerUser)
		assert.Equal(t, "alice", alice.Name.Data)
		assert.Equal(t, "/bucket/home/alice", alice.HomeDirectory.Data)
		assert.Equal(t, "PATH", alice.HomeDirectoryType.Data)
		assert.Equal(t, int64(2), alice.SshPublicKeyCount.Data)
		assert.Equal(t, "arn:aws:iam::123456789012:role/transfer", aws.ToString(alice.cacheRoleArn))
		bob := got.Data[1].(*mqlAwsTransferServerUser)
		assert.Equal(t, "bob", bob.Name.Data)
		role := bob.GetIamRole()
		require.NoError(t, role.Error)
		assert.True(t, role.IsNull())
	})

	// Synthetic: users live in the external provider, so no call is made.
	t.Run("external identity provider", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		got := server(rt, transfertypes.IdentityProviderTypeAwsLambda).GetUsers()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "transfer:ListUsers", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return server(rt, transfertypes.IdentityProviderTypeServiceManaged).GetUsers()
		})
	})
}
