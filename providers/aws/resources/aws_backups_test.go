// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestBackupVaultNameFromArn(t *testing.T) {
	tests := []struct {
		name       string
		arn        string
		wantName   string
		wantRegion string
		wantErr    bool
	}{
		{
			name:       "standard vault arn",
			arn:        "arn:aws:backup:us-east-1:123456789012:backup-vault:Default",
			wantName:   "Default",
			wantRegion: "us-east-1",
		},
		{
			name:       "vault name containing dashes",
			arn:        "arn:aws:backup:eu-central-1:123456789012:backup-vault:prod-daily-vault",
			wantName:   "prod-daily-vault",
			wantRegion: "eu-central-1",
		},
		{
			name:    "not an arn",
			arn:     "Default",
			wantErr: true,
		},
		{
			name:    "empty",
			arn:     "",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, region, err := backupVaultNameFromArn(test.arn)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.wantName, name)
			assert.Equal(t, test.wantRegion, region)
		})
	}
}

// TestBackupVaultArgsAreSettableFields pins every argument the vault init
// passes to a field the generated schema can actually set. SetAllData rejects
// an unknown key outright, so a stale argument left behind by a schema change
// does not degrade a field - it fails the whole resource, on every lookup.
func TestBackupVaultArgsAreSettableFields(t *testing.T) {
	args := backupVaultArgs(&backup.DescribeBackupVaultOutput{
		BackupVaultArn:   aws.String("arn:aws:backup:us-east-1:123456789012:backup-vault:Default"),
		BackupVaultName:  aws.String("Default"),
		EncryptionKeyArn: aws.String("arn:aws:kms:us-east-1:123456789012:key/abc"),
		Locked:           aws.Bool(true),
	}, "us-east-1")

	require.NotEmpty(t, args)
	for key := range args {
		_, ok := setDataFields["aws.backup.vault."+key]
		assert.True(t, ok, "aws.backup.vault has no settable field %q", key)
	}

	// The encryption key reaches the resource through the typed encryptionKey
	// accessor, never as a raw ARN argument.
	assert.NotContains(t, args, "encryptionKeyArn")
}

// TestBackupRecoveryPointArgsAreSettableFields pins every argument the
// recovery point constructor passes to a field the generated schema can
// actually set. SetAllData rejects an unknown key outright, so a stale
// argument left behind by a schema change fails the whole resource - and this
// constructor is on both the listing path and the per-recovery-point describe.
func TestBackupRecoveryPointArgsAreSettableFields(t *testing.T) {
	args := backupRecoveryPointArgs(backuptypes.RecoveryPointByBackupVault{
		RecoveryPointArn: aws.String("arn:aws:backup:us-east-1:123456789012:recovery-point:abc"),
		EncryptionKeyArn: aws.String("arn:aws:kms:us-east-1:123456789012:key/abc"),
		IamRoleArn:       aws.String("arn:aws:iam::123456789012:role/service-role/AWSBackupDefaultServiceRole"),
		IsEncrypted:      true,
	}, map[string]any{})

	require.NotEmpty(t, args)
	for key := range args {
		_, ok := setDataFields["aws.backup.vaultRecoveryPoint."+key]
		assert.True(t, ok, "aws.backup.vaultRecoveryPoint has no settable field %q", key)
	}

	// Both ARNs reach the resource through typed accessors, never as raw
	// arguments.
	assert.NotContains(t, args, "encryptionKeyArn")
	assert.NotContains(t, args, "iamRoleArn")
}

// TestBackupProtectedResourceArgs pins every argument to a settable field, and
// keeps the vault and recovery point ARNs out of the arguments: they reach the
// resource only through the typed accessors.
func TestBackupProtectedResourceArgs(t *testing.T) {
	// Synthetic: shape of a ListProtectedResources entry for a DynamoDB table.
	args := backupProtectedResourceArgs("us-east-1", backuptypes.ProtectedResource{
		ResourceArn:          aws.String("arn:aws:dynamodb:us-east-1:123456789012:table/orders"),
		ResourceName:         aws.String("orders"),
		ResourceType:         aws.String("DynamoDB"),
		LastBackupVaultArn:   aws.String("arn:aws:backup:us-east-1:123456789012:backup-vault:Default"),
		LastRecoveryPointArn: aws.String("arn:aws:dynamodb:us-east-1:123456789012:table/orders/backup/01"),
	})

	for key := range args {
		if key == "__id" {
			continue
		}
		_, ok := setDataFields["aws.backup.protectedResource."+key]
		assert.True(t, ok, "aws.backup.protectedResource has no settable field %q", key)
	}
	assert.NotContains(t, args, "lastBackupVaultArn")
	assert.NotContains(t, args, "lastRecoveryPointArn")
	assert.Equal(t, "arn:aws:dynamodb:us-east-1:123456789012:table/orders", args["resourceArn"].Value)

	// Synthetic: no backup time reported reads as null, not year 1.
	assert.Nil(t, args["lastBackupAt"].Value)
}

// TestProtectedResourceIdIsPerRegion covers S3, whose bucket ARNs carry no
// region: the same ARN reported by two regions must not share a cache entry.
func TestProtectedResourceIdIsPerRegion(t *testing.T) {
	// Synthetic: no target showed one ARN in two regions.
	pr := backuptypes.ProtectedResource{ResourceArn: aws.String("arn:aws:s3:::my-bucket")}
	assert.NotEqual(t, protectedResourceId("us-east-1", pr), protectedResourceId("eu-west-1", pr))
}

func TestBackupProtectedResourceAccessorsNullWithoutBackup(t *testing.T) {
	pr := &mqlAwsBackupProtectedResource{}

	vault, err := pr.lastBackupVault()
	require.NoError(t, err)
	assert.Nil(t, vault)
	assert.True(t, pr.LastBackupVault.IsNull())

	rp, err := pr.lastRecoveryPoint()
	require.NoError(t, err)
	assert.Nil(t, rp)
	assert.True(t, pr.LastRecoveryPoint.IsNull())
}

func TestBackupLocalBackupArgs(t *testing.T) {
	// Synthetic: an appliance rule that keeps backups only in the local vault for 14 days.
	args := backupLocalBackupArgs(&backuptypes.LocalBackupConfiguration{
		DeleteAfterDays:        aws.Int64(14),
		BackupToLocalVaultOnly: aws.Bool(true),
	})
	assert.Equal(t, int64(14), args["localBackupDeleteAfterDays"].Value)
	assert.Equal(t, true, args["localBackupToLocalVaultOnly"].Value)
	assert.Nil(t, args["localBackupDeleteAfterNextBackup"].Value, "an unset flag stays null")

	// Synthetic: a rule without a local backup configuration.
	none := backupLocalBackupArgs(nil)
	assert.Len(t, none, 3)
	for k, v := range none {
		assert.Nil(t, v.Value, k)
	}
}

func TestBackupVaultExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsBackupVault{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:backup:us-east-1:" + account + ":backup-vault:main"),
		}
		r.AccessPolicy = setString(doc)
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}

func TestBackupVaultInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:backup:us-east-1:123456789012:backup-vault:prod"
	runtime := testAwsIdentifierRuntime(connection.PlatformBackupVault, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsBackupVault, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsBackupVault(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsBackupVault(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}
