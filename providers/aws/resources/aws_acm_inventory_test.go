// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/stretchr/testify/assert"
)

func TestIsAcmResourceNotFound(t *testing.T) {
	// Synthetic: the answer before the inventory was ever configured, wrapped as the SDK does.
	assert.True(t, isAcmResourceNotFound(fmt.Errorf("operation error: %w", &acmtypes.ResourceNotFoundException{Message: aws.String("not configured")})))
	assert.False(t, isAcmResourceNotFound(&acmtypes.AccessDeniedException{}))
	assert.False(t, isAcmResourceNotFound(errors.New("dial tcp: connection refused")))
}

func TestAcmInventoryConfigurationArgs(t *testing.T) {
	// Synthetic: an organization collecting from every account in two regions, with notifications on.
	args := acmInventoryConfigurationArgs(&acmtypes.InventoryConfiguration{
		Status:             acmtypes.InventoryStatusEnabled,
		ProvisioningStatus: acmtypes.ProvisioningStatusEnabled,
		HomeRegion:         aws.String("us-east-1"),
		DataRetentionDays:  aws.Int32(90),
		AccountScope:       &acmtypes.AccountScope{Mode: acmtypes.AccountScopeModeAllAccounts},
		RegionalScope:      &acmtypes.RegionalScope{Mode: acmtypes.RegionalScopeModeInclude, Regions: []string{"us-east-1", "eu-west-1"}},
		ExpiryNotification: &acmtypes.InventoryExpiryNotification{Enabled: aws.Bool(true), LeadTimeDays: aws.Int32(30), Frequency: acmtypes.InventoryNotificationFrequencyOnce},
		LifecycleManagement: &acmtypes.LifecycleManagementConfiguration{
			Status: acmtypes.LifecycleManagementStatusDisabled,
		},
		InventoryTierConfiguration: &acmtypes.InventoryTierConfiguration{Tier: acmtypes.InventoryTierPro},
	})
	assert.Equal(t, "ENABLED", args["status"].Value)
	assert.Equal(t, "us-east-1", args["homeRegion"].Value)
	assert.Equal(t, int64(90), args["dataRetentionDays"].Value)
	assert.Equal(t, "ALL_ACCOUNTS", args["accountScopeMode"].Value)
	assert.Equal(t, []any{}, args["accountIds"].Value)
	assert.Equal(t, "INCLUDE", args["regionalScopeMode"].Value)
	assert.Equal(t, []any{"us-east-1", "eu-west-1"}, args["regions"].Value)
	assert.Equal(t, true, args["expiryNotificationEnabled"].Value)
	assert.Equal(t, int64(30), args["expiryNotificationLeadTimeDays"].Value)
	assert.Equal(t, "ONCE", args["expiryNotificationFrequency"].Value)
	assert.Equal(t, "DISABLED", args["lifecycleManagementStatus"].Value)
	assert.Equal(t, "PRO", args["tier"].Value)

	// Synthetic: an organization without a plan reports no tier.
	noPlan := acmInventoryConfigurationArgs(&acmtypes.InventoryConfiguration{Status: acmtypes.InventoryStatusDisabled})
	assert.Nil(t, noPlan["tier"].Value)
	assert.Nil(t, noPlan["expiryNotificationEnabled"].Value)
	assert.Nil(t, noPlan["regions"].Value)
}

func TestAcmInventoryCertificateArgs(t *testing.T) {
	notAfter := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	// Synthetic: an imported X.509 certificate with a high-severity finding.
	args := acmInventoryCertificateArgs(acmtypes.InventoryCertificate{
		Identifier:             aws.String("cert-1"),
		MaterialType:           acmtypes.MaterialTypeX509Certificate,
		Identity:               &acmtypes.InventoryCertificateIdentity{Subject: aws.String("CN=example.com"), Identifiers: []string{"example.com"}},
		Validity:               &acmtypes.ValidityWindow{NotAfter: &notAfter},
		UsageCount:             aws.Int64(3),
		HighestFindingSeverity: acmtypes.CertificateHealthSeverityHigh,
		X509Details: &acmtypes.InventoryX509Details{
			IssuanceType: acmtypes.IssuanceTypeImported,
			KeySizeBits:  aws.Int32(2048),
		},
	})
	assert.Equal(t, "aws.acm.inventoryCertificate/cert-1", args["__id"].Value)
	assert.Equal(t, "CN=example.com", args["subject"].Value)
	assert.Equal(t, []any{"example.com"}, args["identifiers"].Value)
	assert.Equal(t, &notAfter, args["notAfter"].Value)
	assert.Nil(t, args["notBefore"].Value)
	assert.Equal(t, "IMPORTED", args["issuanceType"].Value)
	assert.Equal(t, int64(2048), args["keySizeBits"].Value)
	assert.Equal(t, int64(3), args["usageCount"].Value)
	assert.Equal(t, "HIGH", args["highestFindingSeverity"].Value)

	// Synthetic: material without X.509 details leaves those fields null.
	bare := acmInventoryCertificateArgs(acmtypes.InventoryCertificate{Identifier: aws.String("cert-2")})
	assert.Nil(t, bare["issuanceType"].Value)
	assert.Nil(t, bare["keySizeBits"].Value)
	assert.Nil(t, bare["subject"].Value)
}

func TestAcmInventoryFindingArgs(t *testing.T) {
	// Synthetic: a finding on a certificate series in a member account.
	args := acmInventoryFindingArgs(acmtypes.InventoryFinding{
		FindingId: aws.String("f-1"),
		RuleId:    acmtypes.FindingRuleIdExpiredCertificateInUse,
		Severity:  acmtypes.FindingSeverityCritical,
		Scope: &acmtypes.FindingScopeMemberSeries{Value: acmtypes.SeriesFindingContext{
			AccountId:      aws.String("210987654321"),
			CertificateArn: aws.String("arn:aws:acm:eu-west-1:210987654321:certificate/abc"),
			Region:         aws.String("eu-west-1"),
		}},
	})
	assert.Equal(t, "EXPIRED_CERTIFICATE_IN_USE", args["ruleId"].Value)
	assert.Equal(t, "CRITICAL", args["severity"].Value)
	assert.Equal(t, "210987654321", args["accountId"].Value)
	assert.Equal(t, "arn:aws:acm:eu-west-1:210987654321:certificate/abc", args["certificateArn"].Value)
	assert.Equal(t, "eu-west-1", args["region"].Value)
	assert.Nil(t, args["reason"].Value, "a single-cause rule has no reason")

	// Synthetic: a scope member this SDK version does not know leaves the series fields null.
	unknown := acmInventoryFindingArgs(acmtypes.InventoryFinding{FindingId: aws.String("f-2"), Scope: &acmtypes.UnknownUnionMember{Tag: "future"}})
	assert.Nil(t, unknown["certificateArn"].Value)
	assert.Nil(t, unknown["accountId"].Value)
}
