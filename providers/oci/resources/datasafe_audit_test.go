// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/datasafe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOciDataSafeSplitTarget(t *testing.T) {
	id := "ocid1.datasafetarget.oc1..one"

	// Synthetic: a target database profile; no target showed this.
	db, group := ociDataSafeSplitTarget("TARGET_DATABASE", &id)
	assert.Equal(t, id, db)
	assert.Nil(t, group)

	// Synthetic: a group profile must not be resolved as a target database; no target showed this.
	db, group = ociDataSafeSplitTarget(ociDataSafeTargetGroupType, &id)
	assert.Empty(t, db)
	require.NotNil(t, group)
	assert.Equal(t, id, *group)

	// Synthetic: targetType omitted, as on profiles created before groups existed; no target showed this.
	db, group = ociDataSafeSplitTarget("", &id)
	assert.Equal(t, id, db)
	assert.Nil(t, group)

	// Synthetic: no target id at all; no target showed this.
	db, group = ociDataSafeSplitTarget("TARGET_DATABASE", nil)
	assert.Empty(t, db)
	assert.Nil(t, group)
}

// The enum values the deployment and audit profile report for a group must
// match the constant the split compares against.
func TestOciDataSafeTargetGroupTypeMatchesSDK(t *testing.T) {
	assert.Equal(t, ociDataSafeTargetGroupType, string(datasafe.AuditProfileTargetTypeTargetDatabaseGroup))
	assert.Equal(t, ociDataSafeTargetGroupType, string(datasafe.SecurityPolicyDeploymentTargetTypeDatabaseGroup))
}

func TestOciDataSafeAuditProfileArgs(t *testing.T) {
	// Synthetic: list response of a target database profile with paid usage on; no target showed this.
	raw := `{
		"id": "ocid1.datasafeauditprofile.oc1..p1",
		"compartmentId": "ocid1.compartment.oc1..c1",
		"displayName": "profile1",
		"targetId": "ocid1.datasafetargetdatabase.oc1..t1",
		"targetType": "TARGET_DATABASE",
		"lifecycleState": "ACTIVE",
		"isPaidUsageEnabled": true,
		"onlineMonths": 12,
		"offlineMonths": 60,
		"isOverrideGlobalRetentionSetting": true,
		"auditCollectedVolume": 1234567,
		"timeCreated": "2026-01-02T03:04:05Z",
		"timeUpdated": "2026-02-03T04:05:06Z"
	}`
	var p datasafe.AuditProfileSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &p))

	args := ociDataSafeAuditProfileArgs("us-ashburn-1", &p, nil)
	assert.Equal(t, "us-ashburn-1", args["region"].Value)
	assert.Equal(t, "TARGET_DATABASE", args["targetType"].Value)
	assert.Equal(t, true, args["isPaidUsageEnabled"].Value)
	assert.Equal(t, int64(12), args["onlineMonths"].Value)
	assert.Equal(t, int64(60), args["offlineMonths"].Value)
	assert.Equal(t, true, args["isOverrideGlobalRetentionSetting"].Value)
	assert.Equal(t, int64(1234567), args["auditCollectedVolume"].Value)
	assert.Equal(t, "ACTIVE", args["lifecycleState"].Value)
	// Absent optional values are null, not false or empty.
	assert.Nil(t, args["isOverrideGlobalPaidUsage"].Value)
	assert.Nil(t, args["targetDatabaseGroupId"].Value)
	assert.Nil(t, args["description"].Value)
}

func TestOciDataSafeAuditProfileArgsGroup(t *testing.T) {
	// Synthetic: a group profile with paid usage off and no volume reported; no target showed this.
	raw := `{
		"id": "ocid1.datasafeauditprofile.oc1..p2",
		"targetId": "ocid1.datasafetargetdatabasegroup.oc1..g1",
		"targetType": "TARGET_DATABASE_GROUP",
		"isPaidUsageEnabled": false,
		"isOverrideGlobalPaidUsage": false,
		"onlineMonths": 0,
		"offlineMonths": 0,
		"isOverrideGlobalRetentionSetting": false
	}`
	var p datasafe.AuditProfileSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &p))

	_, groupID := ociDataSafeSplitTarget(string(p.TargetType), p.TargetId)
	args := ociDataSafeAuditProfileArgs("eu-frankfurt-1", &p, groupID)
	assert.Equal(t, "ocid1.datasafetargetdatabasegroup.oc1..g1", args["targetDatabaseGroupId"].Value)
	assert.Equal(t, false, args["isPaidUsageEnabled"].Value)
	assert.Equal(t, false, args["isOverrideGlobalPaidUsage"].Value)
	assert.Equal(t, int64(0), args["onlineMonths"].Value)
	assert.Nil(t, args["auditCollectedVolume"].Value)
}

// The detail-only fields come from GetAuditProfile; their tags decide whether
// the new member-removal setting reads at all.
func TestOciDataSafeAuditProfileDetailDecode(t *testing.T) {
	// Synthetic: detail response of a group profile with one trail; no target showed this.
	raw := `{
		"id": "ocid1.datasafeauditprofile.oc1..p2",
		"targetType": "TARGET_DATABASE_GROUP",
		"isAuditTrailCollectionContinuedAfterMemberRemoval": true,
		"onlineMonthsSource": "GLOBAL",
		"offlineMonthsSource": "ocid1.datasafetargetdatabasegroup.oc1..g1",
		"auditTrails": [{
			"id": "ocid1.datasafeaudittrail.oc1..a1",
			"targetId": "ocid1.datasafetargetdatabase.oc1..t1",
			"displayName": "UNIFIED_AUDIT_TRAIL",
			"status": "STOPPED_NEEDS_ATTN",
			"lifecycleState": "NEEDS_ATTENTION",
			"trailLocation": "UNIFIED_AUDIT_TRAIL",
			"trailSource": "TABLE",
			"isAutoPurgeEnabled": true,
			"timeLastCollected": "2026-03-04T05:06:07Z"
		}]
	}`
	var p datasafe.AuditProfile
	require.NoError(t, json.Unmarshal([]byte(raw), &p))

	require.NotNil(t, p.IsAuditTrailCollectionContinuedAfterMemberRemoval)
	assert.True(t, *p.IsAuditTrailCollectionContinuedAfterMemberRemoval)
	assert.Nil(t, p.PaidUsageSource)
	require.Len(t, p.AuditTrails, 1)

	args := ociDataSafeAuditTrailArgs(&p.AuditTrails[0])
	assert.Equal(t, "STOPPED_NEEDS_ATTN", args["status"].Value)
	assert.Equal(t, "UNIFIED_AUDIT_TRAIL", args["trailLocation"].Value)
	assert.Equal(t, "TABLE", args["trailSource"].Value)
	assert.Equal(t, true, args["isAutoPurgeEnabled"].Value)
	assert.NotNil(t, args["lastCollected"].Value)
	// Synthetic: no collection start date reported, so it is null, not year 1.
	assert.Nil(t, args["auditCollectionStart"].Value)
	assert.Nil(t, args["description"].Value)
}

func TestOciDataSafeSecurityPolicyDeploymentArgs(t *testing.T) {
	// Synthetic: deployment that lets the target override unified audit policy conditions; no target showed this.
	raw := `{
		"id": "ocid1.datasafesecuritypolicydeployment.oc1..d1",
		"compartmentId": "ocid1.compartment.oc1..c1",
		"displayName": "deployment1",
		"targetId": "ocid1.datasafetargetdatabase.oc1..t1",
		"targetType": "TARGET_DATABASE",
		"securityPolicyId": "ocid1.datasafesecuritypolicy.oc1..sp1",
		"lifecycleState": "DEPLOYED",
		"overridePolicyConditions": ["UNIFIED_AUDIT_POLICY"],
		"timeDeployed": "2026-04-05T06:07:08Z"
	}`
	var d datasafe.SecurityPolicyDeploymentSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &d))

	names := map[string]string{"ocid1.datasafesecuritypolicy.oc1..sp1": "Default Security Policy"}
	args := ociDataSafeSecurityPolicyDeploymentArgs("us-ashburn-1", &d, nil, names)
	assert.Equal(t, "Default Security Policy", args["securityPolicyName"].Value)
	assert.Equal(t, "ocid1.datasafesecuritypolicy.oc1..sp1", args["securityPolicyId"].Value)
	assert.Equal(t, []any{"UNIFIED_AUDIT_POLICY"}, args["overridePolicyConditions"].Value)
	assert.Equal(t, "DEPLOYED", args["lifecycleState"].Value)
	assert.NotNil(t, args["deployed"].Value)
	assert.Nil(t, args["targetDatabaseGroupId"].Value)

	// Synthetic: the policy listing failed, so the name is null rather than empty.
	args = ociDataSafeSecurityPolicyDeploymentArgs("us-ashburn-1", &d, nil, nil)
	assert.Nil(t, args["securityPolicyName"].Value)
}

func TestOciDataSafeOverrideConditionsAbsent(t *testing.T) {
	// Synthetic: deployment enforcing the policy as defined; no target showed this.
	var d datasafe.SecurityPolicyDeploymentSummary
	require.NoError(t, json.Unmarshal([]byte(`{"id":"x"}`), &d))
	got := ociDataSafeOverrideConditions(d.OverridePolicyConditions)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}
