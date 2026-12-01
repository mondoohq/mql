// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	emrtypes "github.com/aws/aws-sdk-go-v2/service/emr/types"
	"github.com/stretchr/testify/assert"
)

func TestEmrSystemTablesConfigurationArgs(t *testing.T) {
	// Synthetic: EMR Serverless with all tables enabled, one still provisioning.
	args := emrSystemTablesConfigurationArgs("us-east-1", emrtypes.SystemTablesConfigurationSummary{
		Platform:     emrtypes.SystemTablesPlatformEmrServerless,
		SystemTables: &emrtypes.SystemTablesSelection{Mode: emrtypes.SystemTablesModeAll},
		Tables: []emrtypes.SystemTable{
			{TableType: emrtypes.SystemTableTypeJobRuns, Status: emrtypes.SystemTableStatusActive},
			{TableType: emrtypes.SystemTableTypeSessions, Status: emrtypes.SystemTableStatusProvisioning},
		},
	})
	assert.Equal(t, "aws.emr.systemTablesConfiguration/us-east-1/EMR_SERVERLESS", args["__id"].Value)
	assert.Equal(t, "ALL", args["mode"].Value)
	assert.Equal(t, map[string]any{"JOB_RUNS": "ACTIVE", "SESSIONS": "PROVISIONING"}, args["tableStatuses"].Value)

	// Synthetic: the key keeps platforms of one region apart.
	ec2 := emrSystemTablesConfigurationArgs("us-east-1", emrtypes.SystemTablesConfigurationSummary{Platform: emrtypes.SystemTablesPlatformEmrEc2})
	assert.NotEqual(t, args["__id"].Value, ec2["__id"].Value)
	assert.Nil(t, ec2["mode"].Value, "a missing selection is null")
	assert.Equal(t, map[string]any{}, ec2["tableStatuses"].Value)
}
