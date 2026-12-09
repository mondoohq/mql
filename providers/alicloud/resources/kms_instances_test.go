// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	kmsclient "github.com/alibabacloud-go/kms-20160120/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKmsInstanceArgs(t *testing.T) {
	// Synthetic: a GetKmsInstance record, shaped after the KMS API reference;
	// no target showed this.
	var body kmsclient.GetKmsInstanceResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"KmsInstance": {
		"InstanceId": "kst-bjj62f5ba3dnpb6v8****",
		"InstanceName": "prod-kms",
		"Status": "Connected",
		"ProductType": "kms_ddi_public_cn",
		"ProductVersion": "3",
		"ChargeType": "PREPAY",
		"Spec": 1000,
		"KeyNum": 1000,
		"SecretNum": "10",
		"VpcNum": 5,
		"Log": 1,
		"LogStorage": 100,
		"DeletionProtection": true,
		"CreateTime": "2023-09-05T12:44:20Z",
		"StartDate": "2023-09-05T12:44:19Z",
		"EndDate": "2023-10-05T16:00:00Z",
		"ZoneIds": ["cn-hangzhou-k", "cn-hangzhou-j"],
		"VpcId": "vpc-1",
		"CaCertificateChainPem": "-----BEGIN CERTIFICATE-----\\r\\nMIID****-----END CERTIFICATE-----"
	}}`), &body))
	args := kmsInstanceArgs("cn-hangzhou", "acs:kms:cn-hangzhou:123:keystore/kst-bjj62f5ba3dnpb6v8****", body.KmsInstance)

	assert.Equal(t, "cn-hangzhou/kst-bjj62f5ba3dnpb6v8****", args["__id"].Value)
	assert.Equal(t, "kst-bjj62f5ba3dnpb6v8****", args["instanceId"].Value)
	assert.Equal(t, "acs:kms:cn-hangzhou:123:keystore/kst-bjj62f5ba3dnpb6v8****", args["arn"].Value)
	assert.Equal(t, "prod-kms", args["instanceName"].Value)
	assert.Equal(t, "Connected", args["status"].Value)
	assert.Equal(t, "kms_ddi_public_cn", args["productType"].Value)
	assert.Equal(t, "3", args["productVersion"].Value)
	assert.Equal(t, "PREPAY", args["chargeType"].Value)
	assert.Equal(t, int64(1000), args["spec"].Value)
	assert.Equal(t, int64(1000), args["keyQuota"].Value)
	assert.Equal(t, int64(10), args["secretQuota"].Value)
	assert.Equal(t, int64(5), args["vpcQuota"].Value)
	assert.Equal(t, true, args["logEnabled"].Value)
	assert.Equal(t, int64(100), args["logStorage"].Value)
	assert.Equal(t, true, args["deletionProtection"].Value)
	assert.Equal(t, time.Date(2023, 9, 5, 12, 44, 20, 0, time.UTC), *args["createTime"].Value.(*time.Time))
	assert.Equal(t, time.Date(2023, 10, 5, 16, 0, 0, 0, time.UTC), *args["expireTime"].Value.(*time.Time))
	assert.Equal(t, []any{"cn-hangzhou-k", "cn-hangzhou-j"}, args["zoneIds"].Value)
}

func TestKmsInstanceArgsAbsentValues(t *testing.T) {
	// Synthetic: a record that omits the optional values; no target showed this.
	var k kmsclient.GetKmsInstanceResponseBodyKmsInstance
	require.NoError(t, json.Unmarshal([]byte(`{"InstanceId":"kst-1"}`), &k))
	args := kmsInstanceArgs("cn-hangzhou", "", &k)
	assert.Nil(t, args["secretQuota"].Value)
	assert.Nil(t, args["logEnabled"].Value)
	assert.Nil(t, args["deletionProtection"].Value)
	assert.Nil(t, args["expireTime"].Value)
	assert.Equal(t, []any{}, args["zoneIds"].Value)
}

func TestKmsOptionalInt(t *testing.T) {
	assert.Equal(t, int64(10), *kmsOptionalInt(new("10")))
	assert.Equal(t, int64(10), *kmsOptionalInt(new(" 10 ")))
	assert.Nil(t, kmsOptionalInt(nil))
	assert.Nil(t, kmsOptionalInt(new("")))
	assert.Nil(t, kmsOptionalInt(new("unlimited")))
}

func TestKmsLogEnabled(t *testing.T) {
	assert.True(t, *kmsLogEnabled(new(int64(1))))
	assert.False(t, *kmsLogEnabled(new(int64(0))))
	assert.Nil(t, kmsLogEnabled(nil))
}

func TestKmsInstancePageDone(t *testing.T) {
	total := int64(120)
	assert.False(t, kmsInstancePageDone(kmsInstancePageSize, 1, &total))
	assert.False(t, kmsInstancePageDone(kmsInstancePageSize, 2, &total))
	assert.True(t, kmsInstancePageDone(20, 3, &total))
	// a full page that reaches the announced total ends the walk
	exact := int64(100)
	assert.True(t, kmsInstancePageDone(kmsInstancePageSize, 2, &exact))
	// without a total, only a short page ends it
	assert.False(t, kmsInstancePageDone(kmsInstancePageSize, 1, nil))
	assert.True(t, kmsInstancePageDone(0, 1, nil))
}
