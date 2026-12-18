// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	kms "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/kms/v20190118"
)

func TestFetchKmsKeys(t *testing.T) {
	// Synthetic: KeyMetadata shape from the SDK model kms/v20190118.KeyMetadata
	// (tencentcloud-sdk-go v1.3.231), which mirrors the ListKeyDetail answer;
	// timestamps are Unix seconds. A rotated key and a key pending deletion.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "ListKeyDetail", action)
		return `{"TotalCount":2,"KeyMetadatas":[
			{"KeyId":"key-rotated","Alias":"app","KeyState":"Enabled","KeyUsage":"ENCRYPT_DECRYPT","Origin":"TENCENT_KMS","Owner":"user",
			 "KeyRotationEnabled":true,"RotateDays":365,"LastRotateTime":1704067200,"NextRotateTime":1735689600,"CreateTime":1672531200,"DeletionDate":0},
			{"KeyId":"key-dying","Alias":"old","KeyState":"PendingDelete","KeyUsage":"ENCRYPT_DECRYPT","Origin":"EXTERNAL","Owner":"user",
			 "KeyRotationEnabled":false,"CreateTime":1672531200,"DeletionDate":1735689600,"ValidTo":1767225600}],"RequestId":"r"}`
	})
	c, err := kms.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	keys, err := fetchKmsKeys(c)
	require.NoError(t, err)
	require.Len(t, keys, 2)

	rotated := kmsKeyArgs("ap-guangzhou", keys[0])
	assert.Equal(t, true, rotated["keyRotationEnabled"].Value)
	assert.Equal(t, true, rotated["enabled"].Value)
	assert.Equal(t, int64(365), rotated["rotateDays"].Value)
	assert.Equal(t, time.Unix(1704067200, 0).UTC(), *rotated["lastRotatedAt"].Value.(*time.Time))
	assert.Nil(t, rotated["deletionScheduledAt"].Value, "0 is no deletion scheduled, not 1970")

	dying := kmsKeyArgs("ap-guangzhou", keys[1])
	assert.Equal(t, false, dying["enabled"].Value)
	assert.Equal(t, "EXTERNAL", dying["origin"].Value)
	assert.Equal(t, time.Unix(1735689600, 0).UTC(), *dying["deletionScheduledAt"].Value.(*time.Time))
	assert.Nil(t, dying["lastRotatedAt"].Value)
}
