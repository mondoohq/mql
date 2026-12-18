// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cloudaudit "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cloudaudit/v20190319"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func cloudauditClient(t *testing.T, api *fakeAPI) *cloudaudit.Client {
	t.Helper()
	c, err := cloudaudit.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

func TestFetchAuditTracks(t *testing.T) {
	// Synthetic: Tracks shape from the SDK model cloudaudit/v20190319.Tracks
	// (tencentcloud-sdk-go v1.3.225): a track that captures everything into
	// COS, and one limited to COS writes that is switched off.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAuditTracks", action)
		return `{"TotalCount":2,"Tracks":[
			{"TrackId":1,"Name":"all","ActionType":"*","ResourceType":"*","Status":1,"EventNames":["*"],
			 "Storage":{"StorageType":"cos","StorageRegion":"ap-guangzhou","StorageName":"audit-1250000000","StoragePrefix":"cloudaudit"},
			 "CreateTime":"2024-01-01 00:00:00"},
			{"TrackId":2,"Name":"cos-writes","ActionType":"Write","ResourceType":"cos","Status":0,"EventNames":["PutObject"]}],
			"RequestId":"r"}`
	})
	tracks, err := fetchAuditTracks(cloudauditClient(t, api))
	require.NoError(t, err)
	require.Len(t, tracks, 2)

	all := auditTrackArgs(tracks[0])
	assert.Equal(t, true, all["enabled"].Value)
	assert.Equal(t, true, all["logsAllEvents"].Value)
	assert.Equal(t, "audit-1250000000", all["storageName"].Value)

	writes := auditTrackArgs(tracks[1])
	assert.Equal(t, false, writes["enabled"].Value)
	assert.Equal(t, false, writes["logsAllEvents"].Value, "one product's writes is not every event")
	assert.Equal(t, "", writes["storageType"].Value, "no Storage object is empty, not a panic")
}

func TestFetchAudits(t *testing.T) {
	// Synthetic: ListAudits and DescribeAudit shapes from the SDK models
	// cloudaudit/v20190319.AuditSummary and DescribeAuditResponseParams.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		switch action {
		case "ListAudits":
			return `{"AuditSummarys":[{"AuditName":"main","AuditStatus":1,"CosBucketName":"audit","LogFilePrefix":"main"}],"RequestId":"r"}`
		case "DescribeAudit":
			assert.Equal(t, "main", params["AuditName"])
			return `{"AuditName":"main","AuditStatus":1,"ReadWriteAttribute":3,"CosBucketName":"audit","CosRegion":"ap-guangzhou",
				"LogFilePrefix":"main","IsEnableKmsEncry":1,"KeyId":"kms-audit","KmsRegion":"ap-guangzhou","IsEnableCmqNotify":0,"RequestId":"r"}`
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c := cloudauditClient(t, api)
	names, err := fetchAuditNames(c)
	require.NoError(t, err)
	require.Equal(t, []string{"main"}, names)

	d, err := fetchAudit(c, "main")
	require.NoError(t, err)
	args := auditArgs("main", d)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "all", args["readWriteAttribute"].Value)
	assert.Equal(t, true, args["kmsEncryptionEnabled"].Value)
	assert.Equal(t, "audit", args["cosBucketName"].Value, "the bucket name survives even when the bucket is out of scope")

	none := auditArgs("off", &cloudaudit.DescribeAuditResponseParams{CosBucketName: strPtr("")})
	assert.Nil(t, none["cosBucketName"].Value, "no bucket is null, not an empty name")
}

func TestAuditReadWrite(t *testing.T) {
	// Synthetic: the documented ReadWriteAttribute codes and unknown ones; no target showed this.
	one, two, zero := int64(1), int64(2), int64(0)
	assert.Equal(t, "read", auditReadWrite(&one))
	assert.Equal(t, "write", auditReadWrite(&two))
	assert.Equal(t, "", auditReadWrite(&zero))
	assert.Equal(t, "", auditReadWrite(nil))
}
