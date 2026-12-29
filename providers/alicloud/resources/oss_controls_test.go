// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/xml"
	"errors"
	"fmt"
	"testing"
	"time"

	oss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

// TestOssConfigAbsent covers the classifier that decides whether a failed
// per-bucket configuration read means "not configured" or "the read failed".
//
// The negative cases carry the weight. Folding a 403 or a transport failure
// into "not configured" would turn an unread bucket into one reporting no CORS
// rules, no retention policy and no TLS floor, which is the reading an audit
// would pass on.
func TestOssConfigAbsent(t *testing.T) {
	svcErr := func(status int, code string) error {
		return &oss.ServiceError{StatusCode: status, Code: code}
	}

	t.Run("404 means not configured", func(t *testing.T) {
		assert.True(t, ossConfigAbsent(svcErr(404, "NoSuchCORSConfiguration")))
	})
	t.Run("404 for a missing retention policy", func(t *testing.T) {
		assert.True(t, ossConfigAbsent(svcErr(404, "NoSuchWORMConfiguration")))
	})
	t.Run("wrapped errors are still matched", func(t *testing.T) {
		assert.True(t, ossConfigAbsent(fmt.Errorf("get bucket cors: %w", svcErr(404, "NoSuchCORSConfiguration"))))
	})
	t.Run("403 is a real failure", func(t *testing.T) {
		assert.False(t, ossConfigAbsent(svcErr(403, "AccessDenied")))
	})
	t.Run("500 is a real failure", func(t *testing.T) {
		assert.False(t, ossConfigAbsent(svcErr(500, "InternalError")))
	})
	t.Run("transport error is a real failure", func(t *testing.T) {
		assert.False(t, ossConfigAbsent(errors.New("dial tcp: i/o timeout")))
	})
}

// TestOssStrings covers the string-list flattening. A blank entry must be
// dropped rather than passed through, since a blank in a referer allow list or
// a CORS origin list reads as a configured value.
func TestOssStrings(t *testing.T) {
	assert.Equal(t, []any{}, ossStrings(nil))
	assert.Equal(t, []any{}, ossStrings([]string{"", "   "}))
	assert.Equal(t, []any{"*"}, ossStrings([]string{"*", ""}))
	assert.Equal(t, []any{"TLSv1.2", "TLSv1.3"}, ossStrings([]string{"TLSv1.2", "", "TLSv1.3"}))
}

// TestOssNoLifecycle covers the classifier that separates a bucket without a
// lifecycle configuration from a lifecycle read that failed.
//
// Synthetic: every error is built by hand from the status and code the Object
// Storage Service API reference documents; no target showed these.
func TestOssNoLifecycle(t *testing.T) {
	svcErr := func(status int, code string) error {
		return &oss.ServiceError{StatusCode: status, Code: code}
	}

	assert.True(t, ossNoLifecycle(svcErr(404, "NoSuchLifecycle")))
	assert.True(t, ossNoLifecycle(fmt.Errorf("get bucket lifecycle: %w", svcErr(404, "NoSuchLifecycle"))))
	assert.False(t, ossNoLifecycle(svcErr(404, "NoSuchBucket")), "a missing bucket is not a bucket that keeps everything")
	assert.False(t, ossNoLifecycle(svcErr(403, "AccessDenied")))
	assert.False(t, ossNoLifecycle(svcErr(403, "NoSuchLifecycle")))
	assert.False(t, ossNoLifecycle(errors.New("dial tcp: i/o timeout")))
}

// ossLifecycleBody is a GetBucketLifecycle answer with four rules.
//
// Synthetic: written by hand in the element layout the Object Storage Service
// API reference documents for GetBucketLifecycle; no target returned it.
const ossLifecycleBody = `<LifecycleConfiguration>
  <Rule>
    <ID>expire-logs</ID>
    <Prefix>logs/</Prefix>
    <Status>Enabled</Status>
    <Tag><Key>stage</Key><Value>raw</Value></Tag>
    <Filter>
      <ObjectSizeGreaterThan>500</ObjectSizeGreaterThan>
      <ObjectSizeLessThan>64500</ObjectSizeLessThan>
      <Not><Prefix>logs/keep/</Prefix><Tag><Key>hold</Key><Value>yes</Value></Tag></Not>
      <Not><Prefix>logs/audit/</Prefix></Not>
    </Filter>
    <Transition><Days>30</Days><StorageClass>IA</StorageClass></Transition>
    <Transition>
      <Days>60</Days><StorageClass>Archive</StorageClass>
      <IsAccessTime>true</IsAccessTime><ReturnToStdWhenVisit>false</ReturnToStdWhenVisit><AllowSmallFile>true</AllowSmallFile>
    </Transition>
    <Expiration><Days>365</Days></Expiration>
    <AbortMultipartUpload><Days>7</Days></AbortMultipartUpload>
    <NoncurrentVersionExpiration><NoncurrentDays>90</NoncurrentDays></NoncurrentVersionExpiration>
    <NoncurrentVersionTransition><NoncurrentDays>10</NoncurrentDays><StorageClass>IA</StorageClass></NoncurrentVersionTransition>
  </Rule>
  <Rule>
    <ID>by-date</ID>
    <Prefix></Prefix>
    <Status>Disabled</Status>
    <Transition><CreatedBeforeDate>2023-06-01T00:00:00.000Z</CreatedBeforeDate><StorageClass>ColdArchive</StorageClass></Transition>
    <Expiration><CreatedBeforeDate>2024-01-01T00:00:00.000Z</CreatedBeforeDate></Expiration>
    <AbortMultipartUpload><CreatedBeforeDate>2024-02-01T00:00:00.000Z</CreatedBeforeDate></AbortMultipartUpload>
  </Rule>
  <Rule>
    <ID>markers</ID>
    <Status>Enabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
  </Rule>
  <Rule>
    <Status>Enabled</Status>
    <Expiration><Days>1</Days></Expiration>
  </Rule>
</LifecycleConfiguration>`

// TestOssLifecycleRuleArgs decodes the documented XML layout with the SDK's own
// types and checks every field the rule resource exposes, so a mistyped source
// field or a zero standing in for "not set" fails here.
func TestOssLifecycleRuleArgs(t *testing.T) {
	var cfg oss.LifecycleConfiguration
	require.NoError(t, xml.Unmarshal([]byte(ossLifecycleBody), &cfg))
	require.Len(t, cfg.Rules, 4)

	t.Run("rule acting by age", func(t *testing.T) {
		args := ossLifecycleRuleArgs("example", 0, cfg.Rules[0])
		assert.Equal(t, "example/lifecycle/expire-logs", args["__id"].Value)
		assert.Equal(t, "expire-logs", args["id"].Value)
		assert.Equal(t, true, args["enabled"].Value)
		assert.Equal(t, "logs/", args["prefix"].Value)
		assert.Equal(t, map[string]any{"stage": "raw"}, args["tags"].Value)
		assert.Equal(t, int64(500), args["objectSizeGreaterThanBytes"].Value)
		assert.Equal(t, int64(64500), args["objectSizeLessThanBytes"].Value)
		assert.Equal(t, []any{
			map[string]any{"prefix": "logs/keep/", "tagKey": "hold", "tagValue": "yes"},
			map[string]any{"prefix": "logs/audit/"},
		}, args["exclusions"].Value)
		assert.Equal(t, int64(365), args["expirationDays"].Value)
		assert.Nil(t, args["expirationCreatedBeforeAt"].Value)
		assert.Equal(t, false, args["expiredDeleteMarkerRemovalEnabled"].Value)
		assert.Equal(t, []any{
			map[string]any{"storageClass": "IA", "days": int64(30)},
			map[string]any{"storageClass": "Archive", "days": int64(60), "isAccessTime": true, "returnToStdWhenVisit": false, "allowSmallFile": true},
		}, args["transitions"].Value)
		assert.Equal(t, int64(90), args["noncurrentVersionExpirationDays"].Value)
		assert.Equal(t, []any{
			map[string]any{"storageClass": "IA", "noncurrentDays": int64(10)},
		}, args["noncurrentVersionTransitions"].Value)
		assert.Equal(t, int64(7), args["abortMultipartUploadDays"].Value)
		assert.Nil(t, args["abortMultipartUploadCreatedBeforeAt"].Value)
	})

	t.Run("disabled rule acting by date", func(t *testing.T) {
		args := ossLifecycleRuleArgs("example", 1, cfg.Rules[1])
		assert.Equal(t, "example/lifecycle/by-date", args["__id"].Value)
		assert.Equal(t, false, args["enabled"].Value)
		assert.Equal(t, "", args["prefix"].Value)
		assert.Equal(t, map[string]any{}, args["tags"].Value)
		assert.Equal(t, []any{}, args["exclusions"].Value)
		// a rule that sets no age must not report zero days, which would read
		// as "delete at once"
		assert.Nil(t, args["expirationDays"].Value)
		assert.Nil(t, args["abortMultipartUploadDays"].Value)
		assert.Nil(t, args["noncurrentVersionExpirationDays"].Value)
		assert.Nil(t, args["objectSizeGreaterThanBytes"].Value)
		assert.Nil(t, args["objectSizeLessThanBytes"].Value)
		expires, ok := args["expirationCreatedBeforeAt"].Value.(*time.Time)
		require.True(t, ok)
		assert.True(t, expires.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)))
		aborts, ok := args["abortMultipartUploadCreatedBeforeAt"].Value.(*time.Time)
		require.True(t, ok)
		assert.True(t, aborts.Equal(time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)))
		assert.Equal(t, []any{
			map[string]any{"storageClass": "ColdArchive", "createdBeforeDate": "2023-06-01T00:00:00.000Z"},
		}, args["transitions"].Value)
		assert.Equal(t, []any{}, args["noncurrentVersionTransitions"].Value)
	})

	t.Run("rule removing expired delete markers", func(t *testing.T) {
		args := ossLifecycleRuleArgs("example", 2, cfg.Rules[2])
		assert.Equal(t, true, args["expiredDeleteMarkerRemovalEnabled"].Value)
		assert.Nil(t, args["expirationDays"].Value)
	})

	t.Run("rule without an id is keyed by position", func(t *testing.T) {
		args := ossLifecycleRuleArgs("example", 3, cfg.Rules[3])
		assert.Equal(t, "example/lifecycle/3", args["__id"].Value)
		assert.Equal(t, "", args["id"].Value)
	})
}

// TestOssBucketLifecycleRules drives the accessor against the fake service.
//
// Synthetic: the answers are the documented shapes, not captured ones.
func TestOssBucketLifecycleRules(t *testing.T) {
	t.Run("no lifecycle configuration is an empty list", func(t *testing.T) {
		bucket, calls := testOssBucket(t, map[string]ossAnswer{"lifecycle": ossRefusal(404, "NoSuchLifecycle")})
		v := bucket.GetLifecycleRules()
		require.NoError(t, v.Error)
		assert.False(t, v.IsNull())
		assert.Empty(t, v.Data)
		assert.Equal(t, 1, calls["lifecycle"])
	})

	t.Run("a missing bucket is an error", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"lifecycle": ossRefusal(404, "NoSuchBucket")})
		require.Error(t, bucket.GetLifecycleRules().Error)
	})

	t.Run("a refused read is a forbidden error naming the permission", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"lifecycle": ossDenied})
		err := bucket.GetLifecycleRules().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:GetBucketLifecycle")
	})

	t.Run("an unavailable service is an error", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"lifecycle": ossUnhealthy})
		require.ErrorIs(t, bucket.GetLifecycleRules().Error, llx.ErrTargetUnavailable)
	})
}
