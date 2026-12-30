// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	oss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/retry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// enableStructuredErrors turns structured errors on for one test.
func enableStructuredErrors(t *testing.T) {
	t.Helper()
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.MassQueries)})) })
}

func testRuntime(regions []string, clients map[string]any) *plugin.Runtime {
	return &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: connection.NewTestConnection(regions, clients),
	}
}

// ossAnswer is one response of the fake Object Storage Service.
type ossAnswer struct {
	status int
	body   string
}

func ossRefusal(status int, code string) ossAnswer {
	return ossAnswer{status, fmt.Sprintf(`<Error><Code>%s</Code><Message>m</Message></Error>`, code)}
}

var (
	ossDenied    = ossRefusal(403, "AccessDenied")
	ossUnhealthy = ossRefusal(503, "ServiceUnavailable")
	ossPrivate   = ossAnswer{200, `<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>`}
	ossOpenACL   = ossAnswer{200, `<AccessControlPolicy><AccessControlList><Grant>public-read</Grant></AccessControlList></AccessControlPolicy>`}
	ossOpenDoc   = ossAnswer{200, `{"Version":"1","Statement":[{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["*"]}]}`}
	ossInfo      = ossAnswer{200, `<BucketInfo><Bucket><Name>example</Name><BlockPublicAccess>false</BlockPublicAccess></Bucket></BucketInfo>`}
)

// testOssBucket returns a bucket whose configuration reads are answered by
// sub-resource name. Anything not listed answers 404, "not configured".
func testOssBucket(t *testing.T, answers map[string]ossAnswer) (*mqlAlicloudOssBucket, map[string]int) {
	t.Helper()
	calls := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := ossRefusal(404, "NoSuchConfiguration")
		for _, name := range []string{"acl", "policyStatus", "policy", "versioning", "encryption", "logging", "tagging", "publicAccessBlock", "bucketInfo", "lifecycle"} {
			if r.URL.Query().Has(name) {
				calls[name]++
				if a, ok := answers[name]; ok {
					answer = a
				}
				break
			}
		}
		w.WriteHeader(answer.status)
		_, _ = w.Write([]byte(answer.body))
	}))
	t.Cleanup(srv.Close)

	client := oss.NewClient(oss.LoadDefaultConfig().
		WithRegion("cn-shanghai").
		WithEndpoint(srv.URL).
		WithUsePathStyle(true).
		WithRetryer(retry.NopRetryer{}).
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider("id", "secret")))

	bucket := &mqlAlicloudOssBucket{MqlRuntime: testRuntime(nil, map[string]any{"oss/cn-shanghai": client})}
	bucket.Name = plugin.TValue[string]{Data: "example", State: plugin.StateIsSet}
	bucket.Region = plugin.TValue[string]{Data: "cn-shanghai", State: plugin.StateIsSet}
	return bucket, calls
}

// ossBucketReads are the bucket fields with the sub-resource each one reads.
var ossBucketReads = []struct {
	field, sub, permission string
	read                   func(*mqlAlicloudOssBucket) (null bool, err error)
}{
	{"acl", "acl", "oss:GetBucketAcl", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetAcl(); return v.IsNull(), v.Error }},
	{"versioning", "versioning", "oss:GetBucketVersioning", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetVersioning(); return v.IsNull(), v.Error }},
	{"encryption", "encryption", "oss:GetBucketEncryption", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetEncryption(); return v.IsNull(), v.Error }},
	{"sseAlgorithm", "encryption", "oss:GetBucketEncryption", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetSseAlgorithm(); return v.IsNull(), v.Error }},
	{"kmsKey", "encryption", "oss:GetBucketEncryption", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetKmsKey(); return v.IsNull(), v.Error }},
	{"logging", "logging", "oss:GetBucketLogging", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetLogging(); return v.IsNull(), v.Error }},
	{"policy", "policy", "oss:GetBucketPolicy", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetPolicy(); return v.IsNull(), v.Error }},
	{"tags", "tagging", "oss:GetBucketTagging", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetTags(); return v.IsNull(), v.Error }},
	{"publicAccessBlock", "publicAccessBlock", "oss:GetBucketPublicAccessBlock", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetPublicAccessBlock(); return v.IsNull(), v.Error }},
	{"blockPublicAccess", "bucketInfo", "oss:GetBucketInfo", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetBlockPublicAccess(); return v.IsNull(), v.Error }},
	{"ownerId", "bucketInfo", "oss:GetBucketInfo", func(b *mqlAlicloudOssBucket) (bool, error) { v := b.GetOwnerId(); return v.IsNull(), v.Error }},
}

// All answers in this file are synthetic, in the shapes the Object Storage
// Service API reference documents.

func TestOssBucketFieldRefused(t *testing.T) {
	for _, tc := range ossBucketReads {
		t.Run(tc.field, func(t *testing.T) {
			bucket, _ := testOssBucket(t, map[string]ossAnswer{tc.sub: ossDenied})
			null, err := tc.read(bucket)
			require.NoError(t, err)
			assert.True(t, null, "a refused read is unknown, not an empty setting")
		})
		t.Run(tc.field+" with structured errors", func(t *testing.T) {
			enableStructuredErrors(t)
			bucket, _ := testOssBucket(t, map[string]ossAnswer{tc.sub: ossDenied})
			_, err := tc.read(bucket)
			require.ErrorIs(t, err, llx.ErrForbidden)
			var le *llx.Error
			require.ErrorAs(t, err, &le)
			assert.Contains(t, le.Permissions, tc.permission)
		})
	}
}

func TestOssBucketFieldFailed(t *testing.T) {
	for _, tc := range ossBucketReads {
		t.Run(tc.field, func(t *testing.T) {
			bucket, calls := testOssBucket(t, map[string]ossAnswer{tc.sub: ossUnhealthy})
			_, err := tc.read(bucket)
			require.Error(t, err)
			_, err = tc.read(bucket)
			require.Error(t, err, "the second read must not turn the failure into a value")
			assert.Equal(t, 1, calls[tc.sub])
		})
	}

	t.Run("fields that share a read share its error", func(t *testing.T) {
		bucket, calls := testOssBucket(t, map[string]ossAnswer{"encryption": ossUnhealthy})
		require.Error(t, bucket.GetEncryption().Error)
		require.Error(t, bucket.GetSseAlgorithm().Error)
		assert.Equal(t, 1, calls["encryption"])
	})
}

func TestOssBucketFieldNotConfigured(t *testing.T) {
	bucket, _ := testOssBucket(t, nil)
	policy := bucket.GetPolicy()
	require.NoError(t, policy.Error)
	assert.False(t, policy.IsNull())
	assert.Empty(t, policy.Data)
	sse := bucket.GetSseAlgorithm()
	require.NoError(t, sse.Error)
	assert.False(t, sse.IsNull())
	tags := bucket.GetTags()
	require.NoError(t, tags.Error)
	assert.False(t, tags.IsNull(), "a bucket without tags has an empty map")
}

func TestOssBucketIsPublic(t *testing.T) {
	const (
		public    = "public"
		notPublic = "not public"
		unknown   = "null"
		failed    = "error"
	)
	for _, tc := range []struct {
		name    string
		answers map[string]ossAnswer
		want    string
	}{
		{"private and no policy", map[string]ossAnswer{"acl": ossPrivate}, notPublic},
		{"public ACL", map[string]ossAnswer{"acl": ossOpenACL}, public},
		{"ACL and policy refused", map[string]ossAnswer{"acl": ossDenied, "policyStatus": ossDenied, "policy": ossDenied}, unknown},
		{"private ACL, policy refused", map[string]ossAnswer{"acl": ossPrivate, "policyStatus": ossDenied, "policy": ossDenied}, unknown},
		{"ACL refused, no policy", map[string]ossAnswer{"acl": ossDenied}, unknown},
		{"ACL refused, public policy", map[string]ossAnswer{"acl": ossDenied, "policyStatus": ossDenied, "policy": ossOpenDoc}, public},
		{"ACL failed", map[string]ossAnswer{"acl": ossUnhealthy}, failed},
		{"policy failed", map[string]ossAnswer{"acl": ossPrivate, "policyStatus": ossUnhealthy, "policy": ossUnhealthy}, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.answers["bucketInfo"] = ossInfo
			bucket, _ := testOssBucket(t, tc.answers)
			v := bucket.GetIsPublic()
			got := notPublic
			switch {
			case v.Error != nil:
				got = failed
			case v.IsNull():
				got = unknown
			case v.Data:
				got = public
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// testOss returns the service whose account-wide block public access read is
// answered by answer. The fake records the path and whether the request named
// the publicAccessBlock sub-resource, so a read sent to a bucket is told apart
// from the service-level one.
func testOss(t *testing.T, answer ossAnswer) (*mqlAlicloudOss, *[]string) {
	t.Helper()
	paths := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.Query().Has("publicAccessBlock") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		*paths = append(*paths, r.URL.Path)
		w.WriteHeader(answer.status)
		_, _ = w.Write([]byte(answer.body))
	}))
	t.Cleanup(srv.Close)

	client := oss.NewClient(oss.LoadDefaultConfig().
		WithRegion(connection.DefaultRegion).
		WithEndpoint(srv.URL).
		WithUsePathStyle(true).
		WithRetryer(retry.NopRetryer{}).
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider("id", "secret")))

	return &mqlAlicloudOss{MqlRuntime: testRuntime(nil, map[string]any{"oss/" + connection.DefaultRegion: client})}, paths
}

func TestOssBlockPublicAccess(t *testing.T) {
	const (
		on      = "on"
		off     = "off"
		unknown = "null"
		failed  = "error"
	)
	for _, tc := range []struct {
		name   string
		answer ossAnswer
		want   string
	}{
		// Synthetic: the body the GetPublicAccessBlock reference documents.
		{"enabled", ossAnswer{200, `<PublicAccessBlockConfiguration><BlockPublicAccess>true</BlockPublicAccess></PublicAccessBlockConfiguration>`}, on},
		// Synthetic: the same body with the setting turned off.
		{"disabled", ossAnswer{200, `<PublicAccessBlockConfiguration><BlockPublicAccess>false</BlockPublicAccess></PublicAccessBlockConfiguration>`}, off},
		// Synthetic: a configuration without the element, whose documented default is false.
		{"element absent", ossAnswer{200, `<PublicAccessBlockConfiguration></PublicAccessBlockConfiguration>`}, off},
		// Synthetic: a 404, the shape the service uses for a configuration that was never set.
		{"never configured", ossRefusal(404, "NoSuchPublicAccessBlockConfiguration"), unknown},
		// Synthetic: a credential without oss:GetPublicAccessBlock.
		{"refused", ossDenied, unknown},
		// Synthetic: a service failure, which must not read as a setting.
		{"failed", ossUnhealthy, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, paths := testOss(t, tc.answer)
			v := svc.GetBlockPublicAccess()
			got := off
			switch {
			case v.Error != nil:
				got = failed
			case v.IsNull():
				got = unknown
			case v.Data:
				got = on
			}
			assert.Equal(t, tc.want, got)
			assert.Equal(t, []string{"/"}, *paths, "the account-wide read names no bucket")
		})
	}

	// Synthetic: with structured errors on, a refusal is an error naming the permission.
	t.Run("refused with structured errors", func(t *testing.T) {
		enableStructuredErrors(t)
		svc, _ := testOss(t, ossDenied)
		err := svc.GetBlockPublicAccess().Error
		require.ErrorIs(t, err, llx.ErrForbidden)
		var le *llx.Error
		require.ErrorAs(t, err, &le)
		assert.Contains(t, le.Permissions, "oss:GetPublicAccessBlock")
	})
}
