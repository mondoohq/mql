// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentyun/cos-go-sdk-v5"

	"go.mondoo.com/mql/llx"
)

// fakeCOS answers COS XML API requests by sub-resource (?acl, ?policy, ...).
func fakeCOS(t *testing.T, answers map[string]struct {
	status int
	body   string
}) *cos.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.RawQuery
		if q := r.URL.Query(); q.Has("max-keys") {
			key = "service:" + q.Get("marker")
		}
		a, ok := answers[key]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.String())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if a.status == 0 {
			a.status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return cos.NewClient(&cos.BaseURL{BucketURL: u, ServiceURL: u}, &http.Client{})
}

type cosAnswer = struct {
	status int
	body   string
}

func TestFetchCosBucketsFollowsMarker(t *testing.T) {
	// Synthetic: XML shape of COS GET Service as decoded by cos-go-sdk-v5
	// v0.7.77 (ServiceGetResult); two pages joined by NextMarker.
	c := fakeCOS(t, map[string]cosAnswer{
		"service:": {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>logs-1250000000</Name><Location>ap-guangzhou</Location>
			<CreationDate>2023-01-01T00:00:00Z</CreationDate></Bucket></Buckets><IsTruncated>true</IsTruncated><NextMarker>m1</NextMarker></ListAllMyBucketsResult>`},
		"service:m1": {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>web-1250000000</Name><Location>ap-singapore</Location>
			<CreationDate>2023-02-01T00:00:00Z</CreationDate></Bucket></Buckets><IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`},
	})
	buckets, err := fetchCosBuckets(c)
	require.NoError(t, err)
	require.Len(t, buckets, 2)
	assert.Equal(t, "web-1250000000", buckets[1].Name)
	assert.Equal(t, "ap-singapore", buckets[1].Region)
}

func TestFetchCosACLAndCannedACL(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket acl as decoded by cos-go-sdk-v5
	// v0.7.77 (ACLXml): the owner's FULL_CONTROL plus READ for AllUsers.
	c := fakeCOS(t, map[string]cosAnswer{
		"acl": {body: `<AccessControlPolicy><Owner><ID>qcs::cam::uin/100000000001:uin/100000000001</ID></Owner><AccessControlList>
			<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>qcs::cam::uin/100000000001:uin/100000000001</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>
			<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://cam.qcloud.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>
			</AccessControlList></AccessControlPolicy>`},
	})
	grants, err := fetchCosACL(c)
	require.NoError(t, err)
	require.Len(t, grants, 2)
	assert.Equal(t, "qcs::cam::uin/100000000001:uin/100000000001", grants[0].(map[string]any)["grantee"])
	assert.Equal(t, cosAllUsers, grants[1].(map[string]any)["grantee"])
	assert.Equal(t, "public-read", cannedACL(grants))
}

func TestCannedACL(t *testing.T) {
	// Synthetic: grant lists for the canned ACLs; no target showed this.
	everyone := func(perm string) any {
		return map[string]any{"granteeType": "Group", "grantee": cosAllUsers, "permission": perm}
	}
	owner := map[string]any{"granteeType": "CanonicalUser", "grantee": "qcs::cam::uin/1:uin/1", "permission": "FULL_CONTROL"}
	assert.Equal(t, "private", cannedACL([]any{owner}), "the owner's full control is not public")
	assert.Equal(t, "public-read", cannedACL([]any{owner, everyone("READ")}))
	assert.Equal(t, "public-read-write", cannedACL([]any{everyone("READ"), everyone("WRITE")}))
	assert.Equal(t, "public-read-write", cannedACL([]any{everyone("FULL_CONTROL")}))
	assert.Equal(t, "private", cannedACL([]any{}))
}

func TestFetchCosPolicyAbsentIsNil(t *testing.T) {
	// Synthetic: COS answers a bucket without a policy with 404
	// NoSuchBucketPolicy; no target showed the exact body.
	c := fakeCOS(t, map[string]cosAnswer{
		"policy": {status: 404, body: `<Error><Code>NoSuchBucketPolicy</Code><Message>no policy</Message></Error>`},
	})
	doc, err := fetchCosPolicy(c)
	require.NoError(t, err, "no policy is an answer, not an error")
	assert.Nil(t, doc)
}

func TestFetchCosPolicyDenied(t *testing.T) {
	// Synthetic: a refused bucket policy read; no target showed this.
	c := fakeCOS(t, map[string]cosAnswer{
		"policy": {status: 403, body: `<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`},
	})
	_, err := fetchCosPolicy(c)
	require.Error(t, err)
	classified := classifyCosError(err, "cos:GetBucketPolicy")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classified))
}

func TestFetchCosPolicyPublic(t *testing.T) {
	// Synthetic: a bucket policy in the COS policy syntax that lets anyone
	// read objects, as the COS console writes it.
	c := fakeCOS(t, map[string]cosAnswer{
		"policy": {body: `{"version":"2.0","statement":[{"principal":{"qcs":["qcs::cam::anyone:anyone"]},"effect":"allow",
			"action":["name/cos:GetObject"],"resource":["qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"]}]}`},
	})
	doc, err := fetchCosPolicy(c)
	require.NoError(t, err)
	assert.True(t, policyAllowsPublic(doc))
}

func TestPolicyAllowsPublic(t *testing.T) {
	// Synthetic: bucket policies with anonymous and scoped principals; no target showed this.
	stmt := func(effect string, principal any, cond map[string]any) map[string]any {
		s := map[string]any{"effect": effect, "principal": principal}
		if cond != nil {
			s["condition"] = cond
		}
		return map[string]any{"statement": []any{s}}
	}
	anyone := map[string]any{"qcs": []any{"qcs::cam::anyone:anyone"}}
	assert.True(t, policyAllowsPublic(stmt("allow", anyone, nil)))
	assert.True(t, policyAllowsPublic(stmt("Allow", "*", nil)))
	assert.False(t, policyAllowsPublic(stmt("deny", anyone, nil)), "a deny for everyone restricts")
	assert.False(t, policyAllowsPublic(stmt("allow", map[string]any{"qcs": []any{"qcs::cam::uin/100000000001:uin/100000000011"}}, nil)))
	assert.False(t, policyAllowsPublic(stmt("allow", anyone, map[string]any{"ip_equal": map[string]any{"qcs:ip": "10.0.0.0/8"}})),
		"a conditioned grant is not judged public")
	assert.False(t, policyAllowsPublic(map[string]any{}))
}

func TestFetchCosVersioningEncryptionLogging(t *testing.T) {
	// Synthetic: XML shapes of COS GET Bucket versioning, encryption and
	// logging as decoded by cos-go-sdk-v5 v0.7.77.
	c := fakeCOS(t, map[string]cosAnswer{
		"versioning": {body: `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`},
		"encryption": {body: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>KMS</SSEAlgorithm>
			<KMSMasterKeyID>kms-key-1</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`},
		"logging": {body: `<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs-1250000000</TargetBucket><TargetPrefix>web/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>`},
	})
	status, err := fetchCosVersioning(c)
	require.NoError(t, err)
	assert.Equal(t, "Enabled", status)

	rule, err := fetchCosEncryption(c)
	require.NoError(t, err)
	assert.Equal(t, "KMS", rule.SSEAlgorithm)
	assert.Equal(t, "kms-key-1", rule.KMSMasterKeyID)

	l, err := fetchCosLogging(c)
	require.NoError(t, err)
	assert.Equal(t, "logs-1250000000", l.TargetBucket)
}

func TestFetchCosNoEncryptionNoLogging(t *testing.T) {
	// Synthetic: a bucket without default encryption (404
	// NoSuchEncryptionConfiguration) and without logging (empty status).
	c := fakeCOS(t, map[string]cosAnswer{
		"encryption": {status: 404, body: `<Error><Code>NoSuchEncryptionConfiguration</Code></Error>`},
		"logging":    {body: `<BucketLoggingStatus></BucketLoggingStatus>`},
		"versioning": {body: `<VersioningConfiguration></VersioningConfiguration>`},
	})
	rule, err := fetchCosEncryption(c)
	require.NoError(t, err)
	assert.Nil(t, rule)

	l, err := fetchCosLogging(c)
	require.NoError(t, err)
	assert.Nil(t, l)

	status, err := fetchCosVersioning(c)
	require.NoError(t, err)
	assert.Equal(t, "", status, "never enabled is empty, not Suspended")
}

func TestCosAbsent(t *testing.T) {
	// Synthetic: a bucket that vanished during the scan; no target showed this.
	c := fakeCOS(t, map[string]cosAnswer{
		"policy": {status: 404, body: `<Error><Code>NoSuchBucket</Code></Error>`},
	})
	_, err := fetchCosPolicy(c)
	assert.Error(t, err, "a bucket that vanished is not a bucket without a policy")
}

func TestFetchCosBucketsWithoutNextMarker(t *testing.T) {
	// Synthetic: a truncated page that leaves NextMarker out; the walk
	// continues from the last bucket name. No target showed this.
	c := fakeCOS(t, map[string]cosAnswer{
		"service:": {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>a-1250000000</Name><Location>ap-guangzhou</Location></Bucket></Buckets>
			<IsTruncated>true</IsTruncated></ListAllMyBucketsResult>`},
		"service:a-1250000000": {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>b-1250000000</Name><Location>ap-guangzhou</Location></Bucket></Buckets>
			<IsTruncated>false</IsTruncated></ListAllMyBucketsResult>`},
	})
	buckets, err := fetchCosBuckets(c)
	require.NoError(t, err)
	require.Len(t, buckets, 2)
}

func TestFetchCosBucketsStuckMarkerFails(t *testing.T) {
	// Synthetic: a truncated page with no buckets and no marker, and a page
	// that repeats its own marker; neither may pass as a complete list.
	empty := fakeCOS(t, map[string]cosAnswer{
		"service:": {body: `<ListAllMyBucketsResult><Buckets></Buckets><IsTruncated>true</IsTruncated></ListAllMyBucketsResult>`},
	})
	_, err := fetchCosBuckets(empty)
	assert.Error(t, err)

	stuck := fakeCOS(t, map[string]cosAnswer{
		"service:":  {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>a-1</Name></Bucket></Buckets><IsTruncated>true</IsTruncated><NextMarker>m</NextMarker></ListAllMyBucketsResult>`},
		"service:m": {body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>a-1</Name></Bucket></Buckets><IsTruncated>true</IsTruncated><NextMarker>m</NextMarker></ListAllMyBucketsResult>`},
	})
	_, err = fetchCosBuckets(stuck)
	assert.Error(t, err)
}

func TestBucketKmsKeyID(t *testing.T) {
	// Synthetic: KMS, SSE-COS, and no default encryption.
	assert.Equal(t, "key-1", bucketKmsKeyID(&cos.BucketEncryptionConfiguration{SSEAlgorithm: "KMS", KMSMasterKeyID: "key-1"}))
	assert.Equal(t, "key-1", bucketKmsKeyID(&cos.BucketEncryptionConfiguration{SSEAlgorithm: "kms", KMSMasterKeyID: "key-1"}))
	assert.Equal(t, "", bucketKmsKeyID(&cos.BucketEncryptionConfiguration{SSEAlgorithm: "AES256", KMSMasterKeyID: "ignored"}))
	assert.Equal(t, "", bucketKmsKeyID(nil))
}
