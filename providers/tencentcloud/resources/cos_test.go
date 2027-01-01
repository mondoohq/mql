// Copyright Mondoo, Inc. 2024, 2027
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

func TestFetchCosCORS(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket cors as decoded by cos-go-sdk-v5
	// v0.7.77 (BucketGetCORSResult): one rule for a single site with a
	// max age, one rule for every origin without a max age.
	c := fakeCOS(t, map[string]cosAnswer{
		"cors": {body: `<CORSConfiguration>
			<CORSRule><ID>site</ID><AllowedOrigin>https://www.example.com</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>PUT</AllowedMethod>
				<AllowedHeader>x-cos-meta-a</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>600</MaxAgeSeconds></CORSRule>
			<CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule>
			</CORSConfiguration>`},
	})
	rules, err := fetchCosCORS(c)
	require.NoError(t, err)
	dicts := cosCORSRuleDicts(rules)
	require.Len(t, dicts, 2)
	assert.Equal(t, map[string]any{
		"id":             "site",
		"allowedOrigins": []any{"https://www.example.com"},
		"allowedMethods": []any{"GET", "PUT"},
		"allowedHeaders": []any{"x-cos-meta-a"},
		"exposeHeaders":  []any{"ETag"},
		"maxAgeSeconds":  int64(600),
	}, dicts[0])
	second := dicts[1].(map[string]any)
	assert.Equal(t, []any{"*"}, second["allowedOrigins"])
	assert.Nil(t, second["maxAgeSeconds"], "a rule without a max age reports null, not 0")
	assert.Equal(t, []any{}, second["allowedHeaders"])
	assert.True(t, corsAllowsAnyOrigin(rules))
}

func TestCorsAllowsAnyOrigin(t *testing.T) {
	// Synthetic: origin lists with and without the bare wildcard; no target showed this.
	rule := func(origins ...string) []cos.BucketCORSRule {
		return []cos.BucketCORSRule{{AllowedOrigins: []string{"https://a.example.com"}}, {AllowedOrigins: origins}}
	}
	assert.True(t, corsAllowsAnyOrigin(rule("https://b.example.com", "*")))
	assert.False(t, corsAllowsAnyOrigin(rule("https://*.example.com")), "a wildcard inside a host name is not every origin")
	assert.False(t, corsAllowsAnyOrigin(rule()))
	assert.False(t, corsAllowsAnyOrigin(nil), "a bucket without CORS rules allows no origin")
}

// cosConfigReads names each configuration read by its sub-resource and
// reduces its answer to whether anything is configured.
var cosConfigReads = map[string]func(c *cos.Client) (bool, error){
	"cors": func(c *cos.Client) (bool, error) {
		v, err := fetchCosCORS(c)
		return len(v) > 0, err
	},
	"website": fetchCosWebsiteEnabled,
	"referer": func(c *cos.Client) (bool, error) {
		v, err := fetchCosReferer(c)
		return v != nil, err
	},
	"replication": func(c *cos.Client) (bool, error) {
		v, err := fetchCosReplication(c)
		return len(v) > 0, err
	},
	"lifecycle": func(c *cos.Client) (bool, error) {
		v, err := fetchCosLifecycle(c)
		return len(v) > 0, err
	},
}

func TestCosConfigurationAbsence(t *testing.T) {
	// Synthetic: the 404 error codes that the COS SDKs of Tencent Cloud
	// (cos-nodejs-sdk-v5, cos-js-sdk-v5) test for on each read, written out
	// here and not read from the implementation. No target showed the bodies.
	absent := map[string]string{
		"cors":        "NoSuchCORSConfiguration",
		"website":     "NoSuchWebsiteConfiguration",
		"referer":     "NoSuchRefererConfiguration",
		"replication": "ReplicationConfigurationnotFoundError",
		"lifecycle":   "NoSuchLifecycleConfiguration",
	}
	require.Len(t, cosConfigReads, len(absent))
	errBody := func(code string) string { return `<Error><Code>` + code + `</Code><Message>m</Message></Error>` }
	for sub, read := range cosConfigReads {
		t.Run(sub, func(t *testing.T) {
			configured, err := read(fakeCOS(t, map[string]cosAnswer{sub: {status: 404, body: errBody(absent[sub])}}))
			require.NoError(t, err, "no configuration is an answer, not an error")
			assert.False(t, configured)

			// Synthetic: a bucket that vanished during the scan.
			_, err = read(fakeCOS(t, map[string]cosAnswer{sub: {status: 404, body: errBody("NoSuchBucket")}}))
			assert.Error(t, err, "a missing bucket is not a bucket without the configuration")

			// Synthetic: a 404 with the absence code of another configuration.
			other := "NoSuchBucketPolicy"
			_, err = read(fakeCOS(t, map[string]cosAnswer{sub: {status: 404, body: errBody(other)}}))
			assert.Error(t, err, "only the read's own absence code counts")

			// Synthetic: a 404 without a COS error body, as a proxy answers.
			_, err = read(fakeCOS(t, map[string]cosAnswer{sub: {status: 404, body: ""}}))
			assert.Error(t, err)

			// Synthetic: a refused read.
			_, err = read(fakeCOS(t, map[string]cosAnswer{sub: {status: 403, body: errBody("AccessDenied")}}))
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyCosError(err, "cos:GetBucketCORS")))
		})
	}
}

func TestCosHasCode(t *testing.T) {
	// Synthetic: the absence code on a status other than 404; no target showed this.
	c := fakeCOS(t, map[string]cosAnswer{
		"cors": {status: 400, body: `<Error><Code>NoSuchCORSConfiguration</Code></Error>`},
	})
	_, _, err := c.Bucket.GetCORS(t.Context())
	require.Error(t, err)
	assert.False(t, cosHasCode(err, "NoSuchCORSConfiguration"), "the code counts only on a 404")
	assert.False(t, cosHasCode(assert.AnError, "NoSuchCORSConfiguration"), "a transport error is not an absence")
}

func TestFetchCosWebsiteEnabled(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket website as decoded by
	// cos-go-sdk-v5 v0.7.77 (BucketGetWebsiteResult).
	c := fakeCOS(t, map[string]cosAnswer{
		"website": {body: `<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument>
			<ErrorDocument><Key>error.html</Key></ErrorDocument></WebsiteConfiguration>`},
	})
	enabled, err := fetchCosWebsiteEnabled(c)
	require.NoError(t, err)
	assert.True(t, enabled)

	// Synthetic: an empty configuration document; no target showed this.
	c = fakeCOS(t, map[string]cosAnswer{"website": {body: `<WebsiteConfiguration></WebsiteConfiguration>`}})
	enabled, err = fetchCosWebsiteEnabled(c)
	require.NoError(t, err)
	assert.False(t, enabled)
}

func TestFetchCosReferer(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket referer as decoded by
	// cos-go-sdk-v5 v0.7.77 (BucketGetRefererResult): an allow list that
	// also serves requests without a referer.
	c := fakeCOS(t, map[string]cosAnswer{
		"referer": {body: `<RefererConfiguration><Status>Enabled</Status><RefererType>White-List</RefererType>
			<DomainList><Domain>*.example.com</Domain><Domain>www.example.org</Domain></DomainList>
			<EmptyReferConfiguration>Allow</EmptyReferConfiguration></RefererConfiguration>`},
	})
	ref, err := fetchCosReferer(c)
	require.NoError(t, err)
	require.NotNil(t, ref)
	assert.Equal(t, "White-List", ref.RefererType)
	assert.Equal(t, []string{"*.example.com", "www.example.org"}, ref.DomainList)
	assert.True(t, refererIsEnabled(ref))
	assert.True(t, emptyRefererIsAllowed(ref))

	// Synthetic: a bucket without the configuration answered with an empty
	// document instead of a 404; no target showed this.
	c = fakeCOS(t, map[string]cosAnswer{"referer": {body: `<RefererConfiguration></RefererConfiguration>`}})
	ref, err = fetchCosReferer(c)
	require.NoError(t, err)
	assert.Nil(t, ref)
}

func TestEmptyRefererIsAllowed(t *testing.T) {
	// Synthetic: hotlink protection states; no target showed this.
	ref := func(status, empty string) *cos.BucketGetRefererResult {
		return &cos.BucketGetRefererResult{Status: status, RefererType: "Black-List", EmptyReferConfiguration: empty}
	}
	assert.False(t, emptyRefererIsAllowed(ref("Enabled", "Deny")))
	assert.False(t, emptyRefererIsAllowed(ref("Enabled", "")), "COS denies an empty referer unless the configuration allows it")
	assert.True(t, emptyRefererIsAllowed(ref("Enabled", "Allow")))
	assert.True(t, emptyRefererIsAllowed(ref("Disabled", "Deny")), "nothing is checked while protection is off")
	assert.True(t, emptyRefererIsAllowed(nil))
	assert.False(t, refererIsEnabled(ref("Disabled", "Deny")))
	assert.False(t, refererIsEnabled(nil))
}

func TestFetchCosReplication(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket replication as decoded by
	// cos-go-sdk-v5 v0.7.77 (GetBucketReplicationResult): an enabled rule
	// with a filter prefix, and a disabled rule with the older top-level
	// prefix that names the same destination and one in another region.
	c := fakeCOS(t, map[string]cosAnswer{
		"replication": {body: `<ReplicationConfiguration><Role>qcs::cam::uin/100000000001:uin/100000000001</Role>
			<Rule><ID>logs</ID><Status>Enabled</Status><Priority>1</Priority><Filter><Prefix>logs/</Prefix></Filter>
				<Destination><Bucket>qcs::cos:ap-beijing::backup-1250000000</Bucket><StorageClass>STANDARD_IA</StorageClass></Destination></Rule>
			<Rule><ID>old</ID><Status>Disabled</Status><Prefix>old/</Prefix>
				<Destination><Bucket>qcs::cos:ap-beijing::backup-1250000000</Bucket></Destination></Rule>
			<Rule><ID>far</ID><Status>Disabled</Status>
				<Destination><Bucket>qcs::cos:ap-singapore::far-1250000002</Bucket></Destination></Rule>
			</ReplicationConfiguration>`},
	})
	rules, err := fetchCosReplication(c)
	require.NoError(t, err)
	dicts := cosReplicationRuleDicts(rules)
	require.Len(t, dicts, 3)
	assert.Equal(t, map[string]any{
		"id":                      "logs",
		"status":                  "Enabled",
		"priority":                int64(1),
		"prefix":                  "logs/",
		"destinationBucketName":   "backup-1250000000",
		"destinationRegion":       "ap-beijing",
		"destinationStorageClass": "STANDARD_IA",
	}, dicts[0])
	old := dicts[1].(map[string]any)
	assert.Equal(t, "old/", old["prefix"])
	assert.Nil(t, old["priority"])
	assert.Nil(t, old["destinationStorageClass"])
	assert.True(t, replicationIsEnabled(rules))
	assert.Equal(t, []string{"backup-1250000000", "far-1250000002"}, replicationDestinationNames(rules), "each destination once, in rule order")
}

func TestReplicationIsEnabled(t *testing.T) {
	// Synthetic: rule sets without an enabled rule; no target showed this.
	assert.False(t, replicationIsEnabled([]cos.BucketReplicationRule{{Status: "Disabled"}}))
	assert.False(t, replicationIsEnabled(nil))
	assert.Empty(t, replicationDestinationNames([]cos.BucketReplicationRule{{Status: "Enabled"}}), "a rule without a destination names no bucket")
}

func TestParseCosBucketQCS(t *testing.T) {
	// Synthetic: the two resource name forms that cos-go-sdk-v5 v0.7.77 uses
	// in its own fixtures, and a bare bucket name; no target showed this.
	region, name := parseCosBucketQCS("qcs::cos:ap-guangzhou::web-1250000000")
	assert.Equal(t, "ap-guangzhou", region)
	assert.Equal(t, "web-1250000000", name)
	region, name = parseCosBucketQCS("qcs::cos:ap-chengdu:uid/1250000000:web-1250000000")
	assert.Equal(t, "ap-chengdu", region)
	assert.Equal(t, "web-1250000000", name)
	region, name = parseCosBucketQCS("web-1250000000")
	assert.Equal(t, "", region)
	assert.Equal(t, "web-1250000000", name)
}

func TestFetchCosLifecycle(t *testing.T) {
	// Synthetic: XML shape of COS GET Bucket lifecycle as decoded by
	// cos-go-sdk-v5 v0.7.77 (BucketGetLifecycleResult): a rule with every
	// age set, and a rule that only expires on a date and moves objects at
	// once (zero days).
	c := fakeCOS(t, map[string]cosAnswer{
		"lifecycle": {body: `<LifecycleConfiguration>
			<Rule><ID>tmp</ID><Status>Enabled</Status><Filter><Prefix>tmp/</Prefix></Filter>
				<Transition><Days>30</Days><StorageClass>STANDARD_IA</StorageClass></Transition>
				<Transition><Date>2027-01-01T00:00:00+08:00</Date><StorageClass>ARCHIVE</StorageClass></Transition>
				<Expiration><Days>365</Days></Expiration>
				<NoncurrentVersionExpiration><NoncurrentDays>90</NoncurrentDays></NoncurrentVersionExpiration>
				<AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
			<Rule><ID>dated</ID><Status>Disabled</Status><Filter><And><Prefix>a/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter>
				<Transition><Days>0</Days><StorageClass>STANDARD_IA</StorageClass></Transition>
				<Expiration><Date>2028-01-01T00:00:00+08:00</Date></Expiration></Rule>
			</LifecycleConfiguration>`},
	})
	rules, err := fetchCosLifecycle(c)
	require.NoError(t, err)
	dicts := cosLifecycleRuleDicts(rules)
	require.Len(t, dicts, 2)
	assert.Equal(t, map[string]any{
		"id":             "tmp",
		"status":         "Enabled",
		"prefix":         "tmp/",
		"expirationDays": int64(365),
		"expirationDate": nil,
		"transitions": []any{
			map[string]any{"days": int64(30), "date": nil, "storageClass": "STANDARD_IA"},
			map[string]any{"days": nil, "date": "2027-01-01T00:00:00+08:00", "storageClass": "ARCHIVE"},
		},
		"noncurrentVersionExpirationDays":    int64(90),
		"abortIncompleteMultipartUploadDays": int64(7),
	}, dicts[0])
	dated := dicts[1].(map[string]any)
	assert.Equal(t, "a/", dated["prefix"])
	assert.Nil(t, dated["expirationDays"], "an expiration on a date has no age")
	assert.Equal(t, "2028-01-01T00:00:00+08:00", dated["expirationDate"])
	assert.Nil(t, dated["noncurrentVersionExpirationDays"], "an unset age is null, not 0")
	assert.Nil(t, dated["abortIncompleteMultipartUploadDays"])
	assert.Equal(t, []any{map[string]any{"days": int64(0), "date": nil, "storageClass": "STANDARD_IA"}}, dated["transitions"],
		"zero days is a set age for a transition")
}
