// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// s3Server answers S3 requests with a canned status and XML body per query
// sub-resource (acl, policy, ...).
func s3Server(t *testing.T, answers map[string]struct {
	status int
	body   string
}) *s3.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, a := range answers {
			if r.URL.Query().Has(key) {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(a.body))
				return
			}
		}
		t.Errorf("unexpected request %s", r.URL.String())
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(srv.Close)
	return s3.New(s3.Options{
		Region:       "fr-par",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111", ""),
		HTTPClient:   srv.Client(),
	})
}

func s3Error(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>m</Message><RequestId>r</RequestId></Error>`
}

func TestBucketACL(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/docs/object-storage/api-cli/bucket-operations/ (GetBucketAcl)
	cl := s3Server(t, map[string]struct {
		status int
		body   string
	}{
		"acl": {200, `<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>5b1a3b6c:owner</ID><DisplayName>5b1a3b6c:owner</DisplayName></Owner>
  <AccessControlList>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>5b1a3b6c:owner</ID><DisplayName>5b1a3b6c:owner</DisplayName></Grantee>
      <Permission>FULL_CONTROL</Permission>
    </Grant>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>
      <Permission>READ</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>`},
	})
	out, err := cl.GetBucketAcl(context.Background(), &s3.GetBucketAclInput{Bucket: aws.String("site")})
	require.NoError(t, err)

	grants := grantsToDicts(out.Grants)
	require.Len(t, grants, 2)
	owner := grants[0].(map[string]any)
	assert.Equal(t, "FULL_CONTROL", owner["permission"])
	assert.Equal(t, "CanonicalUser", owner["grantee"].(map[string]any)["type"])
	public := grants[1].(map[string]any)
	assert.Equal(t, "READ", public["permission"])
	assert.Equal(t, "http://acs.amazonaws.com/groups/global/AllUsers", public["grantee"].(map[string]any)["uri"])

	assert.True(t, aclIsPublic(out.Grants))
	assert.False(t, aclIsPublic(out.Grants[:1]), "an owner-only ACL is private")
}

func TestACLAuthenticatedUsersIsPublic(t *testing.T) {
	// Synthetic: AuthenticatedUsers grant; no target showed this.
	grants := []s3types.Grant{{
		Grantee:    &s3types.Grantee{Type: s3types.TypeGroup, URI: aws.String("http://acs.amazonaws.com/groups/global/AuthenticatedUsers")},
		Permission: s3types.PermissionWrite,
	}}
	assert.True(t, aclIsPublic(grants))
	assert.False(t, aclIsPublic(nil))
}

func TestS3NotConfiguredAnswers(t *testing.T) {
	// Synthetic: error codes from https://www.scaleway.com/en/docs/object-storage/api-cli/bucket-operations/
	cl := s3Server(t, map[string]struct {
		status int
		body   string
	}{
		"policy":     {404, s3Error("NoSuchBucketPolicy")},
		"tagging":    {404, s3Error("NoSuchTagSet")},
		"cors":       {404, s3Error("NoSuchCORSConfiguration")},
		"website":    {404, s3Error("NoSuchWebsiteConfiguration")},
		"lifecycle":  {404, s3Error("NoSuchLifecycleConfiguration")},
		"versioning": {403, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`},
	})
	ctx := context.Background()
	b := aws.String("b")

	_, err := cl.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: b})
	assert.True(t, isS3Code(err, "NoSuchBucketPolicy"))
	_, err = cl.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: b})
	assert.True(t, isS3Code(err, "NoSuchTagSet", "NoSuchTagSetError"))
	_, err = cl.GetBucketCors(ctx, &s3.GetBucketCorsInput{Bucket: b})
	assert.True(t, isS3Code(err, "NoSuchCORSConfiguration"))
	_, err = cl.GetBucketWebsite(ctx, &s3.GetBucketWebsiteInput{Bucket: b})
	assert.True(t, isS3Code(err, "NoSuchWebsiteConfiguration"))
	_, err = cl.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: b})
	assert.True(t, isS3Code(err, "NoSuchLifecycleConfiguration"))
	assert.False(t, isS3Code(err, "NoSuchBucketPolicy"))

	// A refusal is an error, never an empty answer.
	_, err = cl.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: b})
	require.Error(t, err)
	cerr := classifyError(err, permObjectReadOnly)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(cerr))
}

func TestS3CredentialErrors(t *testing.T) {
	// Synthetic: a wrong access key; no target showed this.
	cl := s3Server(t, map[string]struct {
		status int
		body   string
	}{
		"acl": {403, s3Error("InvalidAccessKeyId")},
	})
	_, err := cl.GetBucketAcl(context.Background(), &s3.GetBucketAclInput{Bucket: aws.String("b")})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(classifyError(err, permObjectReadOnly)))
}

func TestPolicyIsPublic(t *testing.T) {
	// Synthetic: policy shapes from https://www.scaleway.com/en/docs/object-storage/api-cli/bucket-policy/
	cases := []struct {
		name   string
		policy string
		want   bool
	}{
		{"principal star", `{"Version":"2023-04-17","Statement":[{"Sid":"public","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"site/*"}]}`, true},
		{"SCW star", `{"Statement":{"Effect":"Allow","Principal":{"SCW":"*"},"Action":"s3:GetObject","Resource":"site/*"}}`, true},
		{"SCW list with star", `{"Statement":[{"Effect":"Allow","Principal":{"SCW":["user_id:abc","*"]},"Action":"*","Resource":"*"}]}`, true},
		{"named user", `{"Statement":[{"Effect":"Allow","Principal":{"SCW":"user_id:abc"},"Action":"*","Resource":"*"}]}`, false},
		{"star with condition", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}`, false},
		{"deny star", `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*"}]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parsePolicy(tc.policy)
			require.NoError(t, err)
			assert.Equal(t, tc.want, policyIsPublic(doc))
		})
	}
	assert.False(t, policyIsPublic(nil), "no policy is not public")
	_, err := parsePolicy("{not json")
	assert.Error(t, err)
}

func TestLifecycleToDicts(t *testing.T) {
	// Synthetic: lifecycle rule shape; no target showed this.
	rules := lifecycleToDicts([]s3types.LifecycleRule{{
		ID:         aws.String("expire-logs"),
		Status:     s3types.ExpirationStatusEnabled,
		Filter:     &s3types.LifecycleRuleFilter{Prefix: aws.String("logs/")},
		Expiration: &s3types.LifecycleExpiration{Days: aws.Int32(30)},
		Transitions: []s3types.Transition{
			{Days: aws.Int32(7), StorageClass: s3types.TransitionStorageClassGlacier},
		},
	}, {
		ID:     aws.String("off"),
		Status: s3types.ExpirationStatusDisabled,
	}})
	require.Len(t, rules, 2)
	first := rules[0].(map[string]any)
	assert.Equal(t, true, first["enabled"])
	assert.Equal(t, "logs/", first["prefix"])
	assert.Equal(t, int64(30), first["expirationDays"])
	assert.Equal(t, []any{map[string]any{"storageClass": "GLACIER", "days": int64(7)}}, first["transitions"])
	second := rules[1].(map[string]any)
	assert.Equal(t, false, second["enabled"])
	assert.NotContains(t, second, "expirationDays")
}

func TestBucketArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/docs/object-storage/api-cli/bucket-operations/ (ListBuckets)
	created := time.Date(2024, 2, 1, 10, 0, 0, 0, time.UTC)
	args := bucketArgs("nl-ams", s3types.Bucket{Name: aws.String("logs"), CreationDate: &created})
	assert.Equal(t, "scaleway.object.bucket/nl-ams/logs", args["__id"].Value)
	assert.Equal(t, "https://logs.s3.nl-ams.scw.cloud", args["endpoint"].Value)
	assert.Equal(t, "https://s3.nl-ams.scw.cloud", args["apiEndpoint"].Value)
	assert.Equal(t, created, *args["createdAt"].Value.(*time.Time))
}

func TestNamedBuckets(t *testing.T) {
	// Synthetic: the SDK's Bucket.Name is a pointer; no ListBuckets answer showed
	// a nameless bucket. A nameless one would get the __id
	// "scaleway.object.bucket/<region>/" and share it with any other.
	got := namedBuckets([]s3types.Bucket{
		{Name: aws.String("logs")},
		{Name: nil},
		{Name: aws.String("")},
		{Name: aws.String("backups")},
	})
	require.Len(t, got, 2)
	assert.Equal(t, "logs", *got[0].Name)
	assert.Equal(t, "backups", *got[1].Name)
	assert.Empty(t, namedBuckets(nil))
}

func TestObjectLockDefaultRetention(t *testing.T) {
	// Synthetic: GetObjectLockConfiguration answers written in the S3 XML
	// format, and the S3 error code for a bucket without object lock. No
	// target showed these.
	get := func(t *testing.T, status int, body string) (*s3types.ObjectLockConfiguration, error) {
		cl := s3Server(t, map[string]struct {
			status int
			body   string
		}{"object-lock": {status, body}})
		out, err := cl.GetObjectLockConfiguration(context.Background(), &s3.GetObjectLockConfigurationInput{Bucket: aws.String("b")})
		if err != nil {
			return nil, err
		}
		return out.ObjectLockConfiguration, nil
	}

	t.Run("default retention in days", func(t *testing.T) {
		cfg, err := get(t, 200, `<?xml version="1.0" encoding="UTF-8"?>
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>
</ObjectLockConfiguration>`)
		require.NoError(t, err)
		ret := defaultRetention(cfg)
		require.NotNil(t, ret)
		assert.Equal(t, s3types.ObjectLockRetentionModeCompliance, ret.Mode)
		require.NotNil(t, ret.Days)
		assert.Equal(t, int32(30), *ret.Days)
		assert.Nil(t, ret.Years, "a period in days has no years")
	})

	t.Run("default retention in years", func(t *testing.T) {
		cfg, err := get(t, 200, `<?xml version="1.0" encoding="UTF-8"?>
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Years>2</Years></DefaultRetention></Rule>
</ObjectLockConfiguration>`)
		require.NoError(t, err)
		ret := defaultRetention(cfg)
		require.NotNil(t, ret)
		assert.Equal(t, s3types.ObjectLockRetentionModeGovernance, ret.Mode)
		assert.Nil(t, ret.Days)
		require.NotNil(t, ret.Years)
		assert.Equal(t, int32(2), *ret.Years)
	})

	t.Run("enabled without a default rule", func(t *testing.T) {
		cfg, err := get(t, 200, `<?xml version="1.0" encoding="UTF-8"?>
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
</ObjectLockConfiguration>`)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Equal(t, s3types.ObjectLockEnabledEnabled, cfg.ObjectLockEnabled)
		assert.Nil(t, defaultRetention(cfg))
	})

	t.Run("a rule on a configuration that is not enabled does not count", func(t *testing.T) {
		assert.Nil(t, defaultRetention(&s3types.ObjectLockConfiguration{
			Rule: &s3types.ObjectLockRule{DefaultRetention: &s3types.DefaultRetention{Mode: s3types.ObjectLockRetentionModeCompliance}},
		}))
		assert.Nil(t, defaultRetention(nil))
	})

	t.Run("no configuration is told apart from a refusal", func(t *testing.T) {
		_, err := get(t, 404, s3Error("ObjectLockConfigurationNotFoundError"))
		assert.True(t, isS3Code(err, "ObjectLockConfigurationNotFoundError"))

		_, err = get(t, 403, s3Error("AccessDenied"))
		require.Error(t, err)
		assert.False(t, isS3Code(err, "ObjectLockConfigurationNotFoundError"))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyError(err, permObjectReadOnly)))
	})
}

func TestDefaultEncryptionAlgorithm(t *testing.T) {
	// Synthetic: GetBucketEncryption answers written in the S3 XML format,
	// and the S3 error code for a bucket without default encryption. No
	// target showed these; Scaleway's own answer was not observed.
	get := func(t *testing.T, status int, body string) (*s3types.ServerSideEncryptionConfiguration, error) {
		cl := s3Server(t, map[string]struct {
			status int
			body   string
		}{"encryption": {status, body}})
		out, err := cl.GetBucketEncryption(context.Background(), &s3.GetBucketEncryptionInput{Bucket: aws.String("b")})
		if err != nil {
			return nil, err
		}
		return out.ServerSideEncryptionConfiguration, nil
	}

	t.Run("default encryption rule", func(t *testing.T) {
		cfg, err := get(t, 200, `<?xml version="1.0" encoding="UTF-8"?>
<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule>
</ServerSideEncryptionConfiguration>`)
		require.NoError(t, err)
		assert.Equal(t, "AES256", defaultEncryptionAlgorithm(cfg))
	})

	t.Run("a rule without an algorithm is not encryption", func(t *testing.T) {
		cfg, err := get(t, 200, `<?xml version="1.0" encoding="UTF-8"?>
<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule><BucketKeyEnabled>false</BucketKeyEnabled></Rule>
</ServerSideEncryptionConfiguration>`)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Empty(t, defaultEncryptionAlgorithm(cfg))
		assert.Empty(t, defaultEncryptionAlgorithm(nil))
	})

	t.Run("no configuration is told apart from a refusal", func(t *testing.T) {
		_, err := get(t, 404, s3Error("ServerSideEncryptionConfigurationNotFoundError"))
		assert.True(t, isS3Code(err, "ServerSideEncryptionConfigurationNotFoundError"))

		_, err = get(t, 403, s3Error("AccessDenied"))
		require.Error(t, err)
		assert.False(t, isS3Code(err, "ServerSideEncryptionConfigurationNotFoundError"))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyError(err, permObjectReadOnly)))
	})
}
