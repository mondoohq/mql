// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The URIs of the predefined S3 groups, as the S3 SDK's own tests and its
// PutBucketAcl documentation write them.
const (
	testAllUsersURI           = "http://acs.amazonaws.com/groups/global/AllUsers"
	testAuthenticatedUsersURI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

type s3Answer struct {
	status int
	body   string
}

// s3Server answers S3 requests with a canned status and XML body per query
// sub-resource (acl, versioning, ...).
func s3Server(t *testing.T, answers map[string]s3Answer) *s3.Client {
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
		Region:       "ch-gva-2",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("EXOtest", "secret", ""),
		HTTPClient:   srv.Client(),
		Retryer:      aws.NopRetryer{},
	})
}

func s3Error(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>m</Message><RequestId>r</RequestId></Error>`
}

func TestBucketsInZones(t *testing.T) {
	// Synthetic: a usage listing across zones, one zone outside the --zones
	// filter and one bucket without a name; no target showed this.
	zones := []v3.Zone{
		{Name: "ch-gva-2", SOSEndpoint: "https://sos-ch-gva-2.exo.io"},
		{Name: "de-fra-1", SOSEndpoint: "https://sos-de-fra-1.exo.io"},
	}
	usage := []v3.SOSBucketUsage{
		{Name: "logs", ZoneName: "de-fra-1", Size: 1024},
		{Name: "logs", ZoneName: "ch-gva-2"},
		{Name: "elsewhere", ZoneName: "at-vie-1"},
		{Name: "", ZoneName: "ch-gva-2"},
	}

	got := bucketsInZones(usage, zones)
	require.Len(t, got, 2)
	assert.Equal(t, "logs", got[0].usage.Name)
	assert.Equal(t, int64(1024), got[0].usage.Size)
	assert.Equal(t, "https://sos-de-fra-1.exo.io", got[0].endpoint)
	assert.Equal(t, "https://sos-ch-gva-2.exo.io", got[1].endpoint)

	// The same bucket name in two zones must not share a cache entry.
	assert.NotEqual(t,
		sosBucketID(string(got[0].usage.ZoneName), got[0].usage.Name),
		sosBucketID(string(got[1].usage.ZoneName), got[1].usage.Name))

	assert.Empty(t, bucketsInZones(nil, zones))
}

func TestGetBucketACL(t *testing.T) {
	// Synthetic: a GetBucketAcl answer in the shape the S3 SDK decodes (owner
	// grant plus a public-read grant); no target showed this.
	cl := s3Server(t, map[string]s3Answer{
		"acl": {200, `<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>example-owner-id</ID><DisplayName>example-owner</DisplayName></Owner>
  <AccessControlList>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>example-owner-id</ID><DisplayName>example-owner</DisplayName></Grantee>
      <Permission>FULL_CONTROL</Permission>
    </Grant>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>` + testAllUsersURI + `</URI></Grantee>
      <Permission>READ</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>`},
	})
	grants, err := getBucketACL(cl, "site")
	require.NoError(t, err)

	dicts := grantsToDicts(grants)
	require.Len(t, dicts, 2)
	owner := dicts[0].(map[string]any)
	assert.Equal(t, "FULL_CONTROL", owner["permission"])
	assert.Equal(t, map[string]any{"type": "CanonicalUser", "id": "example-owner-id", "displayName": "example-owner", "uri": ""}, owner["grantee"])
	public := dicts[1].(map[string]any)
	assert.Equal(t, "READ", public["permission"])
	assert.Equal(t, map[string]any{"type": "Group", "id": "", "displayName": "", "uri": testAllUsersURI}, public["grantee"])

	assert.True(t, aclPubliclyReadable(grants))
	assert.False(t, aclPubliclyWritable(grants))
	assert.False(t, aclGrantsGroup(grants, aclGroupAuthenticatedUsers))
}

func TestGetBucketACLRefused(t *testing.T) {
	// Synthetic: the ACL cannot be read. The predicates are computed from the
	// grants, so the read must fail rather than hand them an empty ACL.
	cl := s3Server(t, map[string]s3Answer{"acl": {403, s3Error("AccessDenied")}})
	grants, err := getBucketACL(cl, "site")
	require.Error(t, err)
	assert.Nil(t, grants)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestACLPredicates(t *testing.T) {
	group := func(uri string, p s3types.Permission) s3types.Grant {
		return s3types.Grant{Grantee: &s3types.Grantee{Type: s3types.TypeGroup, URI: aws.String(uri)}, Permission: p}
	}
	owner := s3types.Grant{
		Grantee:    &s3types.Grantee{Type: s3types.TypeCanonicalUser, ID: aws.String("example-owner-id")},
		Permission: s3types.PermissionFullControl,
	}

	// Synthetic: ACL shapes built from the S3 SDK types; no target showed this.
	cases := []struct {
		name                          string
		grants                        []s3types.Grant
		readable, writable, authUsers bool
	}{
		{"no grants", nil, false, false, false},
		{"owner only", []s3types.Grant{owner}, false, false, false},
		{"public read", []s3types.Grant{owner, group(testAllUsersURI, s3types.PermissionRead)}, true, false, false},
		{"public write", []s3types.Grant{owner, group(testAllUsersURI, s3types.PermissionWrite)}, false, true, false},
		{"public full control", []s3types.Grant{group(testAllUsersURI, s3types.PermissionFullControl)}, true, true, false},
		{"public read of the ACL only", []s3types.Grant{group(testAllUsersURI, s3types.PermissionReadAcp)}, false, false, false},
		{"public write of the ACL", []s3types.Grant{group(testAllUsersURI, s3types.PermissionWriteAcp)}, false, true, false},
		{"authenticated read", []s3types.Grant{owner, group(testAuthenticatedUsersURI, s3types.PermissionRead)}, false, false, true},
		{"authenticated write does not make it public", []s3types.Grant{group(testAuthenticatedUsersURI, s3types.PermissionWrite)}, false, false, true},
		{"mixed", []s3types.Grant{owner, group(testAuthenticatedUsersURI, s3types.PermissionRead), group(testAllUsersURI, s3types.PermissionRead), group(testAllUsersURI, s3types.PermissionWrite)}, true, true, true},
		{"group under another host", []s3types.Grant{group("https://sos.example.com/groups/global/AllUsers", s3types.PermissionRead)}, true, false, false},
		{"group grantee without a type", []s3types.Grant{{Grantee: &s3types.Grantee{URI: aws.String(testAllUsersURI)}, Permission: s3types.PermissionRead}}, true, false, false},
		{"grant without a grantee", []s3types.Grant{{Permission: s3types.PermissionFullControl}}, false, false, false},
		{"another group", []s3types.Grant{group("http://acs.amazonaws.com/groups/s3/LogDelivery", s3types.PermissionWrite)}, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.readable, aclPubliclyReadable(tc.grants), "aclPubliclyReadable")
			assert.Equal(t, tc.writable, aclPubliclyWritable(tc.grants), "aclPubliclyWritable")
			assert.Equal(t, tc.authUsers, aclGrantsGroup(tc.grants, aclGroupAuthenticatedUsers), "aclGrantsAuthenticatedUsers")
		})
	}
}

func TestGetBucketVersioning(t *testing.T) {
	// Synthetic: GetBucketVersioning answers in the shape the S3 SDK decodes;
	// a bucket that never had versioning answers with an empty element.
	for name, tc := range map[string]struct {
		body string
		want s3types.BucketVersioningStatus
	}{
		"enabled":          {`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`, s3types.BucketVersioningStatusEnabled},
		"suspended":        {`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`, s3types.BucketVersioningStatusSuspended},
		"never configured": {`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			cl := s3Server(t, map[string]s3Answer{"versioning": {200, tc.body}})
			got, err := getBucketVersioning(cl, "b")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	// Synthetic: a refused read is an error, not "versioning is off".
	cl := s3Server(t, map[string]s3Answer{"versioning": {403, s3Error("AccessDenied")}})
	_, err := getBucketVersioning(cl, "b")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestGetObjectLock(t *testing.T) {
	// Synthetic: a GetObjectLockConfiguration answer in the shape the S3 SDK
	// decodes; no target showed this.
	cl := s3Server(t, map[string]s3Answer{
		"object-lock": {200, `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>
</ObjectLockConfiguration>`},
	})
	cfg, err := getObjectLock(cl, "b")
	require.NoError(t, err)
	assert.True(t, objectLockEnabled(cfg))
	ret := defaultRetention(cfg)
	require.NotNil(t, ret)
	assert.Equal(t, s3types.ObjectLockRetentionModeCompliance, ret.Mode)
	require.NotNil(t, ret.Days)
	assert.Equal(t, int32(30), *ret.Days)
	assert.Nil(t, ret.Years)

	// Synthetic: the S3 answer for a bucket without object lock is an absence.
	cl = s3Server(t, map[string]s3Answer{"object-lock": {404, s3Error("ObjectLockConfigurationNotFoundError")}})
	cfg, err = getObjectLock(cl, "b")
	require.NoError(t, err)
	assert.Nil(t, cfg)
	assert.False(t, objectLockEnabled(cfg))

	// Synthetic: any other answer is an error, even another 404, so a failed
	// read never reports "object lock is off".
	for code, tc := range map[string]struct {
		status int
		kind   llx.ErrorKind
	}{
		"NoSuchBucket":   {404, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		"AccessDenied":   {403, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		"NotImplemented": {501, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
	} {
		cl = s3Server(t, map[string]s3Answer{"object-lock": {tc.status, s3Error(code)}})
		cfg, err = getObjectLock(cl, "b")
		require.Error(t, err, code)
		assert.Nil(t, cfg, code)
		assert.Equal(t, tc.kind, llx.KindOf(err), code)
	}
}

func TestDefaultRetention(t *testing.T) {
	// Synthetic: object lock configurations built from the S3 SDK types.
	rule := &s3types.ObjectLockRule{DefaultRetention: &s3types.DefaultRetention{Mode: s3types.ObjectLockRetentionModeGovernance, Years: aws.Int32(1)}}

	assert.Nil(t, defaultRetention(nil))
	assert.Nil(t, defaultRetention(&s3types.ObjectLockConfiguration{ObjectLockEnabled: s3types.ObjectLockEnabledEnabled}), "enabled without a rule")
	assert.Nil(t, defaultRetention(&s3types.ObjectLockConfiguration{Rule: rule}), "a rule on a configuration that is not enabled")
	assert.False(t, objectLockEnabled(&s3types.ObjectLockConfiguration{Rule: rule}))

	ret := defaultRetention(&s3types.ObjectLockConfiguration{ObjectLockEnabled: s3types.ObjectLockEnabledEnabled, Rule: rule})
	require.NotNil(t, ret)
	assert.Equal(t, int32(1), *ret.Years)
	assert.Nil(t, ret.Days)
}

func TestGetBucketCors(t *testing.T) {
	// Synthetic: a GetBucketCors answer in the shape the S3 SDK decodes; the
	// second rule has no MaxAgeSeconds.
	cl := s3Server(t, map[string]s3Answer{
		"cors": {200, `<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <CORSRule>
    <AllowedOrigin>*</AllowedOrigin>
    <AllowedMethod>GET</AllowedMethod><AllowedMethod>PUT</AllowedMethod>
    <AllowedHeader>*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <MaxAgeSeconds>3600</MaxAgeSeconds>
  </CORSRule>
  <CORSRule>
    <AllowedOrigin>https://app.example.com</AllowedOrigin>
    <AllowedMethod>GET</AllowedMethod>
  </CORSRule>
</CORSConfiguration>`},
	})
	rules, err := getBucketCors(cl, "b")
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, map[string]any{
		"allowedOrigins": []any{"*"},
		"allowedMethods": []any{"GET", "PUT"},
		"allowedHeaders": []any{"*"},
		"exposeHeaders":  []any{"ETag"},
		"maxAgeSeconds":  int64(3600),
	}, rules[0])
	second := rules[1].(map[string]any)
	assert.Equal(t, []any{"https://app.example.com"}, second["allowedOrigins"])
	assert.NotContains(t, second, "maxAgeSeconds")

	// Synthetic: the S3 answer for a bucket without CORS rules is an empty list.
	cl = s3Server(t, map[string]s3Answer{"cors": {404, s3Error("NoSuchCORSConfiguration")}})
	rules, err = getBucketCors(cl, "b")
	require.NoError(t, err)
	assert.Empty(t, rules)

	// Synthetic: a refusal is an error, not "no CORS rules".
	cl = s3Server(t, map[string]s3Answer{"cors": {403, s3Error("AccessDenied")}})
	rules, err = getBucketCors(cl, "b")
	assert.Nil(t, rules)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestClassifyS3Error(t *testing.T) {
	// Synthetic: S3 error answers by code and status; no target showed this.
	for name, tc := range map[string]struct {
		status int
		code   string
		kind   llx.ErrorKind
	}{
		"unknown key":      {403, "InvalidAccessKeyId", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		"wrong secret":     {403, "SignatureDoesNotMatch", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		"denied":           {403, "AccessDenied", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		"other 403":        {403, "AllAccessDisabled", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		"missing bucket":   {404, "NoSuchBucket", llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		"not offered":      {501, "NotImplemented", llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		"malformed":        {400, "InvalidRequest", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		"internal failure": {500, "InternalError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	} {
		t.Run(name, func(t *testing.T) {
			cl := s3Server(t, map[string]s3Answer{"acl": {tc.status, s3Error(tc.code)}})
			_, err := cl.GetBucketAcl(ctx(), &s3.GetBucketAclInput{Bucket: aws.String("b")})
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(classifyS3Error(err)))
			assert.True(t, isS3Code(err, "Other", tc.code))
			assert.False(t, isS3Code(err, "Other"))
		})
	}

	// Synthetic: a failure that is not an S3 answer stays unclassified.
	plain := errors.New("connection reset")
	assert.Same(t, plain, classifyS3Error(plain))
	assert.False(t, isS3Code(plain, "AccessDenied"))
	assert.NoError(t, classifyS3Error(nil))
}
