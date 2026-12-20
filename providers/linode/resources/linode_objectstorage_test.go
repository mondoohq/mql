// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObjectStorageBuckets(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-object-storage-buckets
		"/object-storage/buckets": page(`{"cluster":"us-east-1","created":"2019-01-01T01:23:45","endpoint_type":"E1","hostname":"example-bucket.us-east-1.linodeobjects.com","label":"example-bucket","objects":4,"region":"us-east","s3_endpoint":"us-east-1.linodeobjects.com","size":188318981}`),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-object-storage-bucket-access
		"/object-storage/buckets/us-east/example-bucket/access": `{"acl":"public-read","acl_xml":"<AccessControlPolicy>...</AccessControlPolicy>","cors_enabled":true,"cors_xml":"<CORSConfiguration>...</CORSConfiguration>"}`,
		"/object-storage/buckets/us-east/example-bucket/ssl":    `{"ssl":false}`,
	})
	list := r.GetObjectStorageBuckets()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	b := list.Data[0].(*mqlLinodeObjectStorageBucket)
	assert.Equal(t, "example-bucket", b.Label.Data)
	assert.Equal(t, "us-east", b.Region.Data)
	assert.Equal(t, "E1", b.EndpointType.Data)
	assert.Equal(t, int64(188318981), b.SizeBytes.Data)

	acl := b.GetAcl()
	require.NoError(t, acl.Error)
	assert.Equal(t, "public-read", acl.Data)
	cors := b.GetCorsEnabled()
	require.NoError(t, cors.Error)
	assert.True(t, cors.Data)
	assert.Equal(t, 1, calls.get("/object-storage/buckets/us-east/example-bucket/access"), "acl and corsEnabled share one fetch")

	cert := b.GetCustomCertificate()
	require.NoError(t, cert.Error)
	assert.False(t, cert.Data)
}

// Synthetic: the same bucket label in two regions.
func TestBucketID(t *testing.T) {
	assert.NotEqual(t, bucketID("us-east", "a"), bucketID("eu-central", "a"), "buckets of the same name in two regions have distinct ids")
}

func TestObjectStorageKeys(t *testing.T) {
	// Placeholders stand in for the documented example key values, so the
	// fixture carries nothing that looks like a credential.
	const (
		accessKey = "TEST-ACCESS-KEY-ID"
		secretKey = "TEST-SECRET-KEY"
	)
	r, _ := testRoot(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-object-storage-keys
		"/object-storage/keys": page(
			`{"access_key":"`+accessKey+`","bucket_access":[{"bucket_name":"example-bucket","cluster":"us-east-1","permissions":"read_only","region":"us-east"}],"id":123,"label":"my-key","limited":true,"regions":[{"id":"us-east","s3_endpoint":"us-east-1.linodeobjects.com","endpoint_type":"E1"}],"secret_key":"`+secretKey+`"}`,
			`{"access_key":"`+accessKey+`","bucket_access":null,"id":124,"label":"full","limited":false,"regions":[],"secret_key":"[REDACTED]"}`,
		),
		"/object-storage/buckets": page(`{"cluster":"us-east-1","label":"example-bucket","region":"us-east","hostname":"example-bucket.us-east-1.linodeobjects.com"}`),
	})
	list := r.GetObjectStorageKeys()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	k := list.Data[0].(*mqlLinodeObjectStorageKey)
	assert.True(t, k.Limited.Data)
	assert.Equal(t, []any{"us-east"}, k.Regions.Data)
	assert.Equal(t, []any{map[string]any{"bucketName": "example-bucket", "region": "us-east", "permissions": "read_only"}}, k.BucketAccess.Data)

	buckets := k.GetBuckets()
	require.NoError(t, buckets.Error)
	require.Len(t, buckets.Data, 1)
	assert.Equal(t, "example-bucket", buckets.Data[0].(*mqlLinodeObjectStorageBucket).Label.Data)

	full := list.Data[1].(*mqlLinodeObjectStorageKey)
	assert.False(t, full.Limited.Data)
	assert.Empty(t, full.BucketAccess.Data)
	assert.Empty(t, full.GetBuckets().Data)

	// Neither half of the key reaches any field.
	for _, x := range list.Data {
		key := x.(*mqlLinodeObjectStorageKey)
		raw, err := json.Marshal([]any{key.Id.Data, key.Label.Data, key.Limited.Data, key.BucketAccess.Data, key.Regions.Data})
		require.NoError(t, err)
		assert.False(t, strings.Contains(string(raw), accessKey))
		assert.False(t, strings.Contains(string(raw), secretKey))
	}
}
