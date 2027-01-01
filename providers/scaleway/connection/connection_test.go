// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	iam "github.com/scaleway/scaleway-sdk-go/api/iam/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestFilterZones(t *testing.T) {
	// Synthetic: --zones narrowing; no target showed this.
	all := []scw.Zone{scw.ZoneFrPar1, scw.ZoneFrPar2, scw.ZoneNlAms1}

	got, err := filterZones(all, nil)
	require.NoError(t, err)
	assert.Equal(t, all, got)

	got, err = filterZones(all, []string{"nl-ams-1", "fr-par-1"})
	require.NoError(t, err)
	assert.Equal(t, []scw.Zone{scw.ZoneNlAms1, scw.ZoneFrPar1}, got)

	_, err = filterZones(all, []string{"fr-par-9"})
	assert.ErrorContains(t, err, `unknown Scaleway zone "fr-par-9"`)
}

// newTestServer serves canned JSON answers keyed by request path.
func newTestServer(t *testing.T, routes map[string]func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, ok := routes[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		h(w)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func jsonAnswer(status int, body string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func testClient(t *testing.T, srv *httptest.Server, creds Credentials) *scw.Client {
	t.Helper()
	c, err := newClient(creds, srv.URL, srv.Client(), "", "")
	require.NoError(t, err)
	return c
}

const testAccessKey = "SCWXXXXXXXXXXXXXXXXX"

func TestOrganizationFromAPIKey(t *testing.T) {
	creds := Credentials{AccessKey: testAccessKey, SecretKey: "11111111-1111-1111-1111-111111111111"}

	t.Run("user bearer", func(t *testing.T) {
		// Synthetic: from https://www.scaleway.com/en/developers/api/iam/#path-api-keys-get-an-api-key
		// and https://www.scaleway.com/en/developers/api/iam/#path-users-get-a-given-user
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/iam/v1alpha1/api-keys/" + testAccessKey: jsonAnswer(200, `{
				"access_key": "`+testAccessKey+`",
				"secret_key": null,
				"user_id": "6ddef8a1-1e04-4bd4-9b56-3e05a1d1a8a3",
				"description": "ci key",
				"default_project_id": "b4bd99e0-b389-11ed-afa1-0242ac120002",
				"editable": true,
				"creation_ip": "203.0.113.10"
			}`),
			"/iam/v1alpha1/users/6ddef8a1-1e04-4bd4-9b56-3e05a1d1a8a3": jsonAnswer(200, `{
				"id": "6ddef8a1-1e04-4bd4-9b56-3e05a1d1a8a3",
				"email": "alice@example.com",
				"organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
				"type": "member",
				"mfa": true
			}`),
		})
		org, err := organizationFromAPIKey(iam.NewAPI(testClient(t, srv, creds)), testAccessKey)
		require.NoError(t, err)
		assert.Equal(t, "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21", org)
	})

	t.Run("application bearer", func(t *testing.T) {
		// Synthetic: from https://www.scaleway.com/en/developers/api/iam/#path-applications-get-a-given-application
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/iam/v1alpha1/api-keys/" + testAccessKey: jsonAnswer(200, `{
				"access_key": "`+testAccessKey+`",
				"application_id": "0c3d7ee8-5f5e-4ae8-a3f4-8c7ea0f2f1c4"
			}`),
			"/iam/v1alpha1/applications/0c3d7ee8-5f5e-4ae8-a3f4-8c7ea0f2f1c4": jsonAnswer(200, `{
				"id": "0c3d7ee8-5f5e-4ae8-a3f4-8c7ea0f2f1c4",
				"name": "terraform",
				"organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21"
			}`),
		})
		org, err := organizationFromAPIKey(iam.NewAPI(testClient(t, srv, creds)), testAccessKey)
		require.NoError(t, err)
		assert.Equal(t, "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21", org)
	})

	t.Run("no bearer", func(t *testing.T) {
		// Synthetic: a key with neither bearer; no target showed this.
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/iam/v1alpha1/api-keys/" + testAccessKey: jsonAnswer(200, `{"access_key": "`+testAccessKey+`"}`),
		})
		_, err := organizationFromAPIKey(iam.NewAPI(testClient(t, srv, creds)), testAccessKey)
		assert.ErrorContains(t, err, "neither a user nor an application")
	})
}

func TestVerify(t *testing.T) {
	creds := Credentials{
		AccessKey:      testAccessKey,
		SecretKey:      "11111111-1111-1111-1111-111111111111",
		OrganizationID: "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
	}

	t.Run("permission denied still proves the credentials", func(t *testing.T) {
		// Synthetic: from https://www.scaleway.com/en/developers/api/#permissions_denied
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/account/v3/projects": jsonAnswer(403, `{
				"type": "permissions_denied",
				"message": "insufficient permissions",
				"details": [{"resource": "account_project", "action": "read"}]
			}`),
		})
		c := &ScalewayConnection{client: testClient(t, srv, creds), creds: creds}
		require.NoError(t, c.Verify())
	})

	t.Run("denied authentication fails", func(t *testing.T) {
		// Synthetic: from https://www.scaleway.com/en/developers/api/#denied_authentication
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/account/v3/projects": jsonAnswer(401, `{
				"type": "denied_authentication",
				"method": "api_key",
				"reason": "not_found",
				"message": "authentication is denied"
			}`),
		})
		c := &ScalewayConnection{client: testClient(t, srv, creds), creds: creds}
		err := c.Verify()
		assert.ErrorContains(t, err, "invalid Scaleway credentials")
		assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	})

	t.Run("organization the key may not read", func(t *testing.T) {
		noOrg := creds
		noOrg.OrganizationID = ""
		// Synthetic: from https://www.scaleway.com/en/developers/api/#permissions_denied
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/iam/v1alpha1/api-keys/" + testAccessKey: jsonAnswer(403, `{"type": "permissions_denied", "message": "insufficient permissions", "details": []}`),
		})
		c := &ScalewayConnection{client: testClient(t, srv, noOrg), creds: noOrg}
		err := c.Verify()
		assert.ErrorContains(t, err, "could not determine the Scaleway organization")
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})

	t.Run("other failures", func(t *testing.T) {
		// Synthetic: SDK errors by status, and a failure without an answer.
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(verifyError(&scw.ResponseError{StatusCode: 503})))
		for _, err := range []error{&scw.ResponseError{StatusCode: 500}, errors.New("i/o timeout")} {
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(verifyError(err)), err)
		}
	})

	t.Run("organization read from the API key", func(t *testing.T) {
		noOrg := creds
		noOrg.OrganizationID = ""
		srv := newTestServer(t, map[string]func(http.ResponseWriter){
			"/iam/v1alpha1/api-keys/" + testAccessKey: jsonAnswer(200, `{"access_key": "`+testAccessKey+`", "user_id": "u1"}`),
			"/iam/v1alpha1/users/u1":                  jsonAnswer(200, `{"id": "u1", "organization_id": "org-from-key"}`),
		})
		c := &ScalewayConnection{client: testClient(t, srv, noOrg), creds: noOrg}
		require.NoError(t, c.Verify())
		assert.Equal(t, "org-from-key", c.OrganizationID())
		assert.Equal(t, PlatformIdScalewayOrganization+"org-from-key", c.Identifier())
	})
}

func TestClientRequestsLargePages(t *testing.T) {
	// Synthetic: list calls ask for 100 items a page instead of the API's
	// default, so a large organization takes fewer requests.
	var pageSize string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pageSize = r.URL.Query().Get("page_size")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[],"total_count":0}`))
	}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv, Credentials{AccessKey: testAccessKey, SecretKey: "11111111-1111-1111-1111-111111111111"})
	_, err := iam.NewAPI(c).ListUsers(&iam.ListUsersRequest{})
	require.NoError(t, err)
	assert.Equal(t, "100", pageSize)
}

func TestS3ClientSelectsProject(t *testing.T) {
	// Synthetic: ListBuckets answer from
	// https://www.scaleway.com/en/docs/object-storage/api-cli/bucket-operations/
	// The project is selected by appending "@<project id>" to the access key,
	// as the scaleway Terraform provider does (accessKeyWithProjectID).
	var authHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>owner-id</ID><DisplayName>owner-id</DisplayName></Owner>
  <Buckets><Bucket><Name>logs</Name><CreationDate>2024-02-01T10:00:00.000Z</CreationDate></Bucket></Buckets>
</ListAllMyBucketsResult>`))
	}))
	t.Cleanup(srv.Close)

	c := &ScalewayConnection{
		creds:      Credentials{AccessKey: testAccessKey, SecretKey: "11111111-1111-1111-1111-111111111111"},
		s3Endpoint: srv.URL,
		httpClient: srv.Client(),
	}
	cl := c.S3Client("fr-par", "proj-1")
	assert.Same(t, cl, c.S3Client("fr-par", "proj-1"), "clients are cached per region and project")
	assert.NotSame(t, cl, c.S3Client("fr-par", "proj-2"))

	out, err := cl.ListBuckets(context.Background(), &s3.ListBucketsInput{})
	require.NoError(t, err)
	require.Len(t, out.Buckets, 1)
	assert.Equal(t, "logs", *out.Buckets[0].Name)
	require.Len(t, authHeaders, 1)
	assert.Contains(t, authHeaders[0], "Credential="+testAccessKey+"@proj-1/")
	assert.Contains(t, authHeaders[0], "/fr-par/s3/")
}

func TestFilterRegions(t *testing.T) {
	// Synthetic: --regions narrowing; no target showed this.
	c := &ScalewayConnection{regionFilter: []string{"nl-ams"}}
	got, err := c.Regions(scw.AllRegions)
	require.NoError(t, err)
	assert.Equal(t, []scw.Region{scw.RegionNlAms}, got)

	c.regionFilter = []string{"us-east"}
	_, err = c.Regions(scw.AllRegions)
	assert.ErrorContains(t, err, `unknown Scaleway region "us-east"`)

	assert.Equal(t, "https://s3.pl-waw.scw.cloud", S3Endpoint("pl-waw"))
}

func TestS3ClientDoesNotRetryTwice(t *testing.T) {
	// Synthetic: the shared HTTP client retries; the S3 SDK must not add its
	// own retries on top.
	c := &ScalewayConnection{creds: Credentials{AccessKey: testAccessKey, SecretKey: "11111111-1111-1111-1111-111111111111"}}
	assert.IsType(t, aws.NopRetryer{}, c.S3Client("fr-par", "proj-1").Options().Retryer)
}

func TestOptionOrEnv(t *testing.T) {
	// Synthetic: an endpoint pinned from a CLI profile beats the environment,
	// so a profile's API key is not sent to a host set later; no target showed this.
	t.Setenv(SCW_API_URL_VAR, "https://other.example.test")
	pinned := &inventory.Config{Options: map[string]string{OPTION_API_URL: DefaultAPIURL}}
	assert.Equal(t, DefaultAPIURL, optionOrEnv(pinned, OPTION_API_URL, SCW_API_URL_VAR))
	assert.Equal(t, "https://other.example.test", optionOrEnv(&inventory.Config{}, OPTION_API_URL, SCW_API_URL_VAR))
}
