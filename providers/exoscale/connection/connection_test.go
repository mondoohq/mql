// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscredentials "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	v3 "github.com/exoscale/egoscale/v3"
	"github.com/exoscale/egoscale/v3/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestFilterZones(t *testing.T) {
	all := []v3.Zone{{Name: "ch-gva-2"}, {Name: "de-fra-1"}, {Name: "at-vie-1"}}

	got, err := filterZones(all, nil)
	require.NoError(t, err)
	assert.Equal(t, all, got)

	got, err = filterZones(all, []string{"at-vie-1", "ch-gva-2"})
	require.NoError(t, err)
	assert.Equal(t, []v3.Zone{{Name: "at-vie-1"}, {Name: "ch-gva-2"}}, got)

	// A typo must fail loudly instead of scanning nothing.
	_, err = filterZones(all, []string{"ch-gva-3"})
	assert.ErrorContains(t, err, `unknown Exoscale zone "ch-gva-3"`)
}

// Synthetic: the API's answers to get-organization, decoded by the SDK; no
// live account showed this.
func TestVerifyFailures(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		body   string
		kind   llx.ErrorKind
		msg    string
	}{
		"unknown key":     {401, `{"message":"unauthorized"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, "invalid Exoscale API credentials"},
		"wrong secret":    {403, `{"message":"Invalid request signature"}`, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, "invalid Exoscale API credentials"},
		"restricted role": {403, `{"message":"denied"}`, llx.ErrorKind_ERROR_KIND_FORBIDDEN, "may not read the organization"},
		"outage":          {503, `{"message":"down"}`, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, "failed to verify"},
		"server error":    {500, `{"message":"oops"}`, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, "failed to verify"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(srv.Close)
			client, err := v3.NewClient(credentials.NewStaticCredentials("EXOtest", "secret"),
				v3.ClientOptWithEndpoint(v3.Endpoint(srv.URL)), v3.ClientOptWithHTTPClient(srv.Client()))
			require.NoError(t, err)

			err = (&ExoscaleConnection{client: client}).Verify()
			assert.ErrorContains(t, err, tt.msg)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func TestS3Client(t *testing.T) {
	// Synthetic: a GetBucketVersioning answer in the shape the S3 SDK decodes;
	// no live account showed this.
	var paths, hosts, authHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		hosts = append(hosts, r.Host)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`))
	}))
	t.Cleanup(srv.Close)

	c := &ExoscaleConnection{
		httpClient: srv.Client(),
		s3Creds:    awscredentials.NewStaticCredentialsProvider("EXOtest", "secret", ""),
	}
	cl := c.S3Client("de-fra-1", srv.URL)
	assert.Same(t, cl, c.S3Client("de-fra-1", srv.URL), "clients are cached per zone")
	assert.NotSame(t, cl, c.S3Client("ch-gva-2", srv.URL))

	_, err := cl.GetBucketVersioning(context.Background(), &s3.GetBucketVersioningInput{Bucket: aws.String("my.bucket")})
	require.NoError(t, err)
	require.Len(t, paths, 1)
	// Path-style: the bucket is in the path, the host is the zone endpoint.
	assert.Equal(t, "/my.bucket", paths[0])
	assert.Equal(t, strings.TrimPrefix(srv.URL, "http://"), hosts[0])
	// Signed with the API key, the zone as the region.
	assert.Contains(t, authHeaders[0], "Credential=EXOtest/")
	assert.Contains(t, authHeaders[0], "/de-fra-1/s3/aws4_request")
}

func TestS3ClientEndpoint(t *testing.T) {
	// Synthetic: endpoint selection; no live account showed this.
	c := &ExoscaleConnection{s3Creds: awscredentials.NewStaticCredentialsProvider("EXOtest", "secret", "")}

	assert.Equal(t, "https://sos-at-vie-1.exo.io", SOSEndpoint("at-vie-1"))

	opts := c.S3Client("at-vie-1", "").Options()
	assert.Equal(t, "https://sos-at-vie-1.exo.io", aws.ToString(opts.BaseEndpoint), "a zone listed without an endpoint")
	assert.Equal(t, "at-vie-1", opts.Region)
	assert.True(t, opts.UsePathStyle)
	// The shared HTTP client retries; the S3 SDK must not retry on top.
	assert.IsType(t, aws.NopRetryer{}, opts.Retryer)

	assert.Equal(t, "https://sos.example.com", aws.ToString(c.S3Client("ch-gva-2", "https://sos.example.com").Options().BaseEndpoint))
	assert.Equal(t, "https://sos.example.org", aws.ToString(c.S3Client("ch-dk-2", "sos.example.org").Options().BaseEndpoint), "an endpoint without a scheme")
}
