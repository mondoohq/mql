// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
