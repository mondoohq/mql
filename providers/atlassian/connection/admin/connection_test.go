// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ctreminiom/go-atlassian/v2/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadOrganization(t *testing.T) {
	// Synthetic: responses of GET /admin/v1/orgs.
	tests := []struct {
		name    string
		status  int
		body    string
		wantID  string
		wantErr string
	}{
		{"one organization", 200, `{"data":[{"id":"org-1","type":"orgs","attributes":{"name":"Acme"}}]}`, "org-1", ""},
		{"no organization", 200, `{"data":[]}`, "", "no organization found"},
		{"several organizations", 200, `{"data":[{"id":"org-1"},{"id":"org-2"}]}`, "", "more than 1 organization"},
		{"organization without an ID", 200, `{"data":[{"type":"orgs"}]}`, "", "without an ID"},
		{"rejected key", 401, `{}`, "", "failed to authenticate"},
		{"refused", 403, `{}`, "", "failed to reach Atlassian Admin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/admin/v1/orgs", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer srv.Close()

			client, err := admin.New(srv.Client())
			require.NoError(t, err)
			client.Site, err = url.Parse(srv.URL + "/")
			require.NoError(t, err)

			org, err := readOrganization(client)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, org.ID)
		})
	}
}
