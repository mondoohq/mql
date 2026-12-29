// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/hcp/connection"
)

// Synthetic: two projects. Every product of the first one answers with refused,
// the second one has a Vault cluster and nothing else.
func twoProjects(refused answer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := emptyAnswer
		switch {
		case r.URL.Path == "/resource-manager/2019-12-10/projects":
			a.body = `{"projects":[{"id":"p1","name":"one"},{"id":"p2","name":"two"}]}`
		case strings.HasPrefix(r.URL.Path, "/resource-manager/2019-12-10/projects/"):
			a.body = `{"project":{"id":"` + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] + `"}}`
		case strings.Contains(r.URL.Path, "/projects/p1/"):
			a = refused
		case strings.HasPrefix(r.URL.Path, "/vault/"):
			a.body = `{"clusters":[{"id":"vault-2"}]}`
		}
		a.ServeHTTP(w, r)
	})
}

func TestDiscoverGoesOnAfterRefusal(t *testing.T) {
	for _, structured := range []bool{false, true} {
		setStructuredErrors(t, structured)

		in, err := Discover(hcpTestRuntime(t, twoProjects(deniedAnswer), connection.DiscoveryAll), nil)
		require.NoError(t, err)
		names := []string{}
		for _, a := range in.Spec.Assets {
			names = append(names, a.Name)
		}
		assert.Equal(t, []string{"HCP project one", "HCP project two", "HCP Vault cluster vault-2"}, names)

		// An outage is not a refusal.
		_, err = Discover(hcpTestRuntime(t, twoProjects(unavailableAnswer), connection.DiscoveryAll), nil)
		assert.Error(t, err)
	}
}
