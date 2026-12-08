// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/llx"
)

func TestStatusCheckBranchNames(t *testing.T) {
	// Synthetic: protected_branches entries as the external status checks API
	// documents them.
	names := statusCheckBranchNames([]gitlab.StatusCheckProtectedBranch{
		{ID: 1, Name: "main"},
		{ID: 2, Name: ""},
		{ID: 3, Name: "release/*"},
	})
	assert.Equal(t, []string{"main", "release/*"}, names)

	assert.Empty(t, statusCheckBranchNames(nil), "a check without branches applies to all of them")
}

func TestFilterByName(t *testing.T) {
	// Synthetic: the filter is plain logic over names.
	type named struct{ name string }
	resources := []any{named{"main"}, named{"develop"}, "not a resource", named{"release/*"}}
	name := func(r any) (string, bool) {
		n, ok := r.(named)
		return n.name, ok
	}

	got := filterByName(resources, []string{"release/*", "main", "missing"}, name)
	assert.Equal(t, []any{named{"main"}, named{"release/*"}}, got, "keeps the resource order and skips names with no resource")

	assert.Empty(t, filterByName(resources, nil, name))
	assert.NotNil(t, filterByName(resources, nil, name), "no match is an empty list, not null")
}

// statusChecksServer fakes the two endpoints listExternalStatusChecks reads:
// the status check list answers checksStatus, the project answers
// projectStatus. It counts project reads so a test can tell whether the probe
// ran.
func statusChecksServer(t *testing.T, checksStatus, projectStatus int, projectReads *int) *gitlab.Client {
	t.Helper()
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v4/projects/42/external_status_checks":
			w.WriteHeader(checksStatus)
			if checksStatus == http.StatusOK {
				fmt.Fprint(w, `[{"id":7,"name":"compliance","project_id":42,"external_url":"https://checks.example.com","hmac":true,"protected_branches":[{"id":1,"name":"main"}]}]`)
				return
			}
			fmt.Fprintf(w, `{"message":"%d %s"}`, checksStatus, http.StatusText(checksStatus))
		case "/api/v4/projects/42":
			*projectReads++
			w.WriteHeader(projectStatus)
			if projectStatus == http.StatusOK {
				fmt.Fprint(w, `{"id":42,"name":"demo"}`)
				return
			}
			fmt.Fprintf(w, `{"message":"%d %s"}`, projectStatus, http.StatusText(projectStatus))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	return client
}

func TestListExternalStatusChecks(t *testing.T) {
	t.Run("200 lists the checks", func(t *testing.T) {
		// Synthetic: response shape from the external status checks API docs.
		withStructuredErrors(t, true)
		reads := 0
		checks, err := listExternalStatusChecks(statusChecksServer(t, http.StatusOK, http.StatusOK, &reads), 42)
		require.NoError(t, err)
		require.Len(t, checks, 1)
		assert.Equal(t, int64(7), checks[0].ID)
		assert.Equal(t, "compliance", checks[0].Name)
		assert.Equal(t, 0, reads, "a successful list needs no probe")
	})

	t.Run("404 reads as no checks", func(t *testing.T) {
		// Synthetic: tiers without the feature answer 404.
		withStructuredErrors(t, true)
		reads := 0
		checks, err := listExternalStatusChecks(statusChecksServer(t, http.StatusNotFound, http.StatusOK, &reads), 42)
		require.NoError(t, err)
		assert.Empty(t, checks)
		assert.Equal(t, 0, reads)
	})

	t.Run("401 with a readable project reads as no checks", func(t *testing.T) {
		// Measured (reported in #12778): GitLab.com, Free-tier project read by its owner,
		// answered 401 {"message":"401 Unauthorized"} on external_status_checks
		// while other project endpoints answered 200 (issue #12778).
		for _, structured := range []bool{true, false} {
			withStructuredErrors(t, structured)
			reads := 0
			checks, err := listExternalStatusChecks(statusChecksServer(t, http.StatusUnauthorized, http.StatusOK, &reads), 42)
			require.NoError(t, err)
			assert.Empty(t, checks)
			assert.Equal(t, 1, reads, "the 401 must be confirmed by reading the project")
		}
	})

	t.Run("401 with a rejected token is Unauthenticated", func(t *testing.T) {
		// Synthetic: an expired or revoked token answers 401 everywhere.
		for _, structured := range []bool{true, false} {
			withStructuredErrors(t, structured)
			reads := 0
			_, err := listExternalStatusChecks(statusChecksServer(t, http.StatusUnauthorized, http.StatusUnauthorized, &reads), 42)
			require.Error(t, err)
			assert.True(t, errors.Is(err, llx.ErrUnauthenticated))
		}
	})

	t.Run("401 with an inconclusive probe returns the original error", func(t *testing.T) {
		// Synthetic: the project read fails for an unrelated reason.
		withStructuredErrors(t, true)
		reads := 0
		_, err := listExternalStatusChecks(statusChecksServer(t, http.StatusUnauthorized, http.StatusInternalServerError, &reads), 42)
		require.Error(t, err)
		assert.True(t, isGitlabStatus(err, http.StatusUnauthorized))
		assert.False(t, errors.Is(err, llx.ErrUnauthenticated))
	})

	t.Run("403 follows gatedError", func(t *testing.T) {
		// Synthetic: an under-privileged caller.
		withStructuredErrors(t, true)
		reads := 0
		_, err := listExternalStatusChecks(statusChecksServer(t, http.StatusForbidden, http.StatusOK, &reads), 42)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.Equal(t, 0, reads)

		withStructuredErrors(t, false)
		checks, err := listExternalStatusChecks(statusChecksServer(t, http.StatusForbidden, http.StatusOK, &reads), 42)
		require.NoError(t, err)
		assert.Empty(t, checks)
	})
}
