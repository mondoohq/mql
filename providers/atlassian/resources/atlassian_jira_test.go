// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	v2 "github.com/ctreminiom/go-atlassian/v2/jira/v2"
	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestJiraPriorityName(t *testing.T) {
	assert.Equal(t, "", jiraPriorityName(nil))
	assert.Equal(t, "High", jiraPriorityName(&models.PriorityScheme{Name: "High"}))
	assert.Equal(t, "", jiraPriorityName(&models.PriorityScheme{}))
}

func TestJiraResolutionName(t *testing.T) {
	assert.Equal(t, "", jiraResolutionName(nil))
	assert.Equal(t, "Won't Do", jiraResolutionName(&models.ResolutionScheme{Name: "Won't Do"}))
	assert.Equal(t, "", jiraResolutionName(&models.ResolutionScheme{}))
}

func TestJiraFieldPointerHelpers(t *testing.T) {
	// These guard the issues() mapping against nil Project/Status/IssueType
	// pointers (all omitempty in the SDK), which would otherwise panic and
	// crash the whole scan.
	assert.Equal(t, "", jiraProjectName(nil))
	assert.Equal(t, "Platform", jiraProjectName(&models.ProjectScheme{Name: "Platform"}))

	assert.Equal(t, "", jiraProjectKey(nil))
	assert.Equal(t, "PLAT", jiraProjectKey(&models.ProjectScheme{Key: "PLAT"}))

	assert.Equal(t, "", jiraStatusName(nil))
	assert.Equal(t, "Done", jiraStatusName(&models.StatusScheme{Name: "Done"}))

	assert.Equal(t, "", jiraIssueTypeName(nil))
	assert.Equal(t, "Bug", jiraIssueTypeName(&models.IssueTypeScheme{Name: "Bug"}))
}

func TestJiraDateTime(t *testing.T) {
	t.Run("nil returns nil", func(t *testing.T) {
		assert.Nil(t, jiraDateTime(nil))
	})

	t.Run("converts to UTC", func(t *testing.T) {
		ny, err := time.LoadLocation("America/New_York")
		require.NoError(t, err)

		// 2026-04-27 12:00:00 EDT == 2026-04-27 16:00:00 UTC
		local := time.Date(2026, 4, 27, 12, 0, 0, 0, ny)
		scheme := models.DateTimeScheme(local)

		got := jiraDateTime(&scheme)
		require.NotNil(t, got)
		assert.Equal(t, time.UTC, got.Location())
		assert.Equal(t, 16, got.Hour())
		assert.True(t, got.Equal(local), "UTC conversion must preserve the instant")
	})
}

func TestJiraDate(t *testing.T) {
	t.Run("nil returns nil", func(t *testing.T) {
		assert.Nil(t, jiraDate(nil))
	})

	t.Run("converts to UTC", func(t *testing.T) {
		ny, err := time.LoadLocation("America/New_York")
		require.NoError(t, err)

		local := time.Date(2026, 4, 27, 12, 0, 0, 0, ny)
		scheme := models.DateScheme(local)

		got := jiraDate(&scheme)
		require.NotNil(t, got)
		assert.Equal(t, time.UTC, got.Location())
		assert.True(t, got.Equal(local), "UTC conversion must preserve the instant")
	})
}

func TestStringsToAny(t *testing.T) {
	assert.Equal(t, []any{}, stringsToAny(nil))
	assert.Equal(t, []any{}, stringsToAny([]string{}))
	assert.Equal(t, []any{"a", "b", "c"}, stringsToAny([]string{"a", "b", "c"}))
}

func TestJiraUserAvatar(t *testing.T) {
	assert.Equal(t, "", jiraUserAvatar(nil))
	assert.Equal(t, "", jiraUserAvatar(&models.UserScheme{}))
	assert.Equal(t,
		"https://example.com/16.png",
		jiraUserAvatar(&models.UserScheme{
			AvatarURLs: &models.AvatarURLScheme{One6X16: "https://example.com/16.png"},
		}),
	)
}

func TestJiraWatcherAndVoteCounts(t *testing.T) {
	assert.Equal(t, 0, jiraWatcherCount(nil))
	assert.Equal(t, 7, jiraWatcherCount(&models.IssueWatcherScheme{WatchCount: 7}))
	assert.Equal(t, 0, jiraVoteCount(nil))
	assert.Equal(t, 3, jiraVoteCount(&models.IssueVoteScheme{Votes: 3}))
}

func TestJiraIssueSecurity(t *testing.T) {
	assert.Nil(t, jiraIssueSecurity(nil))

	got := jiraIssueSecurity(&models.SecurityScheme{ID: "10000", Name: "Public", Description: "anyone"})
	want := map[string]any{
		"id":          "10000",
		"name":        "Public",
		"description": "anyone",
	}
	assert.Equal(t, want, got)
}

func TestJiraIssueComponentsAndVersionsSkipNil(t *testing.T) {
	t.Run("components skips nil entries", func(t *testing.T) {
		got := jiraIssueComponents([]*models.ComponentScheme{
			nil,
			{ID: "1", Name: "auth"},
			nil,
			{ID: "2", Name: "billing"},
		})
		assert.Len(t, got, 2)
	})

	t.Run("versions skips nil entries", func(t *testing.T) {
		got := jiraIssueVersions([]*models.VersionScheme{
			nil,
			{ID: "10", Name: "1.0.0"},
		})
		assert.Len(t, got, 1)
	})
}

func TestJiraIssueComments(t *testing.T) {
	t.Run("nil page returns empty", func(t *testing.T) {
		assert.Equal(t, []any{}, jiraIssueComments(nil))
	})

	t.Run("nil comment entries are skipped", func(t *testing.T) {
		got := jiraIssueComments(&models.IssueCommentPageSchemeV2{
			Comments: []*models.IssueCommentSchemeV2{
				nil,
				{ID: "1", Body: "ok"},
			},
		})
		assert.Len(t, got, 1)
	})

	t.Run("nil author and nil visibility do not panic", func(t *testing.T) {
		got := jiraIssueComments(&models.IssueCommentPageSchemeV2{
			Comments: []*models.IssueCommentSchemeV2{
				{ID: "1", Body: "anon", Author: nil, Visibility: nil},
			},
		})
		require.Len(t, got, 1)
		row := got[0].(map[string]any)
		assert.Equal(t, "", row["author"])
		assert.Equal(t, "", row["authorName"])
		assert.Nil(t, row["visibility"])
	})

	t.Run("populated visibility surfaces as dict", func(t *testing.T) {
		got := jiraIssueComments(&models.IssueCommentPageSchemeV2{
			Comments: []*models.IssueCommentSchemeV2{
				{
					ID:         "1",
					Body:       "restricted",
					Visibility: &models.CommentVisibilityScheme{Type: "role", Value: "Administrators"},
				},
			},
		})
		require.Len(t, got, 1)
		vis := got[0].(map[string]any)["visibility"].(map[string]any)
		assert.Equal(t, "role", vis["type"])
		assert.Equal(t, "Administrators", vis["value"])
	})
}

// fakeJiraSearch serves POST /rest/api/2/search/jql from a list of pages keyed
// by the nextPageToken the client sends ("" for the first page). It records
// every request body so tests can check what the walk sent.
func fakeJiraSearch(t *testing.T, pages map[string]string) (*v2.Client, *[]map[string]any) {
	t.Helper()
	var requests []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/rest/api/2/search/jql" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusGone)
			return
		}
		body := map[string]any{}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		requests = append(requests, body)
		token, _ := body["nextPageToken"].(string)
		page, ok := pages[token]
		if !ok {
			t.Errorf("unexpected page token %q", token)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(srv.Close)
	client, err := v2.New(srv.Client(), srv.URL)
	require.NoError(t, err)
	return client, &requests
}

func collectJiraIssueKeys(t *testing.T, client *v2.Client) ([]string, error) {
	t.Helper()
	keys := []string{}
	err := walkJiraIssueSearch(context.Background(), client, "created IS NOT EMPTY", []string{"summary"}, []string{"changelog", "names"},
		func(page *models.IssueSearchJQLSchemeV2) error {
			for _, issue := range page.Issues {
				keys = append(keys, issue.Key)
			}
			return nil
		})
	return keys, err
}

func TestWalkJiraIssueSearch(t *testing.T) {
	t.Run("follows nextPageToken across pages", func(t *testing.T) {
		// Synthetic: response shape from the SearchAndReconcileResults schema of
		// the Jira Cloud REST API spec; no live site was read.
		client, requests := fakeJiraSearch(t, map[string]string{
			"":      `{"issues":[{"id":"10001","key":"ABC-1","fields":{"summary":"one"}},{"id":"10002","key":"ABC-2","fields":{"summary":"two"}}],"nextPageToken":"tok-2","isLast":false}`,
			"tok-2": `{"issues":[{"id":"10003","key":"ABC-3","fields":{"summary":"three"}}],"nextPageToken":"tok-3","isLast":false}`,
			"tok-3": `{"issues":[{"id":"10004","key":"ABC-4","fields":{"summary":"four"}}],"isLast":true}`,
		})
		keys, err := collectJiraIssueKeys(t, client)
		require.NoError(t, err)
		assert.Equal(t, []string{"ABC-1", "ABC-2", "ABC-3", "ABC-4"}, keys)
		require.Len(t, *requests, 3)
		first := (*requests)[0]
		assert.Equal(t, "created IS NOT EMPTY", first["jql"])
		assert.Equal(t, []any{"summary"}, first["fields"])
		assert.Equal(t, "changelog,names", first["expand"], "the enhanced search takes expand as a comma-delimited string")
		assert.EqualValues(t, JIRA_ISSUE_SEARCH_PAGE_SIZE, first["maxResults"])
		assert.NotContains(t, first, "nextPageToken", "the first page sends no token")
		assert.Equal(t, "tok-2", (*requests)[1]["nextPageToken"])
		assert.Equal(t, "tok-3", (*requests)[2]["nextPageToken"])
	})

	t.Run("empty result", func(t *testing.T) {
		// Synthetic: a search that matches nothing; no live site was read.
		client, requests := fakeJiraSearch(t, map[string]string{
			"": `{"issues":[],"isLast":true}`,
		})
		keys, err := collectJiraIssueKeys(t, client)
		require.NoError(t, err)
		assert.Empty(t, keys)
		assert.Len(t, *requests, 1)
	})

	t.Run("repeated token stops the walk", func(t *testing.T) {
		// Synthetic: a server that hands back a token already sent; no live site showed this.
		client, requests := fakeJiraSearch(t, map[string]string{
			"":  `{"issues":[{"id":"1","key":"ABC-1"}],"nextPageToken":"a"}`,
			"a": `{"issues":[{"id":"2","key":"ABC-2"}],"nextPageToken":"b"}`,
			"b": `{"issues":[{"id":"3","key":"ABC-3"}],"nextPageToken":"a"}`,
		})
		keys, err := collectJiraIssueKeys(t, client)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"a" twice`)
		assert.Equal(t, []string{"ABC-1", "ABC-2", "ABC-3"}, keys)
		assert.Len(t, *requests, 3)
	})

	t.Run("token equal to the one sent stops the walk", func(t *testing.T) {
		// Synthetic: a server that echoes the request token; no live site showed this.
		client, requests := fakeJiraSearch(t, map[string]string{
			"":  `{"issues":[{"id":"1","key":"ABC-1"}],"nextPageToken":"a"}`,
			"a": `{"issues":[{"id":"2","key":"ABC-2"}],"nextPageToken":"a"}`,
		})
		_, err := collectJiraIssueKeys(t, client)
		require.Error(t, err)
		assert.Len(t, *requests, 2)
	})

	t.Run("refusal is classified", func(t *testing.T) {
		// Synthetic: a 403 from the search endpoint; no live site was read.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(srv.Close)
		client, err := v2.New(srv.Client(), srv.URL)
		require.NoError(t, err)
		_, err = collectJiraIssueKeys(t, client)
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}

func TestJiraIssueSearchExpandsDecode(t *testing.T) {
	// Measured: ecosystem.atlassian.net, POST /rest/api/2/search/jql with
	// expand=schema, 2026-12-23. The page-level schema is an object per field,
	// trimmed here to one field.
	page := `{"issues":[],"schema":{"summary":{"type":"string","system":"summary"}},"names":{"summary":"Summary"}}`
	var res models.IssueSearchJQLSchemeV2
	require.Error(t, json.Unmarshal([]byte(page), &res), "the SDK cannot decode the schema expand")
	assert.NotContains(t, jiraIssueSearchExpands, "schema")

	var withoutSchema models.IssueSearchJQLSchemeV2
	require.NoError(t, json.Unmarshal([]byte(`{"issues":[],"names":{"summary":"Summary"}}`), &withoutSchema))
	assert.Equal(t, "Summary", withoutSchema.Names["summary"])
}
