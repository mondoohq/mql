// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/atlassian/connection/confluence"
	"go.mondoo.com/mql/providers/atlassian/connection/jira"
)

// Synthetic: every server in this file. The response shapes follow the Jira
// Cloud and Confluence Cloud REST API v1 documentation; no live site was read.

// testSite starts a site and returns the options to connect to it. The
// connections always use https and Go's default client, so that client is
// replaced for the test.
func testSite(t *testing.T, handler http.HandlerFunc) *inventory.Config {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/myself") || strings.HasSuffix(r.URL.Path, "/label") {
			fmt.Fprint(w, `{}`)
			return
		}
		handler(w, r)
	}))
	client := http.DefaultClient
	http.DefaultClient = srv.Client()
	t.Cleanup(func() {
		http.DefaultClient = client
		srv.Close()
	})
	return &inventory.Config{Options: map[string]string{"host": srv.URL, "user": "user@example.com", "user-token": "token"}}
}

func offsetOf(t *testing.T, r *http.Request, param string) int {
	t.Helper()
	offset, err := strconv.Atoi(r.URL.Query().Get(param))
	assert.NoError(t, err)
	return offset
}

// items returns the items of a five-item list from offset, at most two of them.
func items(offset int, item string) string {
	var out []string
	for i := offset; i < min(offset+2, 5); i++ {
		out = append(out, strings.ReplaceAll(item, "%N", strconv.Itoa(i+1)))
	}
	return strings.Join(out, ",")
}

// The site caps every page at two items although the provider asks for more.
func TestJiraListsReadCappedPages(t *testing.T) {
	conf := testSite(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/api/2/filter/search":
			at := offsetOf(t, r, "startAt")
			fmt.Fprintf(w, `{"startAt":%d,"maxResults":2,"total":5,"isLast":%t,"values":[%s]}`, at, at >= 4, items(at, `{"id":"%N"}`))
		case "/rest/api/2/project/ABC/version":
			// No total.
			at := offsetOf(t, r, "startAt")
			fmt.Fprintf(w, `{"startAt":%d,"maxResults":2,"isLast":%t,"values":[%s]}`, at, at >= 4, items(at, `{"id":"%N"}`))
		case "/rest/api/2/auditing/record":
			at := offsetOf(t, r, "offset")
			fmt.Fprintf(w, `{"offset":%d,"limit":1000,"total":5,"records":[%s]}`, at, items(at, `{"id":%N}`))
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	conn, err := jira.NewConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)

	root := &mqlAtlassianJira{MqlRuntime: runtime}
	filters, err := root.filters()
	require.NoError(t, err)
	assert.Len(t, filters, 5)

	records, err := root.auditRecords()
	require.NoError(t, err)
	assert.Len(t, records, 5)

	project := &mqlAtlassianJiraProject{MqlRuntime: runtime}
	project.Key = plugin.TValue[string]{Data: "ABC", State: plugin.StateIsSet}
	versions, err := project.versions()
	require.NoError(t, err)
	assert.Len(t, versions, 5)
}

func TestConfluenceListsReadCappedPages(t *testing.T) {
	list := map[string]string{
		"/wiki/rest/api/search/user":                 `{"user":{"accountId":"u%N"}}`,
		"/wiki/rest/api/space":                       `{"id":%N,"key":"S%N"}`,
		"/wiki/rest/api/space/ABC/content/page":      `{"id":"%N"}`,
		"/wiki/rest/api/space/ABC/content/blogpost":  `{"id":"%N"}`,
		"/wiki/rest/api/content/77/child/attachment": `{"id":"%N"}`,
		"/wiki/rest/api/content/77/restriction":      `{"operation":"op%N"}`,
	}
	conf := testSite(t, func(w http.ResponseWriter, r *http.Request) {
		item, ok := list[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL)
			return
		}
		at := offsetOf(t, r, "start")
		next := ""
		if at < 4 {
			next = fmt.Sprintf(`,"next":"%s?limit=2&start=%d"`, strings.TrimPrefix(r.URL.Path, "/wiki"), at+2)
		}
		fmt.Fprintf(w, `{"start":%d,"limit":2,"results":[%s],"_links":{"self":"x"%s}}`, at, items(at, item), next)
	})
	conn, err := confluence.NewConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)

	root := &mqlAtlassianConfluence{MqlRuntime: runtime}
	space := &mqlAtlassianConfluenceSpace{MqlRuntime: runtime}
	space.Key = plugin.TValue[string]{Data: "ABC", State: plugin.StateIsSet}
	for name, read := range map[string]func() ([]any, error){
		"users":        root.users,
		"spaces":       root.spaces,
		"pages":        space.pages,
		"blogposts":    space.blogposts,
		"attachments":  func() ([]any, error) { return confluenceContentAttachments(runtime, "77") },
		"restrictions": func() ([]any, error) { return confluenceContentRestrictions(runtime, "77") },
	} {
		got, err := read()
		require.NoError(t, err, name)
		assert.Len(t, got, 5, name)
	}
}

// testItem is a list item of the walk tests; its value is its id.
type testItem string

func testItems(ids ...string) []*testItem {
	var out []*testItem
	for _, id := range ids {
		item := testItem(id)
		out = append(out, &item)
	}
	return out
}

func TestWalkListPages(t *testing.T) {
	walk := func(fetch func(offset int) (listPage[testItem], error)) (ids []string, calls int, err error) {
		err = walkListPages("the test list", func(i *testItem) string { return string(*i) },
			func(offset int) (listPage[testItem], error) {
				calls++
				return fetch(offset)
			},
			func(i *testItem) error {
				ids = append(ids, string(*i))
				return nil
			})
		return ids, calls, err
	}

	t.Run("a repeated page is an error", func(t *testing.T) {
		ids, calls, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{items: testItems("a", "b"), more: true, next: offset + 2}, nil
		})
		require.ErrorContains(t, err, "same page twice")
		assert.Equal(t, 2, calls)
		assert.Equal(t, []string{"a", "b"}, ids)
	})

	t.Run("an item that moved to the next page is not a repeated page", func(t *testing.T) {
		pages := map[int]listPage[testItem]{
			0: {items: testItems("a", "b"), more: true, next: 2},
			2: {items: testItems("b")},
		}
		_, _, err := walk(func(offset int) (listPage[testItem], error) { return pages[offset], nil })
		require.NoError(t, err)
	})

	t.Run("an empty page in the middle is not the end", func(t *testing.T) {
		pages := map[int]listPage[testItem]{
			0: {items: testItems("a"), more: true, next: 2},
			2: {more: true, next: 4},
			4: {items: testItems("b")},
		}
		ids, _, err := walk(func(offset int) (listPage[testItem], error) { return pages[offset], nil })
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, ids)
	})

	t.Run("endless empty pages end the walk", func(t *testing.T) {
		_, calls, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{more: true, next: offset + 2}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 10, calls)
	})

	t.Run("an offset that does not advance ends the walk", func(t *testing.T) {
		_, calls, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{more: true, next: offset}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
	})

	t.Run("endless new items are an error", func(t *testing.T) {
		_, calls, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{items: testItems(strconv.Itoa(offset)), more: true, next: offset + 1}, nil
		})
		require.ErrorContains(t, err, "more than 10000 pages")
		assert.Equal(t, 10000, calls)
	})

	t.Run("missing items are skipped", func(t *testing.T) {
		ids, _, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{items: append([]*testItem{nil}, testItems("a")...)}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, ids)
	})

	t.Run("a failed request is returned", func(t *testing.T) {
		_, _, err := walk(func(offset int) (listPage[testItem], error) {
			return listPage[testItem]{}, errors.New("refused")
		})
		require.EqualError(t, err, "refused")
	})
}

func TestJiraListPage(t *testing.T) {
	two := testItems("a", "b")
	assert.True(t, jiraListPage(two, 0, false, 0).more, "no total and no isLast")
	assert.True(t, jiraListPage(two, 0, false, 3).more)
	assert.False(t, jiraListPage(two, 1, false, 3).more, "total reached")
	assert.False(t, jiraListPage(two, 0, true, 0).more, "last page")
	assert.False(t, jiraListPage[testItem](nil, 0, false, 9).more, "empty page")
	assert.Equal(t, 6, jiraListPage(two, 4, false, 0).next)
}

func TestConfluenceListPage(t *testing.T) {
	tests := []struct {
		name string
		body string
		more bool
		next int
	}{
		// Items the user may not see were left out of the page.
		{"next link", `{"limit":50,"_links":{"next":"/rest/api/space?limit=50&start=150"}}`, true, 150},
		{"next link without a start", `{"limit":50,"_links":{"next":"/rest/api/space?cursor=abc"}}`, true, 102},
		{"next link that goes back", `{"limit":50,"_links":{"next":"/rest/api/space?start=0"}}`, true, 102},
		{"no link, short page", `{"limit":50,"_links":{}}`, false, 102},
		{"no link, page full by the server's limit", `{"limit":2,"_links":{}}`, true, 102},
		{"no link, no limit", `{}`, false, 102},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &models.ResponseScheme{}
			resp.Bytes.WriteString(tt.body)
			page := confluenceListPage(testItems("a", "b"), 100, 250, resp)
			assert.Equal(t, tt.more, page.more)
			assert.Equal(t, tt.next, page.next)
		})
	}
}
