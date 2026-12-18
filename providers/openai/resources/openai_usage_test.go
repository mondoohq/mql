// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func testAdminClient(url string) openai.Client {
	return openai.NewClient(
		option.WithAdminAPIKey("sk-admin-test"),
		option.WithBaseURL(url+"/v1/"),
		option.WithUnsafeAllowHTTP(),
		option.WithMaxRetries(0),
	)
}

func TestUsageWindowStart(t *testing.T) {
	// Synthetic: late in the UTC day, from a zone east of UTC where the local
	// date is already the next day. The window starts at midnight UTC seven
	// days before the UTC date.
	now := time.Date(2026, 10, 28, 23, 30, 0, 0, time.UTC).In(time.FixedZone("UTC+5", 5*3600))
	want := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC).Unix()
	assert.Equal(t, want, usageWindowStart(now))
}

// usageResponses holds one page per usage endpoint.
//
// Synthetic: the completions, embeddings and images rows are shaped like the
// response examples in the OpenAI Admin API reference for the organization
// usage endpoints, with the grouped dimensions filled in; the embeddings and
// images rows carry null ids the way ungrouped or unattributed rows do.
var usageResponses = map[string]string{
	"/v1/organization/usage/completions": `{
		"object": "page",
		"data": [{
			"object": "bucket",
			"start_time": 1730419200,
			"end_time": 1730505600,
			"results": [{
				"object": "organization.usage.completions.result",
				"input_tokens": 1000,
				"output_tokens": 500,
				"input_cached_tokens": 800,
				"num_model_requests": 5,
				"input_cache_write_tokens": 0,
				"input_audio_tokens": 40,
				"output_audio_tokens": 12,
				"project_id": "proj_abc",
				"user_id": "user-abc",
				"api_key_id": "key_abc",
				"model": "gpt-4o-mini-2024-07-18",
				"batch": true,
				"service_tier": "flex",
				"api_source": "agents_api"
			}]
		}],
		"has_more": false,
		"next_page": null
	}`,
	"/v1/organization/usage/embeddings": `{
		"object": "page",
		"data": [{
			"object": "bucket",
			"start_time": 1730419200,
			"end_time": 1730505600,
			"results": [{
				"object": "organization.usage.embeddings.result",
				"input_tokens": 16,
				"num_model_requests": 2,
				"project_id": "proj_abc",
				"user_id": null,
				"api_key_id": "key_def",
				"model": "text-embedding-ada-002-v2"
			}]
		}],
		"has_more": false,
		"next_page": null
	}`,
	"/v1/organization/usage/images": `{
		"object": "page",
		"data": [{
			"object": "bucket",
			"start_time": 1730419200,
			"end_time": 1730505600,
			"results": [{
				"object": "organization.usage.images.result",
				"images": 2,
				"num_model_requests": 2,
				"project_id": "proj_abc",
				"user_id": null,
				"api_key_id": null,
				"model": "dall-e-3"
			}]
		}],
		"has_more": false,
		"next_page": null
	}`,
	"/v1/organization/usage/vector_stores": `{
		"object": "page",
		"data": [{
			"object": "bucket",
			"start_time": 1730419200,
			"end_time": 1730505600,
			"results": [{
				"object": "organization.usage.vector_stores.result",
				"usage_bytes": 1048576,
				"project_id": "proj_abc"
			}]
		}],
		"has_more": false,
		"next_page": null
	}`,
	"/v1/organization/usage/web_search_calls": `{
		"object": "page",
		"data": [{
			"object": "bucket",
			"start_time": 1730419200,
			"end_time": 1730505600,
			"results": [{
				"object": "organization.usage.web_searches.result",
				"num_model_requests": 3,
				"num_requests": 7,
				"project_id": "proj_abc",
				"user_id": null,
				"api_key_id": "key_abc",
				"model": "gpt-5",
				"api_source": "unlabeled"
			}]
		}],
		"has_more": false,
		"next_page": null
	}`,
}

// usageGroupByForPath is the group_by each usage endpoint accepts. The vector
// store and code interpreter session reports reject anything but project_id
// with HTTP 400, so every endpoint has to be asked with its own set.
var usageGroupByForPath = map[string][]string{
	"/v1/organization/usage/completions":               {"project_id", "user_id", "api_key_id", "model", "batch", "service_tier", "api_source"},
	"/v1/organization/usage/embeddings":                {"project_id", "user_id", "api_key_id", "model"},
	"/v1/organization/usage/moderations":               {"project_id", "user_id", "api_key_id", "model"},
	"/v1/organization/usage/images":                    {"project_id", "user_id", "api_key_id", "model"},
	"/v1/organization/usage/audio_speeches":            {"project_id", "user_id", "api_key_id", "model"},
	"/v1/organization/usage/audio_transcriptions":      {"project_id", "user_id", "api_key_id", "model"},
	"/v1/organization/usage/vector_stores":             {"project_id"},
	"/v1/organization/usage/code_interpreter_sessions": {"project_id"},
	"/v1/organization/usage/file_search_calls":         {"project_id", "user_id", "api_key_id"},
	"/v1/organization/usage/web_search_calls":          {"project_id", "user_id", "api_key_id", "model", "api_source"},
}

const emptyUsagePage = `{"object": "page", "data": [], "has_more": false, "next_page": null}`

func TestFetchUsageRows(t *testing.T) {
	var mu sync.Mutex
	queried := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		assert.Equal(t, "Bearer sk-admin-test", r.Header.Get("Authorization"), r.URL.Path)
		assert.ElementsMatch(t, usageGroupByForPath[r.URL.Path], q["group_by[]"], r.URL.Path)
		assert.Equal(t, "1d", q.Get("bucket_width"), r.URL.Path)
		assert.Equal(t, "1730419200", q.Get("start_time"), r.URL.Path)
		assert.Equal(t, strconv.Itoa(usageBucketLimit), q.Get("limit"), r.URL.Path)

		mu.Lock()
		queried[r.URL.Path] = true
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		body, ok := usageResponses[r.URL.Path]
		if !ok {
			body = emptyUsagePage
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	client := testAdminClient(srv.URL)
	rows, err := fetchUsageRows(context.Background(), &client, 1730419200)
	require.NoError(t, err)

	want := map[string]bool{}
	for path := range usageGroupByForPath {
		want[path] = true
	}
	assert.Equal(t, want, queried)

	require.Len(t, rows, 5)
	byType := map[string]usageRow{}
	for _, r := range rows {
		byType[r.usageType] = r
	}

	c := byType["completions"]
	assert.Equal(t, int64(1730419200), c.startTime)
	assert.Equal(t, int64(1730505600), c.endTime)
	assert.Equal(t, "proj_abc", c.projectID)
	assert.Equal(t, "user-abc", c.userID)
	assert.Equal(t, "key_abc", c.apiKeyID)
	assert.Equal(t, "gpt-4o-mini-2024-07-18", c.model)
	require.NotNil(t, c.requests)
	assert.Equal(t, int64(5), *c.requests)
	require.NotNil(t, c.batch)
	assert.True(t, *c.batch)
	assert.Equal(t, "flex", c.serviceTier)
	assert.Equal(t, "agents_api", c.apiSource)
	require.NotNil(t, c.cacheWriteInputTokens)
	assert.Equal(t, int64(0), *c.cacheWriteInputTokens, "a zero the report sent is a measurement")
	require.NotNil(t, c.inputAudioTokens)
	assert.Equal(t, int64(40), *c.inputAudioTokens)
	require.NotNil(t, c.outputAudioTokens)
	assert.Equal(t, int64(12), *c.outputAudioTokens)
	assert.Nil(t, c.toolCalls)
	require.NotNil(t, c.inputTokens)
	require.NotNil(t, c.cachedInputTokens)
	require.NotNil(t, c.outputTokens)
	assert.Equal(t, int64(1000), *c.inputTokens)
	assert.Equal(t, int64(800), *c.cachedInputTokens)
	assert.Equal(t, int64(500), *c.outputTokens)

	e := byType["embeddings"]
	assert.Equal(t, "key_def", e.apiKeyID)
	assert.Empty(t, e.userID, "a null user_id decodes to the empty string the accessor reads as absent")
	require.NotNil(t, e.inputTokens)
	assert.Equal(t, int64(16), *e.inputTokens)
	assert.Nil(t, e.outputTokens, "embeddings produce no output tokens")
	assert.Nil(t, e.batch, "only completions are grouped by batch")
	assert.Empty(t, e.apiSource)

	i := byType["images"]
	require.NotNil(t, i.requests)
	assert.Equal(t, int64(2), *i.requests)
	require.NotNil(t, i.images)
	assert.Equal(t, int64(2), *i.images)
	assert.Empty(t, i.apiKeyID)
	assert.Nil(t, i.inputTokens, "images are not measured in tokens")

	v := byType["vector_stores"]
	assert.Equal(t, "proj_abc", v.projectID)
	require.NotNil(t, v.usageBytes)
	assert.Equal(t, int64(1048576), *v.usageBytes)
	assert.Nil(t, v.requests, "vector storage is not billed per model request")

	w := byType["web_search_calls"]
	require.NotNil(t, w.toolCalls)
	assert.Equal(t, int64(7), *w.toolCalls)
	require.NotNil(t, w.requests)
	assert.Equal(t, int64(3), *w.requests)
	assert.Equal(t, "unlabeled", w.apiSource)
}

func TestUsageEntryArgsLeavesUnmeasuredTokensNull(t *testing.T) {
	// Synthetic: an images row, which carries no token counts.
	two := int64(2)
	args := usageEntryArgs(usageRow{usageType: "images", startTime: 1730419200, endTime: 1730505600, requests: &two, images: &two})
	assert.Nil(t, args["inputTokens"].Value)
	assert.Nil(t, args["cachedInputTokens"].Value)
	assert.Nil(t, args["outputTokens"].Value)
	assert.Nil(t, args["batch"].Value)
	assert.Nil(t, args["serviceTier"].Value)
	assert.Nil(t, args["apiSource"].Value)
	assert.Nil(t, args["usageBytes"].Value)
	assert.Equal(t, int64(2), args["requests"].Value)
	assert.Equal(t, int64(2), args["images"].Value)

	// Synthetic: a vector_stores row is not billed per model request.
	args = usageEntryArgs(usageRow{usageType: "vector_stores"})
	assert.Nil(t, args["requests"].Value)

	// Synthetic: zero output tokens on a completions row is a measurement.
	zero := int64(0)
	args = usageEntryArgs(usageRow{usageType: "completions", outputTokens: &zero})
	assert.Equal(t, int64(0), args["outputTokens"].Value)
}

func TestWalkReportFollowsTheCursor(t *testing.T) {
	// Synthetic: two pages joined by a cursor.
	var cursors []string
	rows, err := walkReport(func(cursor string) ([]int, bool, string, error) {
		cursors = append(cursors, cursor)
		if cursor == "" {
			return []int{1, 2}, true, "page_2", nil
		}
		return []int{3}, false, "", nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2, 3}, rows)
	assert.Equal(t, []string{"", "page_2"}, cursors)
}

func TestWalkReportStopsOnARepeatedCursor(t *testing.T) {
	// Synthetic: an endpoint that keeps returning the same cursor.
	calls := 0
	rows, err := walkReport(func(cursor string) ([]int, bool, string, error) {
		calls++
		if calls > 10 {
			t.Fatal("walk did not stop on a repeated cursor")
		}
		return []int{calls}, true, "page_stuck", nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2}, rows)
}

func TestWalkReportReturnsTheFetchError(t *testing.T) {
	_, err := walkReport(func(cursor string) ([]int, bool, string, error) {
		return nil, false, "", errors.New("boom")
	})
	assert.EqualError(t, err, "boom")
}

func TestCostPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/organization/costs", r.URL.Path)
		q := r.URL.Query()
		// user_id is not asked for: combined with project_id it is refused
		// with HTTP 400 for some organizations and time ranges
		assert.ElementsMatch(t, []string{"project_id", "line_item", "api_key_id", "api_source"}, q["group_by[]"])
		assert.Equal(t, "1d", q.Get("bucket_width"))
		w.Header().Set("Content-Type", "application/json")
		// Synthetic: the first result follows the costs response example in
		// the OpenAI Admin API reference, grouped by project and line item;
		// the second has no quantity.
		_, _ = w.Write([]byte(`{
			"object": "page",
			"data": [{
				"object": "bucket",
				"start_time": 1730419200,
				"end_time": 1730505600,
				"results": [{
					"object": "organization.costs.result",
					"amount": {"value": 0.06, "currency": "usd"},
					"line_item": "gpt-4o, input_tokens",
					"project_id": "proj_abc",
					"api_key_id": "key_abc",
					"api_source": "agents_api",
					"quantity": 24000,
					"quantity_unit": "tokens",
					"model": "gpt-4o-2024-08-06",
					"token_type": "input"
				}, {
					"object": "organization.costs.result",
					"amount": {"value": 1.5, "currency": "usd"},
					"line_item": "file search storage",
					"project_id": null,
					"quantity": null,
					"quantity_unit": null
				}]
			}],
			"has_more": false,
			"next_page": null
		}`))
	}))
	defer srv.Close()

	client := testAdminClient(srv.URL)
	rows, err := walkReport(costPages(context.Background(), &client, 1730419200))
	require.NoError(t, err)
	require.Len(t, rows, 2)

	tokens := rows[0]
	assert.Equal(t, 0.06, tokens.amount)
	assert.Equal(t, "usd", tokens.currency)
	assert.Equal(t, "gpt-4o, input_tokens", tokens.lineItem)
	assert.Equal(t, "proj_abc", tokens.projectID)
	require.NotNil(t, tokens.quantity)
	assert.Equal(t, 24000.0, *tokens.quantity)
	require.NotNil(t, tokens.quantityUnit)
	assert.Equal(t, "tokens", *tokens.quantityUnit)
	assert.Equal(t, "key_abc", tokens.apiKeyID)
	assert.Equal(t, "agents_api", tokens.apiSource)
	assert.Equal(t, "agents_api", costEntryArgs(tokens)["apiSource"].Value)
	assert.Equal(t, "gpt-4o-2024-08-06", costEntryArgs(tokens)["model"].Value)
	assert.Equal(t, "input", costEntryArgs(tokens)["tokenType"].Value)

	storage := rows[1]
	assert.Equal(t, 1.5, storage.amount)
	assert.Empty(t, storage.projectID)
	assert.Nil(t, storage.quantity, "a null quantity stays null, not zero")
	assert.Nil(t, storage.quantityUnit)

	args := costEntryArgs(storage)
	assert.Nil(t, args["quantity"].Value)
	assert.Nil(t, args["quantityUnit"].Value)
	assert.Nil(t, args["apiSource"].Value, "an ungrouped api_source is null")
	assert.Nil(t, args["model"].Value, "a line item without a model association is null")
	assert.Nil(t, args["tokenType"].Value)
}

func TestUsageRowID(t *testing.T) {
	// Synthetic: rows of one day that differ in a single dimension.
	base := usageRow{usageType: "completions", startTime: 1730419200, projectID: "proj_abc", userID: "user-abc", apiKeyID: "key_abc", model: "gpt-4o"}
	batch, notBatch := true, false
	base.batch = &notBatch
	variants := []usageRow{base, base, base, base, base, base, base, base, base, base}
	variants[0].usageType = "embeddings"
	variants[1].startTime = 1730505600
	variants[2].projectID = "proj_def"
	variants[3].userID = ""
	variants[4].apiKeyID = "key_def"
	variants[5].model = "gpt-4o-mini"
	variants[6].batch = &batch
	variants[7].batch = nil
	variants[8].serviceTier = "flex"
	variants[9].apiSource = "agents_api"
	for i, v := range variants {
		assert.NotEqual(t, base.id(), v.id(), "variant %d", i)
	}
}

func TestCostRowID(t *testing.T) {
	// Synthetic: input and output tokens of one model in one project.
	input := costRow{startTime: 1730419200, projectID: "proj_abc", lineItem: "gpt-4o, input_tokens"}
	output := input
	output.lineItem = "gpt-4o, output_tokens"
	assert.NotEqual(t, input.id(), output.id())
	otherProject := input
	otherProject.projectID = ""
	assert.NotEqual(t, input.id(), otherProject.id())
	otherKey := input
	otherKey.apiKeyID = "key_def"
	assert.NotEqual(t, input.id(), otherKey.id())
	agents := input
	agents.apiSource = "agents_api"
	assert.NotEqual(t, input.id(), agents.id())
}

func TestUsageEntriesFor(t *testing.T) {
	entry := func(key, user string) *mqlOpenaiUsageEntry {
		return &mqlOpenaiUsageEntry{
			mqlOpenaiUsageEntryInternal: mqlOpenaiUsageEntryInternal{cacheApiKeyId: key, cacheUserId: user},
		}
	}
	// Synthetic: two rows of one key, a row of another key, and a row the
	// report attributes to no key or member.
	day1 := entry("key_abc", "user-abc")
	day2 := entry("key_abc", "user-abc")
	other := entry("key_def", "")
	unattributed := entry("", "")
	all := []any{day1, other, unattributed, day2}

	byKey := func(e *mqlOpenaiUsageEntry) string { return e.cacheApiKeyId }
	byUser := func(e *mqlOpenaiUsageEntry) string { return e.cacheUserId }

	assert.Equal(t, []any{day1, day2}, usageEntriesFor(all, "key_abc", byKey))
	assert.Equal(t, []any{day1, day2}, usageEntriesFor(all, "user-abc", byUser))

	dormant := usageEntriesFor(all, "key_unused", byKey)
	assert.NotNil(t, dormant, "a key without usage reads as an empty list, not null")
	assert.Empty(t, dormant)

	assert.Empty(t, usageEntriesFor(all, "", byKey), "an empty id never claims unattributed rows")
}

func TestClassifyReportError(t *testing.T) {
	assert.ErrorIs(t, classifyReportError(&openai.Error{StatusCode: http.StatusForbidden}, "usage report"), llx.ErrForbidden)
	assert.ErrorIs(t, classifyReportError(&openai.Error{StatusCode: http.StatusUnauthorized}, "usage report"), llx.ErrUnauthenticated)

	// A transport failure and a server error say nothing about access.
	for _, err := range []error{
		fmt.Errorf("dial tcp: connection refused"),
		&openai.Error{StatusCode: http.StatusInternalServerError},
	} {
		got := classifyReportError(err, "usage report")
		assert.NotErrorIs(t, got, llx.ErrForbidden)
		assert.NotErrorIs(t, got, llx.ErrUnauthenticated)
	}
}
