// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/packages/param"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// usageReportDays is how many whole UTC days before today the usage and cost
// reports cover. Today's partial day is always included on top.
const usageReportDays = 7

// usageBucketLimit asks for enough daily buckets to cover the window in one
// page: seven whole days plus today.
const usageBucketLimit = usageReportDays + 1

// usageGroupBy splits each usage report by who used the API and from where.
// Every token, image and audio usage type accepts these four dimensions, and
// the API leaves a dimension null in every row unless the request groups by it.
var usageGroupBy = []string{"project_id", "user_id", "api_key_id", "model"}

// completionsGroupBy adds the dimensions only the completions report accepts:
// whether the requests ran through the Batch API, the service tier they were
// billed at, and whether the Agents API made them.
var completionsGroupBy = []string{"project_id", "user_id", "api_key_id", "model", "batch", "service_tier", "api_source"}

// projectOnlyGroupBy is all the vector store and code interpreter session
// reports accept. Any other dimension is rejected with HTTP 400.
var projectOnlyGroupBy = []string{"project_id"}

// fileSearchGroupBy is what the file search calls report accepts, less
// vector_store_id. File search calls carry no model.
var fileSearchGroupBy = []string{"project_id", "user_id", "api_key_id"}

// webSearchGroupBy is what the web search calls report accepts, less
// context_level.
var webSearchGroupBy = []string{"project_id", "user_id", "api_key_id", "model", "api_source"}

// costGroupBy splits the cost report by project, line item, API key and
// whether the Agents API incurred the cost. user_id is left out: combining it
// with project_id is refused with HTTP 400 for some organizations and time
// ranges, which would take the whole report down.
var costGroupBy = []string{"project_id", "line_item", "api_key_id", "api_source"}

// usageWindowStart returns the Unix time of midnight UTC usageReportDays days
// before now, the start of the usage and cost report window.
func usageWindowStart(now time.Time) int64 {
	y, m, d := now.UTC().AddDate(0, 0, -usageReportDays).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix()
}

// usageRow is one row of a usage report, whatever usage type it came from.
// A measurement the usage type does not report is nil, so it reads as null
// instead of as a zero the report never measured.
type usageRow struct {
	usageType             string
	startTime             int64
	endTime               int64
	projectID             string
	userID                string
	apiKeyID              string
	model                 string
	apiSource             string
	serviceTier           string
	batch                 *bool
	requests              *int64
	toolCalls             *int64
	inputTokens           *int64
	cachedInputTokens     *int64
	cacheWriteInputTokens *int64
	inputAudioTokens      *int64
	outputTokens          *int64
	outputAudioTokens     *int64
	images                *int64
	characters            *int64
	seconds               *int64
	usageBytes            *int64
	sessions              *int64
}

// id keys a usage row. The report is grouped by every dimension below, so
// together they identify a row. A null dimension reads as the empty string,
// which no real identifier equals.
func (u usageRow) id() string {
	batch := ""
	if u.batch != nil {
		batch = strconv.FormatBool(*u.batch)
	}
	return fmt.Sprintf("usage/%s/%d/%s/%s/%s/%s/%s/%s/%s",
		u.usageType, u.startTime, u.projectID, u.userID, u.apiKeyID, u.model, batch, u.serviceTier, u.apiSource)
}

// reportPage fetches one page of a usage or cost report. An empty cursor asks
// for the first page.
type reportPage[T any] func(cursor string) (rows []T, hasMore bool, next string, err error)

// walkReport collects every page of a usage or cost report. It stops when the
// API says there is no more, and also when a cursor repeats, since an
// endpoint that keeps handing back the same cursor would otherwise be asked
// for the same page forever.
func walkReport[T any](fetch reportPage[T]) ([]T, error) {
	var all []T
	seen := map[string]struct{}{}
	cursor := ""
	for {
		rows, hasMore, next, err := fetch(cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if !hasMore || next == "" {
			return all, nil
		}
		if _, repeated := seen[next]; repeated {
			return all, nil
		}
		seen[next] = struct{}{}
		cursor = next
	}
}

// usagePageJSON is one page of any usage report as the API sends it. The SDK
// decodes each usage type into its own response type and turns a null count
// into 0, which cannot be told apart from a measured zero, so the page is read
// once more from the JSON the SDK received: a count the usage type does not
// report is absent there and stays nil.
type usagePageJSON struct {
	Data []struct {
		StartTime int64             `json:"start_time"`
		EndTime   int64             `json:"end_time"`
		Results   []usageResultJSON `json:"results"`
	} `json:"data"`
	HasMore  bool   `json:"has_more"`
	NextPage string `json:"next_page"`
}

// usageResultJSON is one result of any usage report. The grouped dimensions
// are null unless the request groups by them, and decode to "" then.
type usageResultJSON struct {
	ProjectID             string `json:"project_id"`
	UserID                string `json:"user_id"`
	APIKeyID              string `json:"api_key_id"`
	Model                 string `json:"model"`
	APISource             string `json:"api_source"`
	ServiceTier           string `json:"service_tier"`
	Batch                 *bool  `json:"batch"`
	NumModelRequests      *int64 `json:"num_model_requests"`
	NumRequests           *int64 `json:"num_requests"`
	InputTokens           *int64 `json:"input_tokens"`
	InputCachedTokens     *int64 `json:"input_cached_tokens"`
	InputCacheWriteTokens *int64 `json:"input_cache_write_tokens"`
	InputAudioTokens      *int64 `json:"input_audio_tokens"`
	OutputTokens          *int64 `json:"output_tokens"`
	OutputAudioTokens     *int64 `json:"output_audio_tokens"`
	Images                *int64 `json:"images"`
	Characters            *int64 `json:"characters"`
	Seconds               *int64 `json:"seconds"`
	UsageBytes            *int64 `json:"usage_bytes"`
	NumSessions           *int64 `json:"num_sessions"`
}

// decodeUsagePage maps one page of a usage report onto usage rows.
func decodeUsagePage(usageType, raw string) ([]usageRow, bool, string, error) {
	var page usagePageJSON
	if err := json.Unmarshal([]byte(raw), &page); err != nil {
		return nil, false, "", fmt.Errorf("failed to decode the %s usage report: %w", usageType, err)
	}
	var rows []usageRow
	for _, b := range page.Data {
		for _, r := range b.Results {
			rows = append(rows, usageRow{
				usageType: usageType, startTime: b.StartTime, endTime: b.EndTime,
				projectID: r.ProjectID, userID: r.UserID, apiKeyID: r.APIKeyID, model: r.Model,
				apiSource: r.APISource, serviceTier: r.ServiceTier, batch: r.Batch,
				requests:              r.NumModelRequests,
				toolCalls:             r.NumRequests,
				inputTokens:           r.InputTokens,
				cachedInputTokens:     r.InputCachedTokens,
				cacheWriteInputTokens: r.InputCacheWriteTokens,
				inputAudioTokens:      r.InputAudioTokens,
				outputTokens:          r.OutputTokens,
				outputAudioTokens:     r.OutputAudioTokens,
				images:                r.Images,
				characters:            r.Characters,
				seconds:               r.Seconds,
				usageBytes:            r.UsageBytes,
				sessions:              r.NumSessions,
			})
		}
	}
	return rows, page.HasMore, page.NextPage, nil
}

// rawJSONer is any SDK response that keeps the JSON it was decoded from.
type rawJSONer interface{ RawJSON() string }

// usagePages wraps one usage endpoint as a page fetcher. call makes the SDK
// request for the given cursor.
func usagePages[R rawJSONer](usageType string, call func(page param.Opt[string]) (R, error)) reportPage[usageRow] {
	return func(cursor string) ([]usageRow, bool, string, error) {
		page := param.Opt[string]{}
		if cursor != "" {
			page = openai.String(cursor)
		}
		resp, err := call(page)
		if err != nil {
			return nil, false, "", err
		}
		return decodeUsagePage(usageType, resp.RawJSON())
	}
}

// usageEndpoints returns one page fetcher per usage type the usage report
// covers. Each usage type is its own endpoint, with its own parameter type
// and its own set of dimensions it can be grouped by.
func usageEndpoints(ctx context.Context, client *openai.Client, start int64) []reportPage[usageRow] {
	usage := client.Admin.Organization.Usage
	limit := openai.Int(usageBucketLimit)
	return []reportPage[usageRow]{
		usagePages("completions", func(page param.Opt[string]) (*openai.AdminOrganizationUsageCompletionsResponse, error) {
			return usage.Completions(ctx, openai.AdminOrganizationUsageCompletionsParams{
				StartTime: start, Limit: limit, GroupBy: completionsGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageCompletionsParamsBucketWidth1d,
			})
		}),
		usagePages("embeddings", func(page param.Opt[string]) (*openai.AdminOrganizationUsageEmbeddingsResponse, error) {
			return usage.Embeddings(ctx, openai.AdminOrganizationUsageEmbeddingsParams{
				StartTime: start, Limit: limit, GroupBy: usageGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageEmbeddingsParamsBucketWidth1d,
			})
		}),
		usagePages("moderations", func(page param.Opt[string]) (*openai.AdminOrganizationUsageModerationsResponse, error) {
			return usage.Moderations(ctx, openai.AdminOrganizationUsageModerationsParams{
				StartTime: start, Limit: limit, GroupBy: usageGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageModerationsParamsBucketWidth1d,
			})
		}),
		usagePages("images", func(page param.Opt[string]) (*openai.AdminOrganizationUsageImagesResponse, error) {
			return usage.Images(ctx, openai.AdminOrganizationUsageImagesParams{
				StartTime: start, Limit: limit, GroupBy: usageGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageImagesParamsBucketWidth1d,
			})
		}),
		usagePages("audio_speeches", func(page param.Opt[string]) (*openai.AdminOrganizationUsageAudioSpeechesResponse, error) {
			return usage.AudioSpeeches(ctx, openai.AdminOrganizationUsageAudioSpeechesParams{
				StartTime: start, Limit: limit, GroupBy: usageGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageAudioSpeechesParamsBucketWidth1d,
			})
		}),
		usagePages("audio_transcriptions", func(page param.Opt[string]) (*openai.AdminOrganizationUsageAudioTranscriptionsResponse, error) {
			return usage.AudioTranscriptions(ctx, openai.AdminOrganizationUsageAudioTranscriptionsParams{
				StartTime: start, Limit: limit, GroupBy: usageGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageAudioTranscriptionsParamsBucketWidth1d,
			})
		}),
		usagePages("vector_stores", func(page param.Opt[string]) (*openai.AdminOrganizationUsageVectorStoresResponse, error) {
			return usage.VectorStores(ctx, openai.AdminOrganizationUsageVectorStoresParams{
				StartTime: start, Limit: limit, GroupBy: projectOnlyGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageVectorStoresParamsBucketWidth1d,
			})
		}),
		usagePages("code_interpreter_sessions", func(page param.Opt[string]) (*openai.AdminOrganizationUsageCodeInterpreterSessionsResponse, error) {
			return usage.CodeInterpreterSessions(ctx, openai.AdminOrganizationUsageCodeInterpreterSessionsParams{
				StartTime: start, Limit: limit, GroupBy: projectOnlyGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageCodeInterpreterSessionsParamsBucketWidth1d,
			})
		}),
		usagePages("file_search_calls", func(page param.Opt[string]) (*openai.AdminOrganizationUsageFileSearchCallsResponse, error) {
			return usage.FileSearchCalls(ctx, openai.AdminOrganizationUsageFileSearchCallsParams{
				StartTime: start, Limit: limit, GroupBy: fileSearchGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageFileSearchCallsParamsBucketWidth1d,
			})
		}),
		usagePages("web_search_calls", func(page param.Opt[string]) (*openai.AdminOrganizationUsageWebSearchCallsResponse, error) {
			return usage.WebSearchCalls(ctx, openai.AdminOrganizationUsageWebSearchCallsParams{
				StartTime: start, Limit: limit, GroupBy: webSearchGroupBy, Page: page,
				BucketWidth: openai.AdminOrganizationUsageWebSearchCallsParamsBucketWidth1d,
			})
		}),
	}
}

// fetchUsageRows reads every usage type the usage report covers.
func fetchUsageRows(ctx context.Context, client *openai.Client, start int64) ([]usageRow, error) {
	var all []usageRow
	for _, fetch := range usageEndpoints(ctx, client, start) {
		rows, err := walkReport(fetch)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
	}
	return all, nil
}

// costRow is one row of the cost report.
type costRow struct {
	startTime    int64
	endTime      int64
	projectID    string
	lineItem     string
	apiKeyID     string
	apiSource    string
	amount       float64
	currency     string
	quantity     *float64
	quantityUnit *string
}

// id keys a cost row. The report is grouped by project, line item, API key
// and API source, so together they identify a row within a bucket.
func (c costRow) id() string {
	return fmt.Sprintf("cost/%d/%s/%s/%s/%s", c.startTime, c.projectID, c.lineItem, c.apiKeyID, c.apiSource)
}

func costPages(ctx context.Context, client *openai.Client, start int64) reportPage[costRow] {
	return func(cursor string) ([]costRow, bool, string, error) {
		params := openai.AdminOrganizationUsageCostsParams{
			StartTime: start, Limit: openai.Int(usageBucketLimit), GroupBy: costGroupBy,
			BucketWidth: openai.AdminOrganizationUsageCostsParamsBucketWidth1d,
		}
		if cursor != "" {
			params.Page = openai.String(cursor)
		}
		resp, err := client.Admin.Organization.Usage.Costs(ctx, params)
		if err != nil {
			return nil, false, "", err
		}
		var rows []costRow
		for _, b := range resp.Data {
			for _, r := range b.Results {
				row := costRow{
					startTime: b.StartTime, endTime: b.EndTime,
					projectID: r.ProjectID, lineItem: r.LineItem,
					apiKeyID: r.APIKeyID, apiSource: r.APISource,
					amount: r.Amount.Value, currency: r.Amount.Currency,
					quantityUnit: emptyToNil(string(r.QuantityUnit)),
				}
				if r.JSON.Quantity.Valid() {
					q := r.Quantity
					row.quantity = &q
				}
				rows = append(rows, row)
			}
		}
		return rows, resp.HasMore, resp.NextPage, nil
	}
}

// classifyReportError turns a refusal of an admin read (the usage or cost
// report, the external key list) into a classified error. Anything else is
// returned with context and no kind.
func classifyReportError(err error, report string) error {
	wrapped := fmt.Errorf("failed to read the %s: %w", report, err)
	if apiErr, ok := errors.AsType[*openai.Error](err); ok {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			return llx.Unauthenticated(wrapped)
		case http.StatusForbidden:
			return llx.Forbidden(wrapped)
		}
	}
	return wrapped
}

// openai.usageEntry

type mqlOpenaiUsageEntryInternal struct {
	cacheProjectId string
	cacheUserId    string
	cacheApiKeyId  string
}

func (r *mqlOpenai) usageReport() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.usageReport")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	rows, err := fetchUsageRows(context.Background(), client, usageWindowStart(time.Now()))
	if err != nil {
		return nil, classifyReportError(err, "usage report")
	}

	res := make([]any, 0, len(rows))
	for _, row := range rows {
		mqlEntry, err := CreateResource(r.MqlRuntime, "openai.usageEntry", usageEntryArgs(row))
		if err != nil {
			return nil, err
		}
		entry := mqlEntry.(*mqlOpenaiUsageEntry)
		entry.cacheProjectId = row.projectID
		entry.cacheUserId = row.userID
		entry.cacheApiKeyId = row.apiKeyID
		res = append(res, mqlEntry)
	}
	return res, nil
}

// usageEntryArgs maps a usage row onto resource arguments. A token count the
// usage type does not measure reads as null rather than as zero, which would
// claim a measurement the report never made.
func usageEntryArgs(row usageRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData(row.id()),
		"startingAt":            llx.TimeDataPtr(unixToNullableTime(row.startTime)),
		"endingAt":              llx.TimeDataPtr(unixToNullableTime(row.endTime)),
		"usageType":             llx.StringData(row.usageType),
		"model":                 llx.StringData(row.model),
		"apiSource":             llx.StringDataPtr(emptyToNil(row.apiSource)),
		"batch":                 llx.BoolDataPtr(row.batch),
		"serviceTier":           llx.StringDataPtr(emptyToNil(row.serviceTier)),
		"requests":              llx.IntDataPtr(row.requests),
		"toolCalls":             llx.IntDataPtr(row.toolCalls),
		"inputTokens":           llx.IntDataPtr(row.inputTokens),
		"cachedInputTokens":     llx.IntDataPtr(row.cachedInputTokens),
		"cacheWriteInputTokens": llx.IntDataPtr(row.cacheWriteInputTokens),
		"inputAudioTokens":      llx.IntDataPtr(row.inputAudioTokens),
		"outputTokens":          llx.IntDataPtr(row.outputTokens),
		"outputAudioTokens":     llx.IntDataPtr(row.outputAudioTokens),
		"images":                llx.IntDataPtr(row.images),
		"characters":            llx.IntDataPtr(row.characters),
		"seconds":               llx.IntDataPtr(row.seconds),
		"usageBytes":            llx.IntDataPtr(row.usageBytes),
		"sessions":              llx.IntDataPtr(row.sessions),
	}
}

func (r *mqlOpenaiUsageEntry) project() (*mqlOpenaiProject, error) {
	if r.cacheProjectId == "" {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	project, err := resolveProject(r.MqlRuntime, r.cacheProjectId)
	if err != nil {
		return nil, err
	}
	if project == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return project, nil
}

func (r *mqlOpenaiUsageEntry) user() (*mqlOpenaiOrganizationUser, error) {
	if r.cacheUserId == "" {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	user, err := findOrganizationUser(r.MqlRuntime, r.cacheUserId)
	if err != nil {
		return nil, err
	}
	if user == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return user, nil
}

// apiKey resolves the key through its project's cached key list, so every
// row of a project shares one key listing.
func (r *mqlOpenaiUsageEntry) apiKey() (*mqlOpenaiProjectApiKey, error) {
	k, err := resolveProjectApiKey(r.MqlRuntime, r.cacheProjectId, r.cacheApiKeyId)
	if err != nil {
		return nil, err
	}
	if k == nil {
		r.ApiKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return k, nil
}

// resolveProjectApiKey finds a project API key in its project's cached key
// list. A key is only listed under its project, so a row that names no
// project cannot resolve its key, and a key since deleted is not listed: both
// are (nil, nil) for the caller to null.
func resolveProjectApiKey(runtime *plugin.Runtime, projectID, keyID string) (*mqlOpenaiProjectApiKey, error) {
	if keyID == "" || projectID == "" {
		return nil, nil
	}
	project, err := resolveProject(runtime, projectID)
	if err != nil {
		return nil, err
	}
	if project == nil {
		return nil, nil
	}
	keys := project.GetApiKeys()
	if keys.Error != nil {
		return nil, keys.Error
	}
	for i := range keys.Data {
		if k, ok := keys.Data[i].(*mqlOpenaiProjectApiKey); ok && k.Id.Data == keyID {
			return k, nil
		}
	}
	return nil, nil
}

// organizationUsageFor returns the organization's usage report entries whose
// caller, as picked by callerID, is id. It reads the organization's cached
// report, so every key and member shares one report fetch.
func organizationUsageFor(runtime *plugin.Runtime, id string, callerID func(*mqlOpenaiUsageEntry) string) ([]any, error) {
	obj, err := CreateResource(runtime, "openai", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	report := obj.(*mqlOpenai).GetUsageReport()
	if report.Error != nil {
		return nil, report.Error
	}
	return usageEntriesFor(report.Data, id, callerID), nil
}

// usageEntriesFor filters usage report entries down to those whose caller, as
// picked by callerID, is id. An empty id matches nothing, so usage the report
// attributes to no key or member is never attributed to one.
func usageEntriesFor(entries []any, id string, callerID func(*mqlOpenaiUsageEntry) string) []any {
	res := []any{}
	if id == "" {
		return res
	}
	for _, e := range entries {
		if entry, ok := e.(*mqlOpenaiUsageEntry); ok && callerID(entry) == id {
			res = append(res, entry)
		}
	}
	return res
}

func (r *mqlOpenaiProjectApiKey) usageReport() ([]any, error) {
	return organizationUsageFor(r.MqlRuntime, r.Id.Data,
		func(e *mqlOpenaiUsageEntry) string { return e.cacheApiKeyId })
}

func (r *mqlOpenaiOrganizationUser) usageReport() ([]any, error) {
	return organizationUsageFor(r.MqlRuntime, r.Id.Data,
		func(e *mqlOpenaiUsageEntry) string { return e.cacheUserId })
}

// openai.costEntry

type mqlOpenaiCostEntryInternal struct {
	cacheProjectId string
	cacheApiKeyId  string
}

func (r *mqlOpenai) costReport() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := adminPlaneClient(conn, "openai.costReport")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	rows, err := walkReport(costPages(context.Background(), client, usageWindowStart(time.Now())))
	if err != nil {
		return nil, classifyReportError(err, "cost report")
	}

	res := make([]any, 0, len(rows))
	for _, row := range rows {
		mqlEntry, err := CreateResource(r.MqlRuntime, "openai.costEntry", costEntryArgs(row))
		if err != nil {
			return nil, err
		}
		entry := mqlEntry.(*mqlOpenaiCostEntry)
		entry.cacheProjectId = row.projectID
		entry.cacheApiKeyId = row.apiKeyID
		res = append(res, mqlEntry)
	}
	return res, nil
}

func costEntryArgs(row costRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData(row.id()),
		"startingAt":   llx.TimeDataPtr(unixToNullableTime(row.startTime)),
		"endingAt":     llx.TimeDataPtr(unixToNullableTime(row.endTime)),
		"amount":       llx.FloatData(row.amount),
		"currency":     llx.StringData(row.currency),
		"lineItem":     llx.StringData(row.lineItem),
		"quantity":     llx.FloatDataPtr(row.quantity),
		"quantityUnit": llx.StringDataPtr(row.quantityUnit),
		"apiSource":    llx.StringDataPtr(emptyToNil(row.apiSource)),
	}
}

func (r *mqlOpenaiCostEntry) project() (*mqlOpenaiProject, error) {
	if r.cacheProjectId == "" {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	project, err := resolveProject(r.MqlRuntime, r.cacheProjectId)
	if err != nil {
		return nil, err
	}
	if project == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return project, nil
}

// apiKey resolves the key the cost was incurred with through its project's
// cached key list.
func (r *mqlOpenaiCostEntry) apiKey() (*mqlOpenaiProjectApiKey, error) {
	k, err := resolveProjectApiKey(r.MqlRuntime, r.cacheProjectId, r.cacheApiKeyId)
	if err != nil {
		return nil, err
	}
	if k == nil {
		r.ApiKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return k, nil
}
