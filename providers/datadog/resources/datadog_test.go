// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV1"
)

func TestEpochMillisToTimePtr(t *testing.T) {
	// 1_700_000_000_000 ms == 2023-11-14T22:13:20Z. Parsing this value as
	// seconds (the bug this helper fixes) would land in the year ~55871.
	ms := int64(1_700_000_000_000)
	got := epochMillisToTimePtr(ms)
	if got == nil {
		t.Fatal("expected non-nil time for a non-zero millisecond timestamp")
	}
	if y := got.UTC().Year(); y != 2023 {
		t.Fatalf("expected year 2023, got %d (millisecond value likely parsed as seconds)", y)
	}
	if !got.Equal(time.UnixMilli(ms)) {
		t.Fatalf("expected %v, got %v", time.UnixMilli(ms), *got)
	}
}

func TestEpochMillisToTimePtr_Zero(t *testing.T) {
	if got := epochMillisToTimePtr(0); got != nil {
		t.Fatalf("expected nil for a zero (unset) timestamp, got %v", *got)
	}
}

func TestEpochSecondsToTimePtr(t *testing.T) {
	// 1_700_000_000 s == 2023-11-14T22:13:20Z.
	sec := int64(1_700_000_000)
	got := epochSecondsToTimePtr(sec)
	if got == nil {
		t.Fatal("expected non-nil time for a non-zero seconds timestamp")
	}
	if y := got.UTC().Year(); y != 2023 {
		t.Fatalf("expected year 2023, got %d", y)
	}
	if !got.Equal(time.Unix(sec, 0)) {
		t.Fatalf("expected %v, got %v", time.Unix(sec, 0), *got)
	}
}

func TestEpochSecondsToTimePtr_Zero(t *testing.T) {
	if got := epochSecondsToTimePtr(0); got != nil {
		t.Fatalf("expected nil for a zero (unset) timestamp, got %v", *got)
	}
}

// TestEpochUnitsDiverge documents why the seconds vs milliseconds distinction
// matters: the same numeric value interpreted as seconds vs milliseconds yields
// timestamps thousands of years apart.
func TestEpochUnitsDiverge(t *testing.T) {
	v := int64(1_700_000_000_000)
	asMillis := epochMillisToTimePtr(v)
	asSeconds := epochSecondsToTimePtr(v)
	if asMillis.UTC().Year() == asSeconds.UTC().Year() {
		t.Fatal("expected millisecond and second interpretations to differ")
	}
	if asSeconds.UTC().Year() < 50000 {
		t.Fatalf("expected the seconds interpretation of a millisecond value to be far in the future, got year %d", asSeconds.UTC().Year())
	}
}

func TestTimePtr(t *testing.T) {
	if got := timePtr(time.Time{}); got != nil {
		t.Fatalf("expected nil for the zero time, got %v", *got)
	}
	now := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	got := timePtr(now)
	if got == nil || !got.Equal(now) {
		t.Fatalf("expected %v, got %v", now, got)
	}
}

func TestParseTime(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantNil bool
	}{
		{"empty", "", true},
		{"invalid", "not-a-timestamp", true},
		{"valid RFC3339", "2024-01-02T03:04:05Z", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseTime(tc.input)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil, got %v", *got)
				}
				return
			}
			if got == nil {
				t.Fatal("expected non-nil time")
			}
			want, _ := time.Parse(time.RFC3339, tc.input)
			if !got.Equal(want) {
				t.Fatalf("expected %v, got %v", want, *got)
			}
		})
	}
}

func TestToAnyStrings(t *testing.T) {
	got := toAnyStrings([]string{"a", "b", "c"})
	if len(got) != 3 {
		t.Fatalf("expected len 3, got %d", len(got))
	}
	for i, want := range []string{"a", "b", "c"} {
		if got[i].(string) != want {
			t.Fatalf("index %d: expected %q, got %v", i, want, got[i])
		}
	}

	// A nil slice must produce a non-nil, empty result so it serializes as an
	// empty array rather than null.
	empty := toAnyStrings(nil)
	if empty == nil {
		t.Fatal("expected non-nil slice for nil input")
	}
	if len(empty) != 0 {
		t.Fatalf("expected empty slice, got len %d", len(empty))
	}
}

func TestIsForbidden(t *testing.T) {
	if isForbidden(nil) {
		t.Fatal("expected false for a nil response")
	}
	if isForbidden(&http.Response{StatusCode: http.StatusOK}) {
		t.Fatal("expected false for a 200 response")
	}
	if !isForbidden(&http.Response{StatusCode: http.StatusForbidden}) {
		t.Fatal("expected true for a 403 response")
	}
}

// --- Synthetics Tests ---

// syntheticsTestPage renders n API tests whose public IDs start at offset.
func syntheticsTestPage(offset, n int) string {
	records := make([]string, 0, n)
	for i := range n {
		records = append(records, fmt.Sprintf(`{"public_id":"abc-%03d","name":"t%d","type":"api","subtype":"http"}`, offset+i, offset+i))
	}
	return fmt.Sprintf(`{"tests":[%s]}`, strings.Join(records, ","))
}

func TestListSyntheticsTestsPaginates(t *testing.T) {
	// Synthetic: an organization with more tests than one page. A single
	// unpaged call returned only the first page.
	size := int(syntheticsTestPageSize)
	total := 2*size + 13
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("page_size"); got != strconv.Itoa(size) {
			t.Errorf("expected page_size=%d, got %q", size, got)
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page_number"))
		start := page * size
		n := max(min(total-start, size), 0)
		fmt.Fprint(w, syntheticsTestPage(start, n))
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	tests, _, err := listSyntheticsTests(ctx, datadogV1.NewSyntheticsApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(tests) != total {
		t.Fatalf("expected %d tests, got %d", total, len(tests))
	}
}

func TestListSyntheticsTestsStopsWhenPageIsIgnored(t *testing.T) {
	// Synthetic: the endpoint ignores page_number and repeats the first page.
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		fmt.Fprint(w, syntheticsTestPage(0, int(syntheticsTestPageSize)))
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	tests, _, err := listSyntheticsTests(ctx, datadogV1.NewSyntheticsApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(tests) != int(syntheticsTestPageSize) || requests != 2 {
		t.Fatalf("expected one page without repeats after 2 requests, got %d tests in %d requests", len(tests), requests)
	}
}

func TestListSyntheticsTestsReturnsForbiddenResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"errors":["Forbidden"]}`)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	_, httpResp, err := listSyntheticsTests(ctx, datadogV1.NewSyntheticsApi(client))
	if err == nil || !isForbidden(httpResp) {
		t.Fatalf("expected an error with the 403 response, got err=%v resp=%v", err, httpResp)
	}
}

func decodeSyntheticsTest(t *testing.T, payload string) datadogV1.SyntheticsTestDetailsWithoutSteps {
	t.Helper()
	var st datadogV1.SyntheticsTestDetailsWithoutSteps
	if err := json.Unmarshal([]byte(payload), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSyntheticsTestConfig(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    map[string]any
	}{
		{
			// Synthetic: request shape of an HTTP API test from the Datadog API reference.
			name:    "http",
			payload: `{"public_id":"aaa-aaa-aaa","type":"api","subtype":"http","config":{"request":{"method":"GET","url":"https://example.com/health"}}}`,
			want:    map[string]any{"method": "GET", "url": "https://example.com/health"},
		},
		{
			// Synthetic: an SSL test targets host and port and sets no method or url.
			name:    "ssl",
			payload: `{"public_id":"bbb-bbb-bbb","type":"api","subtype":"ssl","config":{"request":{"host":"example.com","port":443}}}`,
			want:    map[string]any{"host": "example.com", "port": float64(443)},
		},
		{
			// Synthetic: a TCP test whose port is a template variable.
			name:    "tcp variable port",
			payload: `{"public_id":"ccc-ccc-ccc","type":"api","subtype":"tcp","config":{"request":{"host":"db.internal","port":"{{ DB_PORT }}"}}}`,
			want:    map[string]any{"host": "db.internal", "port": "{{ DB_PORT }}"},
		},
		{
			// Synthetic: a browser or multistep test without a request.
			name:    "no request",
			payload: `{"public_id":"ddd-ddd-ddd","type":"browser","config":{"assertions":[]}}`,
			want:    map[string]any{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := syntheticsTestConfig(decodeSyntheticsTest(t, tc.payload))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected %#v, got %#v", tc.want, got)
			}
		})
	}
}
