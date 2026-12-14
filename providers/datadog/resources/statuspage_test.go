// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func statusPageRecord(i int) string {
	return fmt.Sprintf(`{"id":"00000000-0000-0000-0000-%012d","type":"status_pages","attributes":{"name":"p%d"}}`, i+1, i)
}

func TestListStatusPagesFollowsNextOffset(t *testing.T) {
	total := int(statusPagePageSize) + 5
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("page[offset]"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("page[limit]"))
		n := max(min(total-offset, limit), 0)
		records := make([]string, 0, n)
		for i := range n {
			records = append(records, statusPageRecord(offset+i))
		}
		next := "null"
		if offset+n < total {
			next = strconv.Itoa(offset + n)
		}
		fmt.Fprintf(w, `{"data":[%s],"meta":{"page":{"next_offset":%s}}}`, strings.Join(records, ","), next)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	pages, _, err := listStatusPages(ctx, datadogV2.NewStatusPagesApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != total {
		t.Fatalf("expected %d status pages, got %d", total, len(pages))
	}
}

func TestListStatusPagesStopsWhenOffsetIsIgnored(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		records := make([]string, 0, statusPagePageSize)
		for i := range int(statusPagePageSize) {
			records = append(records, statusPageRecord(i))
		}
		fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(records, ","))
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	pages, _, err := listStatusPages(ctx, datadogV2.NewStatusPagesApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != int(statusPagePageSize) || calls != 2 {
		t.Fatalf("expected %d pages over 2 calls, got %d over %d", statusPagePageSize, len(pages), calls)
	}
}

func TestStatusPageArgs(t *testing.T) {
	// Synthetic: a private page with a custom domain switched off, field names
	// from the SDK's StatusPageData; no target showed this.
	p := decodeAs[datadogV2.StatusPageData](t, `{
		"id": "11111111-1111-1111-1111-111111111111", "type": "status_pages",
		"attributes": {"name": "Internal", "type": "private", "enabled": true, "page_url": "https://x.statuspage.datadoghq.com",
			"custom_domain": null, "custom_domain_enabled": false, "subscriptions_enabled": true, "rss_feed_enabled": false},
		"relationships": {
			"created_by_user": {"data": {"id": "user-1", "type": "users"}},
			"last_modified_by_user": {"data": {"id": "user-2", "type": "users"}}
		}
	}`)
	args := statusPageArgs(p)
	if got := args["id"].Value; got != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("unexpected id %v", got)
	}
	if got := args["type"].Value; got != "private" {
		t.Fatalf("unexpected type %v", got)
	}
	if v := args["customDomain"].Value; v != nil {
		t.Fatalf("expected null customDomain, got %v", v)
	}
	if got := args["rssFeedEnabled"].Value; got != false {
		t.Fatalf("expected rssFeedEnabled false, got %v", got)
	}
	if v := args["slackSubscriptionsEnabled"].Value; v != nil {
		t.Fatalf("expected null slackSubscriptionsEnabled, got %v", v)
	}

	creator, modifier := statusPageUserRefs(p)
	if creator != "user-1" || modifier != "user-2" {
		t.Fatalf("unexpected user refs %q %q", creator, modifier)
	}
}

func TestStatusPageEmailAccessPolicyArgs(t *testing.T) {
	// Synthetic: a domain-wide allow policy; no target showed this.
	resp := decodeAs[datadogV2.StatusPageEmailAccessPolicyArrayResponse](t, `{"data":[{
		"id": "22222222-2222-2222-2222-222222222222", "type": "email_access_policies",
		"attributes": {"created_at": "2026-01-02T03:04:05Z", "effect": "allow", "pattern": "*@example.com"},
		"relationships": {
			"created_by_user": {"data": {"id": "33333333-3333-3333-3333-333333333333", "type": "users"}},
			"status_page": {"data": {"id": "11111111-1111-1111-1111-111111111111", "type": "status_pages"}}
		}
	}]}`)
	args := statusPageEmailAccessPolicyArgs(resp.Data[0])
	if got := args["effect"].Value; got != "allow" {
		t.Fatalf("unexpected effect %v", got)
	}
	if got := args["pattern"].Value; got != "*@example.com" {
		t.Fatalf("unexpected pattern %v", got)
	}
}
