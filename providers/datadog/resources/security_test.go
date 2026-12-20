// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
)

func decodeLogsArchiveDestination(t *testing.T, payload string) datadogV2.LogsArchiveDestination {
	t.Helper()
	var d datadogV2.LogsArchiveDestination
	if err := json.Unmarshal([]byte(payload), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLogsArchiveDestination(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantType string
		want     map[string]any
	}{
		{
			// Synthetic: S3 destination with a KMS override, shape from the Datadog API reference.
			name:     "s3 sse-kms",
			payload:  `{"type":"s3","bucket":"logs-bucket","path":"/dd","integration":{"account_id":"123456789012","role_name":"DatadogArchive"},"encryption":{"type":"SSE_KMS","key":"arn:aws:kms:us-east-1:123456789012:key/abcd"}}`,
			wantType: "s3",
			want: map[string]any{
				"bucket":     "logs-bucket",
				"path":       "/dd",
				"encryption": map[string]any{"type": "SSE_KMS", "key": "arn:aws:kms:us-east-1:123456789012:key/abcd"},
			},
		},
		{
			// Synthetic: S3 destination with SSE-S3, which has no key.
			name:     "s3 sse-s3",
			payload:  `{"type":"s3","bucket":"logs-bucket","integration":{"account_id":"123456789012","role_name":"DatadogArchive"},"encryption":{"type":"SSE_S3"}}`,
			wantType: "s3",
			want: map[string]any{
				"bucket":     "logs-bucket",
				"path":       "",
				"encryption": map[string]any{"type": "SSE_S3"},
			},
		},
		{
			// Synthetic: S3 destination without an encryption override.
			name:     "s3 no encryption",
			payload:  `{"type":"s3","bucket":"logs-bucket","path":"/dd","integration":{"account_id":"123456789012","role_name":"DatadogArchive"}}`,
			wantType: "s3",
			want:     map[string]any{"bucket": "logs-bucket", "path": "/dd"},
		},
		{
			// Synthetic: Azure destination.
			name:     "azure",
			payload:  `{"type":"azure","container":"logs","storage_account":"ddlogs","path":"/dd","integration":{"client_id":"c","tenant_id":"t"}}`,
			wantType: "azure",
			want:     map[string]any{"container": "logs", "storageAccount": "ddlogs", "path": "/dd"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotType, got := logsArchiveDestination(decodeLogsArchiveDestination(t, tc.payload))
			if gotType != tc.wantType {
				t.Fatalf("expected type %q, got %q", tc.wantType, gotType)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected %#v, got %#v", tc.want, got)
			}
		})
	}
}

func TestRumApplicationArgs(t *testing.T) {
	// Synthetic: a disabled browser application, field names from the SDK's
	// RUMApplicationList; no target showed this.
	app := decodeAs[datadogV2.RUMApplicationList](t, `{
		"id": "6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f",
		"type": "rum_application",
		"attributes": {
			"application_id": "6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f",
			"name": "shop",
			"type": "browser",
			"org_id": 42,
			"created_at": 1700000000000,
			"updated_at": 1700000000000,
			"created_by_handle": "a@example.com",
			"updated_by_handle": "a@example.com",
			"disabled_at": 1710000000000,
			"disabled_by_handle": "b@example.com",
			"api_key_id": 7,
			"tags": ["team:web"],
			"apm_rum_flat_sampling_replay_enabled": true,
			"apm_rum_flat_sampling_replay_sample_rate": 12.5,
			"product_analytics_replay_sample_rate": 30,
			"error_tracking_exclusion_filter_enabled": false
		}
	}`)
	args := rumApplicationArgs(app)

	// The SDK decodes the id as a UUID; the field keeps its canonical string form.
	if got := args["id"].Value; got != "6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f" {
		t.Fatalf("unexpected id %v", got)
	}

	disabled, ok := args["disabledAt"].Value.(*time.Time)
	// 1_710_000_000_000 ms is March 2024; read as seconds it would land tens
	// of thousands of years ahead.
	if !ok || disabled == nil || disabled.UTC().Year() != 2024 {
		t.Fatalf("unexpected disabledAt %v", args["disabledAt"].Value)
	}
	if got := args["apiKeyId"].Value; got != int64(7) {
		t.Fatalf("unexpected apiKeyId %v", got)
	}
	if got := args["apmFlatSamplingReplaySampleRate"].Value; got != 12.5 {
		t.Fatalf("unexpected apmFlatSamplingReplaySampleRate %v", got)
	}
	if got := args["productAnalyticsReplaySampleRate"].Value; got != int64(30) {
		t.Fatalf("unexpected productAnalyticsReplaySampleRate %v", got)
	}
	if got := args["errorTrackingExclusionFilterEnabled"].Value; got != false {
		t.Fatalf("expected errorTrackingExclusionFilterEnabled false, got %v", got)
	}
}

func TestRumApplicationArgsAbsentValuesAreNull(t *testing.T) {
	// Synthetic: an active application reporting none of the optional fields.
	app := decodeAs[datadogV2.RUMApplicationList](t, `{"id":"9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a","type":"rum_application","attributes":{"application_id":"9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a","name":"n","type":"ios","org_id":1,"created_at":1,"updated_at":1,"created_by_handle":"a","updated_by_handle":"a"}}`)
	args := rumApplicationArgs(app)
	if v, _ := args["disabledAt"].Value.(*time.Time); v != nil {
		t.Fatalf("expected null disabledAt, got %v", *v)
	}
	for _, field := range []string{"apiKeyId", "remoteConfigId", "shortName", "apmFlatSamplingReplayEnabled", "apmFlatSamplingReplaySampleRate", "productAnalyticsReplaySampleRate", "errorTrackingExclusionFilterEnabled"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

func TestListRUMArchiveConfigsPaginates(t *testing.T) {
	size := int(rumArchiveConfigPageSize)
	total := size + 3
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
		if got := r.URL.Query().Get("page[size]"); got != strconv.Itoa(size) {
			t.Errorf("expected page[size]=%d, got %q", size, got)
		}
		start := page * size
		n := max(min(total-start, size), 0)
		records := make([]string, 0, n)
		for i := range n {
			records = append(records, fmt.Sprintf(`{"id":"00000000-0000-4000-8000-%012d","type":"rum_archive_config","attributes":{"enabled":true,"org_id":1,"retention_days":%d}}`, start+i, start+i))
		}
		fmt.Fprintf(w, `{"data":[%s],"meta":{"page":{"total_filtered_count":%d}}}`, strings.Join(records, ","), total)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	items, _, err := listRUMArchiveConfigs(ctx, datadogV2.NewRUMManagedArchivesApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != total {
		t.Fatalf("expected %d configs, got %d", total, len(items))
	}
	args := rumArchiveConfigArgs(items[1])
	if got := args["id"].Value; got != "00000000-0000-4000-8000-000000000001" {
		t.Fatalf("unexpected id %v", got)
	}
	if got := args["retentionDays"].Value; got != int64(1) {
		t.Fatalf("unexpected retentionDays %v", got)
	}
}

func TestFetchRUMGeoIPProcessing(t *testing.T) {
	const appId = "6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f"
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, appId) {
			t.Errorf("expected the application id in the path, got %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			fmt.Fprint(w, `{"errors":["denied"]}`)
			return
		}
		// Synthetic: an application dropping client IPs but keeping
		// geolocation, field names from the SDK's RUMGeoIPProcessingResponse;
		// no target showed this.
		fmt.Fprintf(w, `{"data":{"id":%q,"type":"rum_geoip_processing","attributes":{"remove_ip":true,"remove_geo":false}}}`, appId)
	}))
	defer srv.Close()
	client, ctx := testApiClient(t, srv)
	api := datadogV2.NewRUMApi(client)

	attrs, err := fetchRUMGeoIPProcessing(ctx, api, appId)
	if err != nil {
		t.Fatal(err)
	}
	if attrs == nil || !attrs.RemoveIp || attrs.RemoveGeo {
		t.Fatalf("expected remove_ip true and remove_geo false, got %+v", attrs)
	}

	// Synthetic: an application with no GeoIP settings reads null, not false.
	status = http.StatusNotFound
	attrs, err = fetchRUMGeoIPProcessing(ctx, api, appId)
	if err != nil || attrs != nil {
		t.Fatalf("expected no settings and no error on 404, got %+v, %v", attrs, err)
	}

	status = http.StatusForbidden
	if _, err = fetchRUMGeoIPProcessing(ctx, api, appId); !errors.Is(err, llx.ErrForbidden) {
		t.Fatalf("expected a forbidden error, got %v", err)
	}

	if _, err = fetchRUMGeoIPProcessing(ctx, api, "app-1"); err == nil {
		t.Fatal("expected an error for an application id that is not a UUID")
	}
}
