// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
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
