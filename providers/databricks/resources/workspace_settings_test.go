// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/settingsv2"
)

// Synthetic: settings v2 responses shaped after the SDK's Setting struct tags;
// no workspace was scanned.
func TestRepoAllowlistPermissionOf(t *testing.T) {
	tests := []struct {
		name string
		body string
		want *string
	}{
		{
			name: "effective value wins over the configured one",
			body: `{"name":"repo_allowlist_permission","repo_allowlist_permission":{"permission":"ALL_REPOS"},"effective_repo_allowlist_permission":{"permission":"ALLOWLISTED_CLONE_COMMIT_PUSH"}}`,
			want: func() *string { v := "ALLOWLISTED_CLONE_COMMIT_PUSH"; return &v }(),
		},
		{
			name: "only the effective value is set",
			body: `{"name":"repo_allowlist_permission","effective_repo_allowlist_permission":{"permission":"ALLOWLISTED_COMMIT_PUSH"}}`,
			want: func() *string { v := "ALLOWLISTED_COMMIT_PUSH"; return &v }(),
		},
		{
			name: "no effective value is null",
			body: `{"name":"repo_allowlist_permission","repo_allowlist_permission":{"permission":"ALL_REPOS"}}`,
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s settingsv2.Setting
			if err := json.Unmarshal([]byte(tc.body), &s); err != nil {
				t.Fatal(err)
			}
			got := repoAllowlistPermissionOf(&s)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("repoAllowlistPermissionOf() = %q, want null", *got)
			case tc.want != nil && got == nil:
				t.Fatalf("repoAllowlistPermissionOf() = null, want %q", *tc.want)
			case tc.want != nil && *got != *tc.want:
				t.Fatalf("repoAllowlistPermissionOf() = %q, want %q", *got, *tc.want)
			}
		})
	}
	if got := repoAllowlistPermissionOf(nil); got != nil {
		t.Fatalf("repoAllowlistPermissionOf(nil) = %q, want null", *got)
	}
}
