// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	dropboxsdk "github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/auth"
	"go.mondoo.com/mql/llx"
)

// parseSDKError runs a raw HTTP status and body through the SDK's own error
// parser, the same path a failed route call takes.
func parseSDKError(status int, body string) error {
	return auth.ParseError(dropboxsdk.SDKInternalError{StatusCode: status, Content: body}, nil)
}

func TestClassifyDropboxError(t *testing.T) {
	tests := []struct {
		name     string
		in       error
		wantKind error // nil means the error must come back unclassified
	}{
		{
			// Synthetic: body shape of a token without the route's scope.
			name:     "missing scope",
			in:       parseSDKError(401, `{"error_summary":"missing_scope/..","error":{".tag":"missing_scope","required_scope":"team_info.read"}}`),
			wantKind: llx.ErrForbidden,
		},
		{
			// Synthetic: expired access token.
			name:     "expired token",
			in:       parseSDKError(401, `{"error_summary":"expired_access_token/..","error":{".tag":"expired_access_token"}}`),
			wantKind: llx.ErrUnauthenticated,
		},
		{
			// Synthetic: a preview route the team or app is not enabled for.
			name:     "route access denied",
			in:       parseSDKError(401, `{"error_summary":"route_access_denied/..","error":{".tag":"route_access_denied"}}`),
			wantKind: llx.ErrNotApplicable,
		},
		{
			// Synthetic: suspended admin account.
			name:     "user suspended",
			in:       parseSDKError(401, `{"error_summary":"user_suspended/..","error":{".tag":"user_suspended"}}`),
			wantKind: llx.ErrForbidden,
		},
		{
			// Synthetic: a team plan that cannot use the endpoint.
			name:     "invalid account type",
			in:       parseSDKError(403, `{"error_summary":"invalid_account_type/..","error":{".tag":"invalid_account_type","invalid_account_type":{".tag":"endpoint"}}}`),
			wantKind: llx.ErrNotApplicable,
		},
		{
			// Synthetic: team access denied.
			name:     "team access denied",
			in:       parseSDKError(403, `{"error_summary":"team_access_denied/..","error":{".tag":"team_access_denied"}}`),
			wantKind: llx.ErrForbidden,
		},
		{
			// Synthetic: 503 from the API.
			name:     "server error",
			in:       parseSDKError(503, "service unavailable"),
			wantKind: llx.ErrTargetUnavailable,
		},
		{
			// Synthetic: a refusal wrapped by a caller before classification.
			name:     "wrapped refusal",
			in:       fmt.Errorf("listing: %w", parseSDKError(403, `{"error_summary":"no_permission/..","error":{".tag":"no_permission"}}`)),
			wantKind: llx.ErrForbidden,
		},
		{
			// Synthetic: connection failure before any HTTP response.
			name: "transport error",
			in:   errors.New("dial tcp: connection refused"),
		},
		{
			// Synthetic: 400 from the API.
			name: "bad request",
			in:   parseSDKError(400, "Error in call: bad limit"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyDropboxError(tt.in, "team_info.read")
			if tt.wantKind == nil {
				var e *llx.Error
				if errors.As(got, &e) {
					t.Fatalf("got classified error %v, want it unclassified", got)
				}
				if got != tt.in {
					t.Fatalf("got %v, want the input error unchanged", got)
				}
				return
			}
			if !errors.Is(got, tt.wantKind) {
				t.Fatalf("got %v (kind %v), want kind %v", got, llx.KindOf(got), tt.wantKind)
			}
		})
	}

	t.Run("nil stays nil", func(t *testing.T) {
		if err := classifyDropboxError(nil, "team_info.read"); err != nil {
			t.Fatalf("got %v, want nil", err)
		}
	})

	t.Run("missing scope names the scope", func(t *testing.T) {
		// Synthetic: as above.
		got := classifyDropboxError(parseSDKError(401, `{"error_summary":"missing_scope/..","error":{".tag":"missing_scope"}}`), "team_info.read")
		var e *llx.Error
		if !errors.As(got, &e) {
			t.Fatalf("got %v, want *llx.Error", got)
		}
		if !slices.Equal(e.Permissions, []string{"team_info.read"}) {
			t.Errorf("permissions = %v, want [team_info.read]", e.Permissions)
		}
	})

	t.Run("rate limit carries retry after", func(t *testing.T) {
		// Synthetic: 429 with retry_after.
		got := classifyDropboxError(parseSDKError(429, `{"error_summary":"too_many_requests/..","error":{"reason":{".tag":"too_many_requests"},"retry_after":7}}`), "team_info.read")
		if !errors.Is(got, llx.ErrTooManyRequests) {
			t.Fatalf("got %v, want too many requests", got)
		}
		var e *llx.Error
		if !errors.As(got, &e) || e.RetryAfter != 7*time.Second {
			t.Errorf("got %v, want RetryAfter 7s", got)
		}
	})
}
