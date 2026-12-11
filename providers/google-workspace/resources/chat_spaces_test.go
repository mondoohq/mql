// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"golang.org/x/oauth2"
	chat "google.golang.org/api/chat/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

func newTestChatService(t *testing.T, handler http.HandlerFunc) *chat.Service {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	svc, err := chat.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/"),
		option.WithoutAuthentication(),
		option.WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return svc
}

// Synthetic: two-page admin search decoded from the API's JSON field names; no
// target showed this.
func TestSearchChatSpaces(t *testing.T) {
	var calls int
	svc := newTestChatService(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		assert.Equal(t, "/v1/spaces:search", r.URL.Path)
		assert.Equal(t, "true", q.Get("useAdminAccess"))
		assert.Equal(t, chatSpacesAdminQuery, q.Get("query"))
		assert.Equal(t, "1000", q.Get("pageSize"))
		w.Header().Set("Content-Type", "application/json")
		switch q.Get("pageToken") {
		case "":
			fmt.Fprint(w, `{
  "results": [{"space": {
    "name": "spaces/AAAA1",
    "displayName": "Engineering",
    "spaceType": "SPACE",
    "spaceThreadingState": "THREADED_MESSAGES",
    "spaceHistoryState": "HISTORY_ON",
    "externalUserAllowed": true,
    "accessSettings": {"accessState": "DISCOVERABLE", "audience": "audiences/default"},
    "membershipCount": {"joinedDirectHumanUserCount": 42, "joinedGroupCount": 3},
    "createTime": "2024-03-01T10:00:00Z",
    "lastActiveTime": "2026-12-01T08:30:00Z",
    "spaceUri": "https://chat.google.com/room/AAAA1",
    "sessionState": "THREAD",
    "sessionEnableTime": "2026-11-20T00:00:00Z",
    "permissionSettings": {
      "manageMembersAndGroups": {"managersAllowed": true},
      "postMessages": {"managersAllowed": true, "assistantManagersAllowed": true, "membersAllowed": true}
    }
  }}],
  "nextPageToken": "p2",
  "totalSize": 2
}`)
		case "p2":
			fmt.Fprint(w, `{"results": [{"space": {"name": "spaces/AAAA2", "spaceType": "SPACE"}}], "totalSize": 2}`)
		default:
			t.Errorf("unexpected page token %q", q.Get("pageToken"))
		}
	})

	spaces, err := searchChatSpaces(svc)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Len(t, spaces, 2)

	s := spaces[0]
	assert.Equal(t, "spaces/AAAA1", s.Name)
	assert.Equal(t, "Engineering", s.DisplayName)
	assert.True(t, s.ExternalUserAllowed)
	assert.Equal(t, "THREAD", s.SessionState)
	assert.Equal(t, "2026-11-20T00:00:00Z", s.SessionEnableTime)
	require.NotNil(t, s.AccessSettings)
	assert.Equal(t, "audiences/default", s.AccessSettings.Audience)
	require.NotNil(t, s.MembershipCount)
	assert.Equal(t, int64(42), s.MembershipCount.JoinedDirectHumanUserCount)
	assert.Equal(t, "spaces/AAAA2", spaces[1].Name)
}

// Synthetic: a server repeating its page token must not loop forever; no
// target showed this.
func TestSearchChatSpacesStuckCursor(t *testing.T) {
	var calls int
	svc := newTestChatService(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 3 {
			t.Fatal("pagination did not stop on a repeated token")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"results": [{"space": {"name": "spaces/X"}}], "nextPageToken": "same"}`)
	})
	_, err := searchChatSpaces(svc)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

// Synthetic: a 403 from the search surfaces as a *googleapi.Error the
// classifier can read; no target showed this.
func TestSearchChatSpacesForbidden(t *testing.T) {
	svc := newTestChatService(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error": {"code": 403, "message": "The caller does not have permission", "status": "PERMISSION_DENIED"}}`)
	})
	_, err := searchChatSpaces(svc)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyChatError(err)))
}

func TestSpacesFromSearch(t *testing.T) {
	// Synthetic: current response shape; no target showed this.
	t.Run("results", func(t *testing.T) {
		got := spacesFromSearch(&chat.SearchSpacesResponse{
			Results: []*chat.SearchSpaceResult{{Space: &chat.Space{Name: "spaces/A"}}, {}, nil},
			Spaces:  []*chat.Space{{Name: "spaces/ignored"}},
		})
		require.Len(t, got, 1)
		assert.Equal(t, "spaces/A", got[0].Name)
	})
	// Synthetic: old response shape with only `spaces`; no target showed this.
	t.Run("deprecated spaces field", func(t *testing.T) {
		got := spacesFromSearch(&chat.SearchSpacesResponse{Spaces: []*chat.Space{{Name: "spaces/B"}, nil}})
		require.Len(t, got, 1)
		assert.Equal(t, "spaces/B", got[0].Name)
	})
	// Synthetic: empty page; no target showed this.
	t.Run("empty", func(t *testing.T) {
		assert.Empty(t, spacesFromSearch(&chat.SearchSpacesResponse{}))
	})
}

func TestChatSpaceArgs(t *testing.T) {
	// Synthetic: fully populated space; no target showed this.
	t.Run("populated", func(t *testing.T) {
		args := chatSpaceArgs(&chat.Space{
			Name:                "spaces/AAAA1",
			DisplayName:         "Engineering",
			SpaceType:           "SPACE",
			SpaceHistoryState:   "HISTORY_OFF",
			ExternalUserAllowed: true,
			AccessSettings:      &chat.AccessSettings{AccessState: "PRIVATE"},
			MembershipCount:     &chat.MembershipCount{JoinedDirectHumanUserCount: 7},
			CreateTime:          "2024-03-01T10:00:00Z",
			SessionState:        "NOT_SUPPORTED",
			PermissionSettings: &chat.PermissionSettings{
				ToggleHistory: &chat.PermissionSetting{ManagersAllowed: true},
			},
		})
		assert.Equal(t, "googleworkspace.chatSpace/spaces/AAAA1", args["__id"].Value)
		assert.Equal(t, "HISTORY_OFF", args["spaceHistoryState"].Value)
		assert.Equal(t, true, args["externalUserAllowed"].Value)
		assert.Equal(t, "PRIVATE", args["accessState"].Value)
		assert.Equal(t, "", args["audience"].Value)
		assert.Equal(t, int64(7), args["joinedDirectHumanUserCount"].Value)
		assert.Equal(t, int64(0), args["joinedGroupCount"].Value)
		assert.Equal(t, "NOT_SUPPORTED", args["sessionState"].Value)
		ct, ok := args["createTime"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC), ct.UTC())
		assert.Nil(t, args["sessionEnableTime"].Value)
		assert.Equal(t, map[string]any{
			"toggleHistory": map[string]any{"managersAllowed": true, "assistantManagersAllowed": false, "membersAllowed": false},
		}, args["permissionSettings"].Value)
	})
	// Synthetic: nested objects absent stay null, not zero; no target showed this.
	t.Run("absent nested objects", func(t *testing.T) {
		args := chatSpaceArgs(&chat.Space{Name: "spaces/B"})
		for _, k := range []string{"accessState", "audience", "joinedDirectHumanUserCount", "joinedGroupCount", "permissionSettings", "createTime", "lastActiveTime", "importModeExpireTime", "sessionEnableTime"} {
			assert.Nil(t, args[k].Value, k)
		}
	})
}

func TestChatPermissionSettingsToDict(t *testing.T) {
	// Synthetic: every setting name maps to its API key; no target showed this.
	ps := &chat.PermissionSettings{
		ManageApps:             &chat.PermissionSetting{MembersAllowed: true},
		ManageMembersAndGroups: &chat.PermissionSetting{ManagersAllowed: true},
		ManageWebhooks:         &chat.PermissionSetting{AssistantManagersAllowed: true},
		ModifySpaceDetails:     &chat.PermissionSetting{},
		PostMessages:           &chat.PermissionSetting{MembersAllowed: true},
		ReplyMessages:          &chat.PermissionSetting{ManagersAllowed: true},
		ToggleHistory:          &chat.PermissionSetting{},
		UseAtMentionAll:        &chat.PermissionSetting{ManagersAllowed: true},
		ViewSpaceMembership:    &chat.PermissionSetting{MembersAllowed: true},
	}
	got := chatPermissionSettingsToDict(ps)
	require.Len(t, got, 9)
	assert.Equal(t, true, got["manageApps"].(map[string]any)["membersAllowed"])
	assert.Equal(t, true, got["manageMembersAndGroups"].(map[string]any)["managersAllowed"])
	assert.Equal(t, false, got["manageMembersAndGroups"].(map[string]any)["membersAllowed"])
	assert.Equal(t, true, got["manageWebhooks"].(map[string]any)["assistantManagersAllowed"])
	assert.Equal(t, true, got["postMessages"].(map[string]any)["membersAllowed"])
	assert.Equal(t, true, got["replyMessages"].(map[string]any)["managersAllowed"])
	assert.Equal(t, true, got["useAtMentionAll"].(map[string]any)["managersAllowed"])
	assert.Equal(t, true, got["viewSpaceMembership"].(map[string]any)["membersAllowed"])
	assert.Equal(t, map[string]any{"managersAllowed": false, "assistantManagersAllowed": false, "membersAllowed": false}, got["toggleHistory"])

	// Synthetic: absent settings are left out, nil struct is nil; no target showed this.
	assert.Equal(t, map[string]any{"postMessages": map[string]any{"managersAllowed": false, "assistantManagersAllowed": false, "membersAllowed": true}},
		chatPermissionSettingsToDict(&chat.PermissionSettings{PostMessages: &chat.PermissionSetting{MembersAllowed: true}}))
	assert.Nil(t, chatPermissionSettingsToDict(nil))
}

func TestClassifyChatError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want llx.ErrorKind
	}{
		// Synthetic: no Chat admin privilege; no target showed this.
		{"403 permission denied", &googleapi.Error{Code: 403, Message: "The caller does not have permission"}, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		// Synthetic: API disabled, message form; no target showed this.
		{"403 api disabled message", &googleapi.Error{Code: 403, Message: "Google Chat API has not been used in project 123 before or it is disabled."}, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		// Synthetic: API disabled, reason form; no target showed this.
		{"403 accessNotConfigured", &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "accessNotConfigured"}}}, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		// Synthetic: API disabled, ErrorInfo detail form; no target showed this.
		{"403 SERVICE_DISABLED detail", &googleapi.Error{Code: 403, Details: []any{map[string]any{"reason": "SERVICE_DISABLED"}}}, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		// Synthetic: delegation lacks the Chat scope, wrapped by the HTTP client; no target showed this.
		{"unauthorized_client", fmt.Errorf("Get: %w", &oauth2.RetrieveError{ErrorCode: "unauthorized_client"}), llx.ErrorKind_ERROR_KIND_FORBIDDEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyChatError(tc.err)
			assert.Equal(t, tc.want, llx.KindOf(got))
			assert.ErrorIs(t, got, tc.err)
		})
	}

	// Synthetic: errors that are not refusals stay unclassified; no target showed this.
	for _, err := range []error{
		&googleapi.Error{Code: 400, Message: "invalid query"},
		&googleapi.Error{Code: 500},
		&oauth2.RetrieveError{ErrorCode: "invalid_grant"},
		errors.New("dial tcp: connection refused"),
	} {
		got := classifyChatError(err)
		assert.Equal(t, err, got)
	}
	assert.Nil(t, classifyChatError(nil))
}
