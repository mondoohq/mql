// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/slack-go/slack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/slack/connection"
)

// testRuntime returns a runtime connected to a workspace that answers each Web
// API method with a fixed body.
func testRuntime(t *testing.T, answers map[string]string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := answers[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	client := slack.New("token", slack.OptionAPIURL(srv.URL+"/"))
	conn := connection.NewSlackConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{}, client, &slack.TeamInfo{ID: "T1"})
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func TestConversationMembers(t *testing.T) {
	// Synthetic: the type flags follow the conversation object in Slack's
	// documentation; no live workspace was read.
	kinds := map[string]slack.Channel{
		"public channel":                    {IsChannel: true},
		"private channel":                   {IsChannel: true, GroupConversation: slack.GroupConversation{Conversation: slack.Conversation{IsPrivate: true}}},
		"private channel before March 2021": {GroupConversation: slack.GroupConversation{Conversation: slack.Conversation{IsGroup: true, IsPrivate: true}}},
		"group direct message":              {GroupConversation: slack.GroupConversation{Conversation: slack.Conversation{IsMpIM: true, IsPrivate: true}}},
		"direct message":                    {GroupConversation: slack.GroupConversation{Conversation: slack.Conversation{IsIM: true}}},
	}
	for name, channel := range kinds {
		t.Run(name, func(t *testing.T) {
			runtime := testRuntime(t, map[string]string{
				"/users.list":            `{"ok":true,"members":[{"id":"U1","team_id":"T1"},{"id":"U2","team_id":"T1"},{"id":"U3","team_id":"T1"}]}`,
				"/conversations.members": `{"ok":true,"members":["U1","U3"]}`,
			})
			channel.ID = "C1"
			res, err := newMqlSlackConversation(runtime, channel)
			require.NoError(t, err)

			members, err := res.(*mqlSlackConversation).members()
			require.NoError(t, err)
			require.Len(t, members, 2)
			assert.Equal(t, "U1", members[0].(*mqlSlackUser).Id.Data)
			assert.Equal(t, "U3", members[1].(*mqlSlackUser).Id.Data)
		})
	}
}

func TestConversationMembersUserListRefused(t *testing.T) {
	// Synthetic: a token without users:read. Without the user list no member can
	// be resolved, which must not look like a conversation without members.
	runtime := testRuntime(t, map[string]string{
		"/users.list":            `{"ok":false,"error":"missing_scope"}`,
		"/users.info":            `{"ok":false,"error":"missing_scope"}`,
		"/conversations.members": `{"ok":true,"members":["U1"]}`,
	})
	res, err := newMqlSlackConversation(runtime, slack.Channel{IsChannel: true})
	require.NoError(t, err)

	_, err = res.(*mqlSlackConversation).members()
	require.ErrorContains(t, err, "missing_scope")
}

func TestConversationCreatedAbsent(t *testing.T) {
	res, err := newMqlSlackConversation(testRuntime(t, nil), slack.Channel{})
	require.NoError(t, err)
	assert.True(t, res.(*mqlSlackConversation).Created.IsNull())
}
