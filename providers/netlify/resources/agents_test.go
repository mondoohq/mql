// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func rosterMember(id, userID, email string) *mqlNetlifyAccountMember {
	return &mqlNetlifyAccountMember{
		Id:     plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		UserId: plugin.TValue[string]{Data: userID, State: plugin.StateIsSet},
		Email:  plugin.TValue[string]{Data: email, State: plugin.StateIsSet},
	}
}

// Synthetic: rosters that make each way of matching go wrong; no target showed
// these.
func TestFindAgentUser(t *testing.T) {
	roster := []any{
		rosterMember("member_1", "user_1", "sam@example.com"),
		// A membership identifier that equals someone else's user identifier.
		rosterMember("user_1", "user_2", "alex@example.com"),
		// A pending member has no user yet.
		rosterMember("member_3", "", "pending@example.com"),
	}

	for _, tc := range []struct {
		name string
		user agentUserRecord
		want string
	}{
		{"by user id, not membership id", agentUserRecord{ID: "user_1"}, "member_1"},
		{"address without an id, any casing", agentUserRecord{Email: "Alex@Example.com"}, "user_1"},
		{"departed user whose address was taken over", agentUserRecord{ID: "user_9", Email: "sam@example.com"}, ""},
		{"nothing recorded matches no pending member", agentUserRecord{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if member := findAgentUser(roster, tc.user); member != nil {
				got = member.Id.Data
			}
			if got != tc.want {
				t.Errorf("got member %q, want %q", got, tc.want)
			}
		})
	}
}
