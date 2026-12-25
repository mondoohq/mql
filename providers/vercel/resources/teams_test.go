// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the inviteCode and membership keys of Vercel's API reference, which
// says the code is "Only visible to Team owners".
func TestInviteCodeConfigured(t *testing.T) {
	yes, no := true, false
	for name, tc := range map[string]struct {
		team string
		want *bool
	}{
		"an owner sees a code":               {`{"inviteCode":"example","membership":{"role":"OWNER"}}`, &yes},
		"an owner sees none":                 {`{"membership":{"role":"OWNER"}}`, &no},
		"a member is not shown the code":     {`{"membership":{"role":"MEMBER"}}`, nil},
		"a token without a user sees none":   {`{}`, nil},
		"a code that is shown always counts": {`{"inviteCode":"example"}`, &yes},
	} {
		t.Run(name, func(t *testing.T) {
			var rec teamRecord
			require.NoError(t, json.Unmarshal([]byte(tc.team), &rec))
			assert.Equal(t, tc.want, inviteCodeConfigured(&rec))
			team, err := newVercelTeam(newTestRuntime(t, nil), &rec)
			require.NoError(t, err)
			assert.Equal(t, tc.want == nil, team.InviteCodeConfigured.IsNull())
		})
	}
}
