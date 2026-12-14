// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
)

// Synthetic: accounts with and without a team; names and UUIDs are made up.
func TestAccountName(t *testing.T) {
	withTeam := &godo.Account{
		UUID:  "11111111-2222-4333-8444-555555555555",
		Name:  "Jane Doe",
		Email: "jane@example.com",
		Team:  &godo.TeamInfo{Name: "platform-prod", UUID: "5df3e300-4a17-4242-b7c2-0ca6c9fc25b7"},
	}
	assert.Equal(t, "platform-prod (5df3e300)", accountName(withTeam))

	teamWithoutUUID := &godo.Account{UUID: "11111111-2222-4333-8444-555555555555", Team: &godo.TeamInfo{Name: "My Team"}}
	assert.Equal(t, "My Team", accountName(teamWithoutUUID))

	// Without a team name the UUID names the account, never the person's
	// name or email.
	noTeam := &godo.Account{UUID: "11111111-2222-4333-8444-555555555555", Name: "Jane Doe", Email: "jane@example.com"}
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", accountName(noTeam))

	emptyTeam := &godo.Account{UUID: "11111111-2222-4333-8444-555555555555", Team: &godo.TeamInfo{}}
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", accountName(emptyTeam))
}
