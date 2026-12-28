// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/slack-go/slack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserProfileStatusExpiration(t *testing.T) {
	// Synthetic: Slack sends 0 for a status that does not expire.
	assert.Nil(t, newUserProfile(slack.UserProfile{}).StatusExpiration)

	got := newUserProfile(slack.UserProfile{StatusExpiration: 1700000000}).StatusExpiration
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Unix(1700000000, 0)))
}
