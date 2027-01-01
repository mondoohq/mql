// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/slack-go/slack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoginDates(t *testing.T) {
	// Synthetic: an entry with a first and no last date.
	res, err := newMqlSlackLogin(testRuntime(t, nil), slack.Login{UserID: "U1", DateFirst: 1700000000})
	require.NoError(t, err)
	login := res.(*mqlSlackLogin)
	require.NotNil(t, login.DateFirst.Data)
	assert.True(t, login.DateFirst.Data.Equal(time.Unix(1700000000, 0)))
	assert.True(t, login.DateLast.IsNull())
}
