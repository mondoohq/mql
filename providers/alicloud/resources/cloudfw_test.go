// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	cloudfwclient "github.com/alibabacloud-go/cloudfw-20171207/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the SDK documents Agentic as 1 when Agentic 2.0 is enabled; no
// target showed this.
func TestCloudfwAgenticEnabled(t *testing.T) {
	assert.Nil(t, cloudfwAgenticEnabled(nil), "no response reads null")
	assert.Nil(t, cloudfwAgenticEnabled(&cloudfwclient.DescribeUserBuyVersionResponseBody{}),
		"an absent flag reads null, not false")

	on := cloudfwAgenticEnabled(&cloudfwclient.DescribeUserBuyVersionResponseBody{Agentic: tea.Int32(1)})
	require.NotNil(t, on)
	assert.True(t, *on)

	off := cloudfwAgenticEnabled(&cloudfwclient.DescribeUserBuyVersionResponseBody{Agentic: tea.Int32(0)})
	require.NotNil(t, off)
	assert.False(t, *off)
}

// Synthetic: timestamps shaped like the DescribeUserBuyVersion examples (epoch
// milliseconds); no target showed this.
func TestCloudfwStartAndExpireTime(t *testing.T) {
	assert.Nil(t, cloudfwStartTime(nil), "no response reads null")
	assert.Nil(t, cloudfwExpireTime(&cloudfwclient.DescribeUserBuyVersionResponseBody{}),
		"pay-as-you-go carries no expiry and reads null, not year 1970")

	v := &cloudfwclient.DescribeUserBuyVersionResponseBody{
		StartTime: tea.Int64(1692504764000),
		Expire:    tea.Int64(1726934400000),
	}
	start := cloudfwStartTime(v)
	require.NotNil(t, start)
	assert.Equal(t, "2023-08-20T04:12:44Z", start.Format("2006-01-02T15:04:05Z07:00"))
	expire := cloudfwExpireTime(v)
	require.NotNil(t, expire)
	assert.Equal(t, "2024-09-21T16:00:00Z", expire.Format("2006-01-02T15:04:05Z07:00"))
}
