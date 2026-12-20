// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	slsclient "github.com/alibabacloud-go/sls-20201230/v6/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlsDataAgentArgs(t *testing.T) {
	// Synthetic: field names and example values from the ListDataAgents
	// reference; no target showed this.
	body := `{"items":[{"contextModels":["orders",""],"createdAt":"2026-08-14T10:00:03Z","description":"order logs","displayName":"Order assistant","name":"order-analysis-agent","roleArn":"acs:ram::1234567890:role/sls-dataagent-role","systemPrompt":"secret prompt text","updatedAt":"2026-08-15T09:20:31Z"}],"nextToken":""}`
	var resp slsclient.ListDataAgentsResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.Items, 1)
	item := resp.Items[0]
	args := slsDataAgentArgs("cn-hangzhou", item)

	assert.Equal(t, "alicloud.log.dataAgent/cn-hangzhou/order-analysis-agent", args["__id"].Value)
	assert.Equal(t, "Order assistant", args["displayName"].Value)
	assert.Equal(t, []any{"orders"}, args["contextModels"].Value)
	assert.Equal(t, time.Date(2026, 8, 14, 10, 0, 3, 0, time.UTC), *(args["createdAt"].Value.(*time.Time)))
	assert.Equal(t, time.Date(2026, 8, 15, 9, 20, 31, 0, time.UTC), *(args["updatedAt"].Value.(*time.Time)))
	assert.Equal(t, "sls-dataagent-role", ramRoleNameFromArn(tea.StringValue(item.RoleArn)))
	for k, v := range args {
		assert.NotEqual(t, "secret prompt text", v.Value, k)
	}
}

func TestSlsListDataAgents(t *testing.T) {
	page := func(next string, names ...string) *slsclient.ListDataAgentsResponseBody {
		body := &slsclient.ListDataAgentsResponseBody{}
		for _, n := range names {
			body.Items = append(body.Items, &slsclient.ListDataAgentsResponseBodyItems{Name: tea.String(n)})
		}
		if next != "" {
			body.NextToken = tea.String(next)
		}
		return body
	}

	t.Run("follows the cursor to the end", func(t *testing.T) {
		// Synthetic: a two-page walk, plus an unnamed entry that is dropped.
		var tokens []string
		items, pages, err := slsListDataAgents(func(token *string) (*slsclient.ListDataAgentsResponseBody, error) {
			tokens = append(tokens, tea.StringValue(token))
			if token == nil {
				return page("t1", "a", ""), nil
			}
			return page("", "b"), nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, pages)
		assert.Equal(t, []string{"", "t1"}, tokens)
		require.Len(t, items, 2)
		assert.Equal(t, "b", tea.StringValue(items[1].Name))
	})

	t.Run("a repeated cursor ends the walk", func(t *testing.T) {
		// Synthetic: a server that keeps returning the same cursor.
		calls := 0
		_, _, err := slsListDataAgents(func(*string) (*slsclient.ListDataAgentsResponseBody, error) {
			calls++
			return page("same", "a"), nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, calls)
	})

	t.Run("reports how many pages were read before an error", func(t *testing.T) {
		// Synthetic: a first-page failure skips the region, a later one does not.
		_, pages, err := slsListDataAgents(func(*string) (*slsclient.ListDataAgentsResponseBody, error) {
			return nil, errors.New("denied")
		})
		assert.Error(t, err)
		assert.Equal(t, 0, pages)

		_, pages, err = slsListDataAgents(func(token *string) (*slsclient.ListDataAgentsResponseBody, error) {
			if token == nil {
				return page("t1", "a"), nil
			}
			return nil, errors.New("throttled")
		})
		assert.Error(t, err)
		assert.Equal(t, 1, pages)
	})
}
