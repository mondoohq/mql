// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	polardb "github.com/alibabacloud-go/polardb-20170801/v10/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolardbBranchEnabled(t *testing.T) {
	// Synthetic: Status values from the DescribeDBClusterBranches reference.
	body := func(status *string, enabled *bool) *polardb.DescribeDBClusterBranchesResponseBody {
		return &polardb.DescribeDBClusterBranchesResponseBody{Status: status, BranchEnabled: enabled}
	}
	assert.Equal(t, new(true), polardbBranchEnabled(body(tea.String("ON"), tea.Bool(false))), "Status wins over the flag")
	assert.Equal(t, new(false), polardbBranchEnabled(body(tea.String("off"), nil)))
	assert.Nil(t, polardbBranchEnabled(body(tea.String("UNKNOWN"), tea.Bool(true))), "UNKNOWN is not off and not on")
	assert.Equal(t, new(true), polardbBranchEnabled(body(nil, tea.Bool(true))), "the flag when there is no status")
	assert.Nil(t, polardbBranchEnabled(body(nil, nil)))
}

func TestPolardbBranchingSupported(t *testing.T) {
	// Synthetic: dbType values the cluster listing reports.
	assert.True(t, polardbBranchingSupported("MySQL"))
	assert.True(t, polardbBranchingSupported("mysql"))
	assert.False(t, polardbBranchingSupported("PostgreSQL"))
	assert.False(t, polardbBranchingSupported("Oracle"))
	assert.False(t, polardbBranchingSupported(""))
}

func TestPolardbWalkBranches(t *testing.T) {
	t.Run("decodes and pages", func(t *testing.T) {
		// Synthetic: field names from the DescribeDBClusterBranches reference,
		// split over two pages; no target showed this.
		first := `{"BranchEnabled":true,"ConnectionPoolDisabled":true,"DBClusterId":"pc-1","Items":[` +
			repeatBranches(int(polardbBranchPageSize)) + `],"PageNumber":1,"PageSize":100,"Status":"ON","TotalCount":101}`
		second := `{"Items":[{"BranchName":"dev"},{"BranchName":""}],"PageNumber":2,"TotalCount":101}`
		calls := 0
		info, err := polardbWalkBranches(func(page int32) (*polardb.DescribeDBClusterBranchesResponseBody, error) {
			calls++
			var body polardb.DescribeDBClusterBranchesResponseBody
			raw := first
			if page == 2 {
				raw = second
			}
			require.NoError(t, json.Unmarshal([]byte(raw), &body))
			return &body, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 2, calls)
		assert.Equal(t, new(true), info.Enabled)
		assert.Equal(t, new(true), info.PoolDisabled)
		require.Len(t, info.Names, int(polardbBranchPageSize)+1)
		assert.Equal(t, "dev", info.Names[len(info.Names)-1])
	})

	t.Run("no branches", func(t *testing.T) {
		// Synthetic: branching off, empty list.
		info, err := polardbWalkBranches(func(int32) (*polardb.DescribeDBClusterBranchesResponseBody, error) {
			return &polardb.DescribeDBClusterBranchesResponseBody{Status: tea.String("OFF"), Items: []*polardb.DescribeDBClusterBranchesResponseBodyItems{}, TotalCount: tea.Int64(0)}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, new(false), info.Enabled)
		assert.Nil(t, info.PoolDisabled)
		assert.Equal(t, []string{}, info.Names)
	})

	t.Run("an error fails the walk", func(t *testing.T) {
		_, err := polardbWalkBranches(func(int32) (*polardb.DescribeDBClusterBranchesResponseBody, error) {
			return nil, errors.New("denied")
		})
		assert.Error(t, err)
	})
}

func repeatBranches(n int) string {
	s := ""
	for i := range n {
		if i > 0 {
			s += ","
		}
		s += `{"BranchName":"b` + string(rune('a'+i%26)) + `"}`
	}
	return s
}
