// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSasParseTime(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	t.Run("parses the space-separated form the APIs return", func(t *testing.T) {
		got := sasParseTime(strPtr("2026-03-14 09:26:53"))
		require.NotNil(t, got)
		assert.Equal(t, time.Date(2026, 3, 14, 9, 26, 53, 0, time.UTC), got.UTC())
	})

	t.Run("parses a date-only value", func(t *testing.T) {
		got := sasParseTime(strPtr("2026-03-14"))
		require.NotNil(t, got)
		assert.Equal(t, time.Date(2026, 3, 14, 0, 0, 0, 0, time.UTC), got.UTC())
	})

	t.Run("parses RFC3339", func(t *testing.T) {
		got := sasParseTime(strPtr("2026-03-14T09:26:53Z"))
		require.NotNil(t, got)
		assert.Equal(t, time.Date(2026, 3, 14, 9, 26, 53, 0, time.UTC), got.UTC())
	})

	// An unparseable value must stay null rather than becoming the zero time,
	// which would render as the year 1 and read as a real timestamp.
	t.Run("nil and unparseable values stay null", func(t *testing.T) {
		assert.Nil(t, sasParseTime(nil))
		assert.Nil(t, sasParseTime(strPtr("")))
		assert.Nil(t, sasParseTime(strPtr("14/03/2026")))
		assert.Nil(t, sasParseTime(strPtr("never")))
	})
}

func TestSasCheckPolicyArgsDecode(t *testing.T) {
	t.Run("weekly policy", func(t *testing.T) {
		// Synthetic: field names and example values from the ListCheckConfigs
		// reference; no target showed this.
		body := `{"CheckConfigs":[{"ConfigId":"90b6d732-8fe2-4bac-980f-xxxxxxx","StrategyName":"default","IsDefault":true,"EnableAutoCheck":false,"Frequency":"WEEKLY","DaysOfWeek":[1,4],"DaysOfMonth":[],"StartTime":0,"EndTime":6,"CheckItemCount":100,"CloudProductCount":12,"GmtCreateTime":"1794559186000","GmtModifiedTime":"1796265447000"}],"TotalCount":1}`
		var resp sasclient.ListCheckConfigsResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		require.Len(t, resp.CheckConfigs, 1)
		args := sasCheckPolicyArgs(resp.CheckConfigs[0])

		assert.Equal(t, "alicloud.sas.checkPolicy/90b6d732-8fe2-4bac-980f-xxxxxxx", args["__id"].Value)
		assert.Equal(t, "default", args["name"].Value)
		assert.Equal(t, true, args["isDefault"].Value)
		assert.Equal(t, false, args["autoCheckEnabled"].Value)
		assert.Equal(t, "WEEKLY", args["frequency"].Value)
		assert.Equal(t, []any{int64(1), int64(4)}, args["daysOfWeek"].Value)
		assert.Equal(t, []any{}, args["daysOfMonth"].Value)
		assert.Equal(t, int64(0), args["startHour"].Value)
		assert.Equal(t, int64(6), args["endHour"].Value)
		assert.Equal(t, int64(100), args["checkItemCount"].Value)
		assert.Equal(t, int64(12), args["cloudProductCount"].Value)
		created, ok := args["createTime"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.UnixMilli(1794559186000).UTC(), *created)
	})

	t.Run("unreported switch", func(t *testing.T) {
		// Synthetic: an absent EnableAutoCheck reads null, not false; no
		// target showed this.
		var resp sasclient.ListCheckConfigsResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"CheckConfigs":[{"ConfigId":"c-1"}]}`), &resp))
		args := sasCheckPolicyArgs(resp.CheckConfigs[0])
		assert.Nil(t, args["autoCheckEnabled"].Value)
		assert.Nil(t, args["createTime"].Value)
	})
}

func TestSasEpochString(t *testing.T) {
	// Synthetic: no target showed this.
	got := sasEpochString(new("1794559186000"))
	require.NotNil(t, got)
	assert.Equal(t, time.UnixMilli(1794559186000).UTC(), *got)
	assert.Nil(t, sasEpochString(nil))
	assert.Nil(t, sasEpochString(new("")))
	assert.Nil(t, sasEpochString(new("2026-01-01T00:00Z")))
	assert.Nil(t, sasEpochString(new("0")))
}

func TestSasPagesDone(t *testing.T) {
	// Synthetic: no target showed this.
	total := int64(120)
	assert.False(t, sasPagesDone(50, 50, 50, &total))
	assert.True(t, sasPagesDone(120, 20, 50, &total))
	// a full page with no total keeps walking; a short one ends it
	assert.False(t, sasPagesDone(50, 50, 50, nil))
	assert.True(t, sasPagesDone(60, 10, 50, nil))
	// a total that overstates what exists still ends on a short page
	assert.True(t, sasPagesDone(70, 20, 50, &total))
}

func TestSasInheritsManagementPolicy(t *testing.T) {
	// Synthetic: AccountMode values from the DescribeMonitorAccountInfo reference.
	s := func(v string) *string { return &v }
	assert.Equal(t, new(true), sasInheritsManagementPolicy(s("1")))
	assert.Equal(t, new(false), sasInheritsManagementPolicy(s("0")))
	assert.Nil(t, sasInheritsManagementPolicy(s("")))
	assert.Nil(t, sasInheritsManagementPolicy(s("2")))
	assert.Nil(t, sasInheritsManagementPolicy(nil))

	var resp sasclient.DescribeMonitorAccountInfoResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"AccountMode":"1","RequestId":"x"}`), &resp))
	assert.Equal(t, new(true), sasInheritsManagementPolicy(resp.AccountMode))
}
