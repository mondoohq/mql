// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubGetter serves analytics pages keyed by cursor ("" for the first page)
// and records the paths it was asked for.
func stubGetter(t *testing.T, pages map[string]string, paths *[]string) analyticsGetter {
	return func(_ context.Context, path string, out any) error {
		*paths = append(*paths, path)
		u, err := url.Parse(path)
		require.NoError(t, err)
		body, ok := pages[u.Query().Get("cursor")]
		if !ok {
			return errors.New("unexpected cursor")
		}
		return json.Unmarshal([]byte(body), out)
	}
}

func TestAnalyticsRows(t *testing.T) {
	// Synthetic: two pages of device rows joined by a cursor.
	t.Run("walks every page", func(t *testing.T) {
		var paths []string
		get := stubGetter(t, map[string]string{
			"":   `{"data":[{"id":"AAAAA","name":"laptop","queries":5}],"meta":{"pagination":{"cursor":"c2"}}}`,
			"c2": `{"data":[{"id":"__UNIDENTIFIED__","queries":2}],"meta":{"pagination":{"cursor":null}}}`,
		}, &paths)
		rows, err := analyticsRows[deviceRow](get, "abc123", "devices")
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "AAAAA", rows[0].ID)
		assert.Equal(t, "__UNIDENTIFIED__", rows[1].ID)
		require.Len(t, paths, 2)
		assert.True(t, strings.HasPrefix(paths[0], "/profiles/abc123/analytics/devices?"))
		assert.Contains(t, paths[0], "from=-30d")
		assert.Contains(t, paths[0], "limit=1000")
		assert.Contains(t, paths[1], "cursor=c2")
	})

	// Synthetic: a server that hands back the same cursor forever.
	t.Run("repeated cursor is an error", func(t *testing.T) {
		var paths []string
		get := stubGetter(t, map[string]string{
			"":     `{"data":[],"meta":{"pagination":{"cursor":"loop"}}}`,
			"loop": `{"data":[],"meta":{"pagination":{"cursor":"loop"}}}`,
		}, &paths)
		_, err := analyticsRows[statusRow](get, "abc123", "status")
		assert.ErrorContains(t, err, "repeated pagination cursor")
	})

	// Synthetic: a profile with logging disabled has no rows.
	t.Run("no rows", func(t *testing.T) {
		var paths []string
		get := stubGetter(t, map[string]string{"": `{"data":[],"meta":{"pagination":{"cursor":null}}}`}, &paths)
		rows, err := analyticsRows[statusRow](get, "abc123", "status")
		require.NoError(t, err)
		assert.Empty(t, rows)
	})
}

func TestAnalyticsBreakdowns(t *testing.T) {
	// Measured: status, encryption, dnssec, protocols and ipVersions breakdowns
	// of a NextDNS profile over 30 days, NextDNS API, 2026-12-10.
	var status []statusRow
	require.NoError(t, json.Unmarshal([]byte(`[{"status":"default","queries":2909033},{"status":"blocked","queries":101728},
		{"status":"allowed","queries":6851},{"status":"relayed","queries":647}]`), &status))
	assert.Equal(t, map[string]any{"default": int64(2909033), "blocked": int64(101728), "allowed": int64(6851), "relayed": int64(647)},
		countsByKey(status, func(r statusRow) (string, int64) { return r.Status, r.Queries }))

	var enc []encryptionRow
	require.NoError(t, json.Unmarshal([]byte(`[{"encrypted":true,"queries":3018259}]`), &enc))
	yes, no := boolSplit(enc, func(r encryptionRow) (bool, int64) { return r.Encrypted, r.Queries })
	assert.Equal(t, int64(3018259), yes)
	assert.Equal(t, int64(0), no, "a breakdown without an unencrypted row reads 0")

	var dnssec []dnssecRow
	require.NoError(t, json.Unmarshal([]byte(`[{"validated":false,"queries":2772205},{"validated":true,"queries":143678}]`), &dnssec))
	yes, no = boolSplit(dnssec, func(r dnssecRow) (bool, int64) { return r.Validated, r.Queries })
	assert.Equal(t, int64(143678), yes)
	assert.Equal(t, int64(2772205), no)

	var versions []ipVersionRow
	require.NoError(t, json.Unmarshal([]byte(`[{"version":4,"queries":2652682},{"version":6,"queries":365577}]`), &versions))
	assert.Equal(t, map[string]any{"4": int64(2652682), "6": int64(365577)},
		countsByKey(versions, func(r ipVersionRow) (string, int64) { return strconv.Itoa(r.Version), r.Queries }))

	// Synthetic: two rows with one key add up rather than overwrite.
	dup := []protocolRow{{Protocol: "UDP", Queries: 3}, {Protocol: "UDP", Queries: 4}}
	assert.Equal(t, map[string]any{"UDP": int64(7)}, countsByKey(dup, func(r protocolRow) (string, int64) { return r.Protocol, r.Queries }))
}

func TestDeviceAndReasonArgs(t *testing.T) {
	// Synthetic: device and reason rows in the API's shape; names made up.
	var d deviceRow
	require.NoError(t, json.Unmarshal([]byte(`{"id":"BBBBB","name":"office-ap","model":"Example AP","localIp":"192.0.2.10","queries":42}`), &d))
	args := deviceArgs("abc123", d)
	assert.Equal(t, "abc123/device/BBBBB", args["__id"].Value)
	assert.Equal(t, "office-ap", args["name"].Value)
	assert.Equal(t, "Example AP", args["model"].Value)
	assert.Equal(t, "192.0.2.10", args["localIp"].Value)
	assert.Equal(t, int64(42), args["queries"].Value)

	var r reasonRow
	require.NoError(t, json.Unmarshal([]byte(`{"id":"blocklist:oisd","name":"OISD","queries":86338}`), &r))
	ra := reasonArgs("abc123", r)
	assert.Equal(t, "abc123/blockReason/blocklist:oisd", ra["__id"].Value)
	assert.Equal(t, "OISD", ra["name"].Value)
	assert.Equal(t, int64(86338), ra["queries"].Value)
}
