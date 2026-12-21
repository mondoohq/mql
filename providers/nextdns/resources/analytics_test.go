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
		rows, err := analyticsRows[deviceRow](get, "abc123", "devices", nil)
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
		_, err := analyticsRows[statusRow](get, "abc123", "status", nil)
		assert.ErrorContains(t, err, "repeated pagination cursor")
	})

	// Synthetic: a profile with logging disabled has no rows.
	t.Run("no rows", func(t *testing.T) {
		var paths []string
		get := stubGetter(t, map[string]string{"": `{"data":[],"meta":{"pagination":{"cursor":null}}}`}, &paths)
		rows, err := analyticsRows[statusRow](get, "abc123", "status", nil)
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

func TestAnalyticsParams(t *testing.T) {
	// Synthetic: a destinations walk across two pages keeps its type filter on
	// every page, following the pagination documented at docs.nextdns.io.
	var paths []string
	get := stubGetter(t, map[string]string{
		"":   `{"data":[{"company":"google","queries":377}],"meta":{"pagination":{"cursor":"c2"}}}`,
		"c2": `{"data":[{"company":"others","queries":12}],"meta":{"pagination":{"cursor":null}}}`,
	}, &paths)
	rows, err := analyticsRows[destinationCompanyRow](get, "abc123", "destinations", url.Values{"type": {"gafam"}})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Len(t, paths, 2)
	for _, p := range paths {
		u, err := url.Parse(p)
		require.NoError(t, err)
		assert.Equal(t, "gafam", u.Query().Get("type"), p)
		assert.Equal(t, "-30d", u.Query().Get("from"), p)
	}
}

func TestAnalyticsTopRows(t *testing.T) {
	// Synthetic: a busy profile whose domains breakdown has more pages; the top
	// list reads the first page only, with the status filter and its limit.
	var paths []string
	get := stubGetter(t, map[string]string{
		"": `{"data":[{"domain":"ads.example.com","root":"example.com","queries":86},{"domain":"example.org","queries":21}],
		      "meta":{"pagination":{"cursor":"more"}}}`,
	}, &paths)
	rows, err := analyticsTopRows[domainRow](get, "abc123", "domains", url.Values{"status": {"blocked"}}, 1000)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Len(t, paths, 1, "the top list must not follow the cursor")
	u, err := url.Parse(paths[0])
	require.NoError(t, err)
	assert.Equal(t, "/profiles/abc123/analytics/domains", u.Path)
	assert.Equal(t, "blocked", u.Query().Get("status"))
	assert.Equal(t, "1000", u.Query().Get("limit"))
}

func TestDomainArgs(t *testing.T) {
	// Synthetic: domain rows as documented at docs.nextdns.io (analytics/domains);
	// the second has no root, the third carries a tracker.
	var rows []domainRow
	require.NoError(t, json.Unmarshal([]byte(`[{"domain":"ads.example.com","root":"example.com","queries":86},
	  {"domain":"example.org","queries":21},{"domain":"t.example.net","root":"example.net","tracker":"example_tracker","queries":5}]`), &rows))
	all := domainArgs("abc123", "domain", rows[0])
	assert.Equal(t, "ads.example.com", all["name"].Value)
	assert.Equal(t, "example.com", all["rootDomain"].Value)
	assert.Equal(t, int64(86), all["queries"].Value)
	assert.Equal(t, "", domainArgs("abc123", "domain", rows[1])["rootDomain"].Value)
	assert.Equal(t, "example_tracker", domainArgs("abc123", "domain", rows[2])["tracker"].Value)

	// The same domain in the all-queries and blocked lists must not share an id.
	assert.NotEqual(t, all["__id"].Value, domainArgs("abc123", "blockedDomain", rows[0])["__id"].Value)
}

func TestClientIPArgs(t *testing.T) {
	// Synthetic: ip rows as documented at docs.nextdns.io (analytics/ips), one
	// with network and geo objects and one with neither.
	var rows []clientIPRow
	require.NoError(t, json.Unmarshal([]byte(`[
	  {"ip":"192.0.2.4","queries":412,"network":{"cellular":false,"vpn":true,"isp":"Example ISP","asn":64500},
	   "geo":{"latitude":40.7,"longitude":-74.0,"city":"New York","country":"United States","countryCode":"US"}},
	  {"ip":"2001:db8::8","queries":176}]`), &rows))

	a := clientIPArgs("abc123", rows[0])
	assert.Equal(t, "abc123/clientIp/192.0.2.4", a["__id"].Value)
	assert.Equal(t, int64(412), a["queries"].Value)
	assert.Equal(t, false, a["cellular"].Value)
	assert.Equal(t, true, a["vpn"].Value)
	assert.Equal(t, "Example ISP", a["isp"].Value)
	assert.Equal(t, int64(64500), a["asn"].Value)
	assert.Equal(t, "United States", a["country"].Value)
	assert.Equal(t, "US", a["countryCode"].Value)

	b := clientIPArgs("abc123", rows[1])
	assert.Nil(t, b["cellular"].Value, "no network object reads null, not false")
	assert.Nil(t, b["vpn"].Value)
	assert.Nil(t, b["isp"].Value)
	assert.Nil(t, b["asn"].Value)
	assert.Equal(t, "", b["countryCode"].Value)
}

func TestDestinationAndQueryTypeRows(t *testing.T) {
	// Synthetic: destination and queryTypes rows as documented at
	// docs.nextdns.io (analytics/destinations, analytics/query-types).
	var countries []destinationCountryRow
	require.NoError(t, json.Unmarshal([]byte(`[{"code":"US","name":"United States","domains":["www.example.com","api.example.org"],"queries":491}]`), &countries))
	c := destinationCountryArgs("abc123", countries[0])
	assert.Equal(t, "abc123/destinationCountry/US", c["__id"].Value)
	assert.Equal(t, "United States", c["name"].Value)
	assert.Equal(t, []any{"www.example.com", "api.example.org"}, c["domains"].Value)
	assert.Equal(t, int64(491), c["queries"].Value)

	var companies []destinationCompanyRow
	require.NoError(t, json.Unmarshal([]byte(`[{"company":"google","queries":377},{"company":"apple","queries":40}]`), &companies))
	assert.Equal(t, map[string]any{"google": int64(377), "apple": int64(40)},
		countsByKey(companies, func(r destinationCompanyRow) (string, int64) { return r.Company, r.Queries }))

	var types []queryTypeRow
	require.NoError(t, json.Unmarshal([]byte(`[{"type":1,"name":"A","queries":685},{"type":65,"name":"HTTPS","queries":225},{"type":65280,"queries":3}]`), &types))
	assert.Equal(t, map[string]any{"A": int64(685), "HTTPS": int64(225), "65280": int64(3)},
		countsByKey(types, func(r queryTypeRow) (string, int64) { return queryTypeKey(r), r.Queries }))
}
