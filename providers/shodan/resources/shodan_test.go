// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/shadowscatcher/shodan/models"
	"github.com/shadowscatcher/shodan/search"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/shodan/connection"
)

func TestParseShodanTime(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string // RFC3339Nano of the expected time, or "" for nil
	}{
		{"empty", "", ""},
		{"rfc3339", "2024-05-01T12:00:00Z", "2024-05-01T12:00:00Z"},
		{"rfc3339 nano", "2024-05-01T12:00:00.123456789Z", "2024-05-01T12:00:00.123456789Z"},
		// The format Shodan actually emits for host/banner/DNS times: no timezone.
		{"microseconds no tz", "2024-05-01T12:00:00.283713", "2024-05-01T12:00:00.283713Z"},
		{"seconds no tz", "2024-05-01T12:00:00", "2024-05-01T12:00:00Z"},
		// The format certificate issued/expires arrive in, which differs from
		// the host and DNS timestamps above.
		{"asn1 generalized time", "20260720180833Z", "2026-07-20T18:08:33Z"},
		{"asn1 generalized time end of year", "20261221192001Z", "2026-12-21T19:20:01Z"},
		{"garbage", "not-a-time", ""},
		{"date only unsupported", "2024-05-01", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseShodanTime(tc.raw)
			if tc.want == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			want, err := time.Parse(time.RFC3339Nano, tc.want)
			require.NoError(t, err)
			assert.True(t, got.Equal(want), "got %s, want %s", got, want)
		})
	}
}

func TestParseCVSS(t *testing.T) {
	tests := []struct {
		name    string
		raw     any
		want    float64
		wantHas bool
	}{
		{"nil", nil, -1, false},
		{"float", 9.8, 9.8, true},
		{"zero float", 0.0, 0, true},
		{"string number", "7.5", 7.5, true},
		{"string with whitespace", "  4.3 ", 4.3, true},
		{"empty string", "", -1, false},
		{"partial parse rejected", "9.8 high", -1, false},
		{"non-numeric string", "critical", -1, false},
		{"unexpected type", []string{"9.8"}, -1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, has := parseCVSS(tc.raw)
			assert.Equal(t, tc.wantHas, has)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestClassifyCVSS(t *testing.T) {
	tests := []struct {
		score float64
		has   bool
		want  string
	}{
		{0, false, "unknown"},
		{9.8, true, "critical"},
		{9.0, true, "critical"},
		{8.9, true, "high"},
		{7.0, true, "high"},
		{6.9, true, "medium"},
		{4.0, true, "medium"},
		{3.9, true, "low"},
		{0.1, true, "low"},
		{0, true, "none"},
	}
	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			assert.Equal(t, tc.want, classifyCVSS(tc.score, tc.has))
		})
	}
}

func TestIsWeakCipher(t *testing.T) {
	tests := []struct {
		name   string
		cipher string
		bits   int
		want   bool
	}{
		{"empty", "", 0, false},
		{"modern aes-gcm", "TLS_AES_256_GCM_SHA384", 256, false},
		{"ecdhe strong", "ECDHE-RSA-AES128-GCM-SHA256", 128, false},
		{"rc4", "ECDHE-RSA-RC4-SHA", 128, true},
		{"3des", "DES-CBC3-SHA", 168, true},
		{"null cipher", "TLS_RSA_WITH_NULL_SHA", 0, true},
		{"export", "EXP-RC2-CBC-MD5", 40, true},
		{"md5 mac", "AES128-MD5", 128, true},
		{"short key strong name", "SOME-CIPHER", 64, true},
		{"case insensitive", "ecdhe-rsa-des-cbc3-sha", 168, true},
		// PSK is a key-exchange mechanism, not a broken primitive.
		{"psk not weak", "TLS_PSK_WITH_AES_128_GCM_SHA256", 128, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isWeakCipher(tc.cipher, tc.bits))
		})
	}
}

func TestIsEmptySslCert(t *testing.T) {
	assert.True(t, isEmptySslCert(nil))
	assert.True(t, isEmptySslCert(&models.SslCert{}))

	withCN := &models.SslCert{}
	withCN.Subject.CN = "example.com"
	assert.False(t, isEmptySslCert(withCN))

	withFingerprint := &models.SslCert{}
	withFingerprint.Fingerprint.SHA256 = "abc123"
	assert.False(t, isEmptySslCert(withFingerprint))

	withExpires := &models.SslCert{Expires: "2025-01-01T00:00:00"}
	assert.False(t, isEmptySslCert(withExpires))
}

func TestCidrIPs(t *testing.T) {
	t.Run("slash 24 strips network and broadcast", func(t *testing.T) {
		ips, err := cidrIPs("192.168.1.0/24")
		require.NoError(t, err)
		require.Len(t, ips, 254)
		assert.Equal(t, "192.168.1.1", ips[0].String())
		assert.Equal(t, "192.168.1.254", ips[len(ips)-1].String())
	})

	t.Run("single host /32", func(t *testing.T) {
		ips, err := cidrIPs("10.0.0.5/32")
		require.NoError(t, err)
		require.Len(t, ips, 1)
		assert.Equal(t, "10.0.0.5", ips[0].String())
	})

	t.Run("host address masked to network", func(t *testing.T) {
		ips, err := cidrIPs("10.0.0.5/24")
		require.NoError(t, err)
		require.Len(t, ips, 254)
		assert.Equal(t, "10.0.0.1", ips[0].String())
	})

	t.Run("large IPv4 range rejected", func(t *testing.T) {
		_, err := cidrIPs("10.0.0.0/8")
		assert.Error(t, err)
	})

	t.Run("IPv6 range rejected", func(t *testing.T) {
		_, err := cidrIPs("2001:db8::/64")
		assert.Error(t, err)
	})

	t.Run("single IPv6 host allowed", func(t *testing.T) {
		ips, err := cidrIPs("2001:db8::1/128")
		require.NoError(t, err)
		require.Len(t, ips, 1)
	})

	t.Run("invalid cidr", func(t *testing.T) {
		_, err := cidrIPs("not-a-cidr")
		assert.Error(t, err)
	})
}

func TestResolveNetworks(t *testing.T) {
	// Mixes a single IP, a small CIDR, an oversized CIDR (skipped), and garbage
	// (skipped). Only valid, in-bounds addresses should survive.
	addrs := resolveNetworks([]string{
		"1.2.3.4",
		"192.168.0.0/30", // 4 addresses -> 2 usable after trimming
		"10.0.0.0/8",     // too large, skipped
		"garbage",        // skipped
	})

	got := map[string]bool{}
	for _, a := range addrs {
		got[a.String()] = true
	}
	assert.True(t, got["1.2.3.4"])
	assert.True(t, got["192.168.0.1"])
	assert.True(t, got["192.168.0.2"])
	assert.False(t, got["10.0.0.1"], "oversized range must be skipped")
}

func TestHandleTargets(t *testing.T) {
	// "all" expands to the concrete host discovery target.
	assert.Equal(t, []string{connection.DiscoveryHosts},
		handleTargets([]string{connection.DiscoveryAll}))

	// Other target lists pass through unchanged.
	assert.Equal(t, []string{connection.DiscoveryAuto},
		handleTargets([]string{connection.DiscoveryAuto}))
	assert.Equal(t, []string{connection.DiscoveryHosts},
		handleTargets([]string{connection.DiscoveryHosts}))
}

// fakeShodan answers Count from countRes (or countErr) and Host for the IPs in
// hosts. It records every call so tests can tell which path ran.
type fakeShodan struct {
	countRes  models.SearchResult
	countErr  error
	hosts     map[string]bool
	lookups   []string
	countArgs []search.Params
}

func (f *fakeShodan) Host(_ context.Context, p search.HostParams) (models.Host, error) {
	f.lookups = append(f.lookups, p.IP)
	if f.hosts[p.IP] {
		return models.Host{}, nil
	}
	return models.Host{}, errors.New("404 not found")
}

func (f *fakeShodan) Count(_ context.Context, p search.Params) (models.SearchResult, error) {
	f.countArgs = append(f.countArgs, p)
	return f.countRes, f.countErr
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func TestDiscoverAddrs(t *testing.T) {
	t.Run("range listed with one Count call, no host lookups", func(t *testing.T) {
		f := &fakeShodan{countRes: models.SearchResult{
			Total: 5,
			Facets: map[string][]models.Facet{"ip": {
				{Count: 3, Value: "192.0.2.10"},
				{Count: 2, Value: "192.0.2.11"},
			}},
		}}
		got := discoverAddrs(context.Background(), f, []string{"192.0.2.0/24"})
		assert.ElementsMatch(t, []string{"192.0.2.10", "192.0.2.11"}, addrStrings(got))
		assert.Empty(t, f.lookups)
		require.Len(t, f.countArgs, 1)
		assert.Contains(t, f.countArgs[0].Query.String(), "net:192.0.2.0/24")
		// a /24 asks for 256 IPs, not the plan-wide cap
		assert.Equal(t, []string{"ip:256"}, f.countArgs[0].Facets)
	})

	t.Run("partial facet falls back to host lookups", func(t *testing.T) {
		f := &fakeShodan{
			countRes: models.SearchResult{
				Total:  10, // the facet only accounts for 3
				Facets: map[string][]models.Facet{"ip": {{Count: 3, Value: "192.0.2.1"}}},
			},
			hosts: map[string]bool{"192.0.2.2": true},
		}
		got := discoverAddrs(context.Background(), f, []string{"192.0.2.0/30"})
		assert.Equal(t, []string{"192.0.2.2"}, addrStrings(got))
		assert.Equal(t, []string{"192.0.2.1", "192.0.2.2"}, f.lookups)
	})

	t.Run("Count error falls back to host lookups", func(t *testing.T) {
		f := &fakeShodan{countErr: errors.New("403 access denied"), hosts: map[string]bool{"192.0.2.1": true}}
		got := discoverAddrs(context.Background(), f, []string{"192.0.2.0/30"})
		assert.Equal(t, []string{"192.0.2.1"}, addrStrings(got))
	})

	t.Run("outside, network and broadcast addresses are dropped", func(t *testing.T) {
		f := &fakeShodan{countRes: models.SearchResult{
			Total: 4,
			Facets: map[string][]models.Facet{"ip": {
				{Count: 1, Value: "192.0.2.5"},
				{Count: 1, Value: "198.51.100.5"},
				{Count: 1, Value: "192.0.2.0"},
				{Count: 1, Value: "192.0.2.255"},
			}},
		}}
		got := discoverAddrs(context.Background(), f, []string{"192.0.2.0/24"})
		assert.Equal(t, []string{"192.0.2.5"}, addrStrings(got))
	})

	t.Run("small IPv6 range", func(t *testing.T) {
		f := &fakeShodan{countRes: models.SearchResult{
			Total: 2,
			Facets: map[string][]models.Facet{"ip": {
				{Count: 1, Value: "2001:db8::5"},
				{Count: 1, Value: "2001:db8::ff"}, // last address of the /120
			}},
		}}
		got := discoverAddrs(context.Background(), f, []string{"2001:db8::/120"})
		assert.Equal(t, []string{"2001:db8::5"}, addrStrings(got))
	})

	t.Run("single IPs and oversized ranges keep their old handling", func(t *testing.T) {
		f := &fakeShodan{hosts: map[string]bool{"203.0.113.7": true}}
		got := discoverAddrs(context.Background(), f, []string{"203.0.113.7", "203.0.113.8", "10.0.0.0/8"})
		assert.Equal(t, []string{"203.0.113.7"}, addrStrings(got))
		assert.Empty(t, f.countArgs, "oversized range must not be searched")
		assert.Equal(t, []string{"203.0.113.7", "203.0.113.8"}, f.lookups)
	})
}

func TestInitShodanApiPlan(t *testing.T) {
	t.Run("credits and limits", func(t *testing.T) {
		// Synthetic: the shape is the api-info answer in the Shodan API
		// documentation, with distinct numbers.
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{"/api-info": {200, `{
			"scan_credits": 80, "query_credits": 75, "monitored_ips": 19, "unlocked_left": 74,
			"usage_limits": {"scan_credits": 100, "query_credits": 200, "monitored_ips": -1},
			"plan": "dev", "https": false, "unlocked": true, "telnet": false}`}})
		args, _, err := initShodanApiPlan(runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, int64(80), args["scanCredits"].Value)
		assert.Equal(t, int64(75), args["queryCredits"].Value)
		assert.Equal(t, int64(19), args["monitoredIps"].Value)
		assert.Equal(t, int64(100), args["scanCreditsLimit"].Value)
		assert.Equal(t, int64(200), args["queryCreditsLimit"].Value)
		assert.Equal(t, int64(-1), args["monitoredIpsLimit"].Value)
	})

	t.Run("limits not reported are null", func(t *testing.T) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{"/api-info": {200, `{"plan": "oss", "query_credits": 0, "usage_limits": {"scan_credits": 0}}`}})
		args, _, err := initShodanApiPlan(runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, int64(0), args["scanCreditsLimit"].Value)
		assert.Nil(t, args["queryCreditsLimit"].Value)
		assert.Nil(t, args["monitoredIpsLimit"].Value)
	})

	t.Run("refused", func(t *testing.T) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{"/api-info": {403, `{"error": "Access denied"}`}})
		_, _, err := initShodanApiPlan(runtime, map[string]*llx.RawData{})
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}

func TestShodanAlerts(t *testing.T) {
	alerts := func(t *testing.T, answer fakeAnswer) (*mqlShodan, error) {
		runtime, _ := fakeRuntime(t, map[string]fakeAnswer{"/shodan/alert/info": answer})
		res, err := CreateResource(runtime, "shodan", map[string]*llx.RawData{})
		require.NoError(t, err)
		root := res.(*mqlShodan)
		return root, root.GetAlerts().Error
	}

	t.Run("alerts without their notification targets", func(t *testing.T) {
		// Synthetic: the first alert has the shape in the Shodan API
		// documentation; the second adds triggers, an end and a notifier.
		root, err := alerts(t, fakeAnswer{200, `[
			{"name": "DNS Alert", "created": "2021-01-27T03:44:22.989000", "triggers": {}, "has_triggers": false,
				"expires": 0, "notify": {}, "expiration": null, "filters": {"ip": ["203.0.113.7", "198.51.100.0/24"]},
				"notifiers": [], "id": "OYPRB8IR9Z35AZPR", "size": 257},
			{"name": "Office", "created": "2021-01-27T03:42:50.908000", "triggers": {"vulnerable": {}, "new_service": {"ignore": [{"ip": "203.0.113.7", "port": 53}]}},
				"has_triggers": true, "expires": 86400, "expiration": "2021-01-28T03:42:50.908000", "filters": {"ip": ["203.0.113.8"]},
				"notifiers": [{"id": "n1", "provider": "slack", "args": {"webhook_url": "https://hooks.example.com/TOPSECRET"}}],
				"id": "RIO8WNQZMI4ZQXW6", "size": 1}]`})
		require.NoError(t, err)
		require.Len(t, root.Alerts.Data, 2)

		first := root.Alerts.Data[0].(*mqlShodanAlert)
		assert.Equal(t, "OYPRB8IR9Z35AZPR", first.Id.Data)
		assert.Equal(t, "DNS Alert", first.Name.Data)
		assert.Equal(t, []any{"203.0.113.7", "198.51.100.0/24"}, first.Networks.Data)
		assert.Empty(t, first.Triggers.Data)
		assert.Equal(t, 2021, first.CreatedAt.Data.Year())
		assert.True(t, first.ExpiresAt.IsNull())

		second := root.Alerts.Data[1].(*mqlShodanAlert)
		assert.Equal(t, []any{"new_service", "vulnerable"}, second.Triggers.Data)
		assert.Equal(t, 28, second.ExpiresAt.Data.Day())
		assert.NotContains(t, fmt.Sprint(second.Id.Data, second.Name.Data, second.Networks.Data, second.Triggers.Data), "TOPSECRET")
	})

	t.Run("no alerts", func(t *testing.T) {
		root, err := alerts(t, fakeAnswer{200, `[]`})
		require.NoError(t, err)
		assert.False(t, root.Alerts.IsNull())
		assert.Empty(t, root.Alerts.Data)
	})

	t.Run("refused", func(t *testing.T) {
		_, err := alerts(t, fakeAnswer{403, `{"error": "Access denied"}`})
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}
