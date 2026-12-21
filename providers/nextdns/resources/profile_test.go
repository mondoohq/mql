// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: security, privacy and settings of a NextDNS profile, NextDNS API,
// 2026-12-10, with the switches that read false there flipped to true where
// noted so each mapping is tested in the direction that matters.
func TestProfileDetailDecode(t *testing.T) {
	raw := `{"data":{"id":"abc123","name":"home",
	  "security":{"threatIntelligenceFeeds":true,"dga":false,"idnHomographs":false,"typosquatting":false,
	    "algorithmicallyGeneratedDomains":true,"newlyActiveDomains":true,"freeHostingDomains":true,
	    "tunnelingEndpoints":true,"untrustedCertificates":true,"decentralizedWebGateways":true,
	    "highRiskTlds":true,"parking":true,"csam":true,"tlds":[]},
	  "privacy":{"disguisedTrackers":true,"rotatingAdDomains":true,"allowAffiliate":true},
	  "settings":{"logs":{"enabled":true,"drop":{"ip":false,"domain":false},"retention":63072000,"location":"us"},
	    "blockPage":{"enabled":false},"performance":{"ecs":false,"cacheBoost":false,"cnameFlattening":false},
	    "bav":true,"web3":false,"csam":true}}}`
	var resp profileDetailResponse
	require.NoError(t, json.Unmarshal([]byte(raw), &resp))
	s := resp.Data.Security
	// Synthetic flips: the measured profile has every one of these off.
	assert.True(t, s.AlgorithmicallyGeneratedDomains)
	assert.True(t, s.NewlyActiveDomains)
	assert.True(t, s.FreeHostingDomains)
	assert.True(t, s.TunnelingEndpoints)
	assert.True(t, s.UntrustedCertificates)
	assert.True(t, s.DecentralizedWebGateways)
	assert.True(t, s.HighRiskTlds)
	assert.True(t, resp.Data.Privacy.RotatingAdDomains)
	assert.True(t, resp.Data.Settings.Bav)
	// Measured: the retired switch reads false next to its replacement.
	assert.False(t, s.Dga)
	assert.True(t, resp.Data.Settings.Csam)
}

func TestRecreationWindowArgs(t *testing.T) {
	// Measured shape: recreation times of a NextDNS profile, 2026-12-10.
	// Synthetic: only three weekdays set, given out of order, plus one key the
	// API does not use today.
	var times map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"sunday":{"start":"10:00:00","end":"12:00:00"},
	  "monday":{"start":"08:30:00","end":"20:00:00"},"wednesday":{"start":"18:00:00","end":"20:30:00"},
	  "holiday":{"start":"09:00:00","end":"21:00:00"}}`), &times))

	windows := recreationWindowArgs("abc123", times)
	require.Len(t, windows, 4)
	days := []string{}
	for _, w := range windows {
		days = append(days, w["day"].Value.(string))
	}
	assert.Equal(t, []string{"monday", "wednesday", "sunday", "holiday"}, days)
	assert.Equal(t, "abc123/recreation/monday", windows[0]["__id"].Value)
	assert.Equal(t, "08:30:00", windows[0]["start"].Value)
	assert.Equal(t, "20:00:00", windows[0]["end"].Value)

	assert.Empty(t, recreationWindowArgs("abc123", nil))
}

func TestRoleOf(t *testing.T) {
	// Synthetic: a profile list with an owned and a shared profile.
	var resp profilesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"data":[{"id":"aaa111","role":"owner","name":"home"},
	  {"id":"bbb222","role":"viewer","name":null}]}`), &resp))

	role, ok := roleOf(resp.Data, "bbb222")
	assert.True(t, ok)
	assert.Equal(t, "viewer", role)

	_, ok = roleOf(resp.Data, "ccc333")
	assert.False(t, ok)
}

func TestSecurityPreviewProtectionsDecode(t *testing.T) {
	// Synthetic: follows the security settings documented at docs.nextdns.io
	// (profiles/settings), with each preview protection on and the retired
	// googleSafeBrowsing switch reading false as the API reports it.
	var resp profileDetailResponse
	require.NoError(t, json.Unmarshal([]byte(`{"data":{"id":"abc123","security":{
	  "dataDropServices":true,"residentialHosting":true,"dnsPayloadDelivery":true,"googleSafeBrowsing":false}}}`), &resp))
	s := resp.Data.Security
	assert.True(t, s.DataDropServices)
	assert.True(t, s.ResidentialHosting)
	assert.True(t, s.DNSPayloadDelivery)
	assert.False(t, s.GoogleSafeBrowsing)

	// Synthetic: a response from before the preview protections existed.
	var old profileDetailResponse
	require.NoError(t, json.Unmarshal([]byte(`{"data":{"id":"abc123","security":{"threatIntelligenceFeeds":true}}}`), &old))
	assert.False(t, old.Data.Security.DataDropServices)
}

func TestFetchMembers(t *testing.T) {
	// Synthetic: follows the GET /profiles/:id/access response documented at
	// docs.nextdns.io (profiles/sharing): an accepted editor and a pending viewer.
	t.Run("owner reads the list", func(t *testing.T) {
		var path string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			_, _ = w.Write([]byte(`{"data":[{"email":"sam@example.com","role":"editor","pending":false},
			  {"email":"alex@example.com","role":"viewer","pending":true}]}`))
		}))
		defer srv.Close()

		members, err := fetchMembers(testConn(t, srv.URL, nil), "abc123")
		require.NoError(t, err)
		assert.Equal(t, "/profiles/abc123/access", path)
		require.Len(t, members, 2)
		assert.Equal(t, memberData{Email: "sam@example.com", Role: "editor", Pending: false}, members[0])
		assert.Equal(t, memberData{Email: "alex@example.com", Role: "viewer", Pending: true}, members[1])

		a, b := memberArgs("abc123", members[0]), memberArgs("abc123", members[1])
		assert.Equal(t, "abc123/member/sam@example.com", a["__id"].Value)
		assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
		assert.Equal(t, true, b["pending"].Value)
	})

	// Synthetic: the documented 403 insufficientRole a non-owner gets.
	t.Run("non-owner is refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":[{"code":"insufficientRole"}]}`))
		}))
		defer srv.Close()

		members, err := fetchMembers(testConn(t, srv.URL, nil), "abc123")
		assert.Nil(t, members)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "got %v", err)
	})
}
