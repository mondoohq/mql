// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
