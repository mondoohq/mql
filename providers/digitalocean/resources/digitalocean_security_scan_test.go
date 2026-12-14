// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsRealScan(t *testing.T) {
	// Shape the latest-scan endpoint returns for an account that has never
	// enabled CSPM: no ID, only a status.
	var placeholder godo.Scan
	require.NoError(t, json.Unmarshal([]byte(`{"status":"CSPM_NOT_ENABLED"}`), &placeholder))
	assert.False(t, isRealScan(&placeholder))

	var completed godo.Scan
	require.NoError(t, json.Unmarshal([]byte(`{"id":"00000000-0000-0000-0000-000000000001","status":"COMPLETED"}`), &completed))
	assert.True(t, isRealScan(&completed))

	assert.False(t, isRealScan(nil))
}

func TestURNTarget(t *testing.T) {
	// Synthetic: URN shapes from the DigitalOcean URN reference; the live
	// scan had no findings.
	cases := []struct {
		urn, kind, id string
	}{
		{"do:droplet:12345", "droplet", "12345"},
		{"do:dbaas:11111111-2222-4333-8444-555555555555", "dbaas", "11111111-2222-4333-8444-555555555555"},
		{"do:kubernetes:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "kubernetes", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"},
		{"do:space:bucket:with:colons", "space", "bucket:with:colons"},
		{"do:droplet:", "", ""},
		{"arn:aws:s3:::bucket", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		kind, id := urnTarget(c.urn)
		assert.Equal(t, c.kind, kind, c.urn)
		assert.Equal(t, c.id, id, c.urn)
	}
}

func TestScanAffectedResourceArgs(t *testing.T) {
	// Synthetic: an affected Droplet in the API shape; the live scan had no
	// findings.
	var a godo.AffectedResource
	require.NoError(t, json.Unmarshal([]byte(`{"urn":"do:droplet:12345","name":"web-1","type":"Droplet"}`), &a))

	args, err := scanAffectedResourceArgs("scan-1", "rule-1", &a)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.securityScan.affectedResource/scan-1/rule-1/do:droplet:12345", args["__id"].Value)
	assert.Equal(t, "do:droplet:12345", args["urn"].Value)
	assert.Equal(t, "web-1", args["name"].Value)
	assert.Equal(t, "Droplet", args["type"].Value)
}
