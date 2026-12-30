// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoscaleTemplateArgs(t *testing.T) {
	// Synthetic: a pool template in the API shape; the live account has no
	// autoscale pools.
	raw := `{"size":"s-1vcpu-1gb","region":"nyc3","image":"ubuntu-24-04-x64","tags":["web"],"ssh_keys":["3b:16:e4:bf:8b:00:8b:b8:59:8c:a9:d3:f0:19:45:fa"],"vpc_uuid":"11111111-2222-4333-8444-555555555555","with_droplet_agent":true,"project_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","ipv6":true,"user_data":"#!/bin/sh\nexport TOKEN=not-a-real-secret","public_networking":false}`
	var tpl godo.DropletAutoscaleResourceTemplate
	require.NoError(t, json.Unmarshal([]byte(raw), &tpl))

	args, err := autoscaleTemplateArgs("pool-1", &tpl)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.dropletAutoscalePool.template/pool-1", args["__id"].Value)
	assert.Equal(t, "s-1vcpu-1gb", args["size"].Value)
	assert.Equal(t, "nyc3", args["region"].Value)
	assert.Equal(t, "ubuntu-24-04-x64", args["image"].Value)
	assert.Equal(t, []any{"web"}, args["tags"].Value)
	assert.Equal(t, true, args["ipv6"].Value)
	assert.Equal(t, false, args["publicNetworking"].Value)
	assert.Equal(t, true, args["withDropletAgent"].Value)
	assert.Equal(t, true, args["userDataConfigured"].Value)
	for k, v := range args {
		assert.NotContains(t, fmt.Sprint(v.Value), "not-a-real-secret", "field %s must not carry user data", k)
	}

	// Synthetic: a template that leaves public networking unset reads null.
	tpl.PublicNetworking = nil
	args, err = autoscaleTemplateArgs("pool-1", &tpl)
	require.NoError(t, err)
	assert.Nil(t, args["publicNetworking"].Value)

	// Synthetic: a template without a script, and one whose script is only
	// whitespace, have no user data to review; no target showed this.
	for _, script := range []string{"", " \n\t"} {
		tpl.UserData = script
		args, err = autoscaleTemplateArgs("pool-1", &tpl)
		require.NoError(t, err)
		assert.Equal(t, false, args["userDataConfigured"].Value, "script %q", script)
	}
}

func TestTemplateImageID(t *testing.T) {
	// Synthetic: a template names a public image by slug or a custom image by
	// numeric id; no target showed this.
	id, ok := templateImageID("123456789")
	assert.True(t, ok)
	assert.Equal(t, 123456789, id)
	for _, s := range []string{"ubuntu-24-04-x64", "", "0", "-5"} {
		_, ok := templateImageID(s)
		assert.False(t, ok, s)
	}
}

func TestAutoscaleHistoryArgs(t *testing.T) {
	// Synthetic: a failed scale-up event in the API shape; the live account
	// has no autoscale pools.
	raw := `{"history_event_id":"11111111-2222-4333-8444-555555555555","current_instance_count":2,"desired_instance_count":3,"reason":"CONFIGURATION_CHANGE","status":"error","error_reason":"quota exceeded","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:02:00Z"}`
	var e godo.DropletAutoscaleHistoryEvent
	require.NoError(t, json.Unmarshal([]byte(raw), &e))

	args, err := autoscaleHistoryArgs("pool-1", &e)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.dropletAutoscalePool.historyEvent/pool-1/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", args["id"].Value)
	assert.Equal(t, int64(2), args["currentInstanceCount"].Value)
	assert.Equal(t, int64(3), args["desiredInstanceCount"].Value)
	assert.Equal(t, "CONFIGURATION_CHANGE", args["reason"].Value)
	assert.Equal(t, "error", args["status"].Value)
	assert.Equal(t, "quota exceeded", args["errorReason"].Value)
	assertRawTime(t, "2026-12-01T10:00:00Z", args["createdAt"], "createdAt")
	assertRawTime(t, "2026-12-01T10:02:00Z", args["updatedAt"], "updatedAt")

	e.ErrorReason = ""
	args, err = autoscaleHistoryArgs("pool-1", &e)
	require.NoError(t, err)
	assert.Nil(t, args["errorReason"].Value, "a successful event has no error reason")
}

func TestAutoscaleTemplateDict(t *testing.T) {
	// Synthetic: the deprecated dict must not carry the user data script
	// either, only whether there is one.
	dict := autoscaleTemplateDict(&godo.DropletAutoscaleResourceTemplate{
		Size:     "s-1vcpu-1gb",
		Region:   "nyc3",
		Tags:     []string{"web"},
		UserData: "#!/bin/sh\nexport TOKEN=not-a-real-secret\n",
	})
	assert.Equal(t, "s-1vcpu-1gb", dict["size"])
	assert.Equal(t, []any{"web"}, dict["tags"])
	assert.Equal(t, true, dict["userDataConfigured"])
	assert.NotContains(t, dict, "userData")
	assert.NotContains(t, fmt.Sprint(dict), "not-a-real-secret")
	assert.NotContains(t, dict, "publicNetworking", "unset stays absent")

	// Synthetic: no script, and no template at all.
	assert.Equal(t, false, autoscaleTemplateDict(&godo.DropletAutoscaleResourceTemplate{})["userDataConfigured"])
	assert.Empty(t, autoscaleTemplateDict(nil))
}
