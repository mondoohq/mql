// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsEnterprise(t *testing.T) {
	// Synthetic: testdata/agent-self-open.json, shaped after the Consul 1.20.1
	// Community Edition self report (VersionMetadata "", Version "1.20.1")
	assert.False(t, loadAgentSelf(t, "agent-self-open.json").isEnterprise())

	// Synthetic: Enterprise builds report the "ent" metadata; no Enterprise
	// agent was available to capture
	ent := &agentSelf{}
	ent.DebugConfig.VersionMetadata = "ent"
	assert.True(t, ent.isEnterprise())

	suffixed := &agentSelf{}
	suffixed.Config.Version = "1.20.1+ent"
	assert.True(t, suffixed.isEnterprise())

	var missing *agentSelf
	assert.False(t, missing.isEnterprise())
}
