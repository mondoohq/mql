// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
)

// Measured: GET https://huggingface.co/api/spaces/hardware, 2026-12-03 (three
// of 21 flavors; every flavor was priced per minute).
func TestPricesPerMinute(t *testing.T) {
	zero, upgrade, a100 := 0.0, 0.0005, 0.333333
	prices := pricesPerMinute([]hfmodels.SpaceHardwareFlavor{
		{Name: "cpu-basic", UnitCostUSD: &zero, UnitLabel: "minute"},
		{Name: "cpu-upgrade", UnitCostUSD: &upgrade, UnitLabel: "minute"},
		{Name: "a100x8", UnitCostUSD: &a100, UnitLabel: "minute"},
		// Synthetic: a flavor priced per hour and one without a price; no
		// target showed either.
		{Name: "future-hourly", UnitCostUSD: &a100, UnitLabel: "hour"},
		{Name: "unpriced", UnitLabel: "minute"},
	})
	assert.Equal(t, map[string]float64{"cpu-basic": 0, "cpu-upgrade": 0.0005, "a100x8": 0.333333}, prices)
	_, hourly := prices["future-hourly"]
	assert.False(t, hourly, "an hourly price must not read as a per-minute one")
}

// Synthetic: secrets shaped after GET /api/spaces/{namespace}/{repo}/secrets in
// the Hub OpenAPI document; no live account was checked.
func TestSpaceSecretArgs(t *testing.T) {
	args := spaceSecretArgs("acme/demo", hfmodels.SpaceSecret{Key: "OPENAI_API_KEY", Description: "chat backend", UpdatedAt: "2026-05-01T10:00:00.000Z"})
	assert.Equal(t, "OPENAI_API_KEY", args["name"].Value)
	assert.Equal(t, "chat backend", args["description"].Value)
	assert.Equal(t, new(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)), args["updatedAt"].Value)
	assert.NotEqual(t, args["__id"].Value, spaceSecretArgs("acme/other", hfmodels.SpaceSecret{Key: "OPENAI_API_KEY"})["__id"].Value)

	bare := spaceSecretArgs("acme/demo", hfmodels.SpaceSecret{Key: "HF_TOKEN"})
	assert.Nil(t, bare["description"].Value)
	assert.Nil(t, bare["updatedAt"].Value)
}

func TestRepoCardArgs(t *testing.T) {
	// Synthetic: a repository without a card reads an empty card, and one
	// outside any resource group reads null for both group fields.
	assert.Equal(t, map[string]any{}, cardDataArg(nil).Value)
	assert.Nil(t, resourceGroupIDArg(nil).Value)
	assert.Nil(t, resourceGroupNameArg(nil).Value)

	// Measured: cardData of the openai/gsm8k dataset, 2026-12-03 (trimmed).
	cd := map[string]any{"license": []any{"mit"}, "pretty_name": "Grade School Math 8K"}
	assert.Equal(t, cd, cardDataArg(cd).Value)

	// Synthetic: a repository in a resource group.
	rg := &hfmodels.ResourceGroup{ID: "6650b7e5d2a1c3f4e5a6b7c8", Name: "research"}
	assert.Equal(t, "6650b7e5d2a1c3f4e5a6b7c8", resourceGroupIDArg(rg).Value)
	assert.Equal(t, "research", resourceGroupNameArg(rg).Value)
}
