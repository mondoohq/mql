// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/newrelic/newrelic-client-go/v2/pkg/nrqldroprules"
	"github.com/stretchr/testify/assert"
)

// dropRuleWith builds a drop rule around the SDK's embedded record. The SDK
// models Creator as a value rather than a pointer, so "no creator object" is a
// zero-valued struct rather than nil.
func dropRuleWith(creatorID, createdBy int) apiDropRule {
	return apiDropRule{NRQLDropRulesDropRule: nrqldroprules.NRQLDropRulesDropRule{
		Creator:   apiUserRef{ID: creatorID},
		CreatedBy: createdBy,
	}}
}

// Synthetic: creator object present, absent, and absent with a numeric
// createdBy; no live account showed this.
func TestDropRuleCreatorID(t *testing.T) {
	assert.Equal(t, "1001", dropRuleCreatorID(dropRuleWith(1001, 1001)))
	// A rule registered by a system carries no creator object but still reports
	// the numeric id, so the fallback keeps the attribution.
	assert.Equal(t, "1001", dropRuleCreatorID(dropRuleWith(0, 1001)))
	assert.Equal(t, "", dropRuleCreatorID(apiDropRule{}))
}
