// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWellarchitectedRiskCounts(t *testing.T) {
	// Synthetic: an answer that leaves out the risks without a question; no target showed this.
	assert.Equal(t, map[string]any{
		"HIGH": int64(0), "MEDIUM": int64(2), "NONE": int64(0), "UNANSWERED": int64(56), "NOT_APPLICABLE": int64(0),
	}, wellarchitectedRiskCounts(map[string]int32{"MEDIUM": 2, "UNANSWERED": 56}).Value)
	// Measured: `aws wellarchitected get-workload` after all questions were marked as out of scope, eu-west-3, 2026-12-29.
	assert.Equal(t, map[string]any{
		"HIGH": int64(0), "MEDIUM": int64(0), "NONE": int64(0), "UNANSWERED": int64(0), "NOT_APPLICABLE": int64(57),
	}, wellarchitectedRiskCounts(map[string]int32{"UNANSWERED": 0, "HIGH": 0, "MEDIUM": 0, "NONE": 0, "NOT_APPLICABLE": 57}).Value)
	assert.Nil(t, wellarchitectedRiskCounts(nil).Value, "no counts is not the same as no risk")
}
