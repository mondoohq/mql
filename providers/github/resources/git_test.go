// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCommitAuthorDate(t *testing.T) {
	// Measured: author date of mondoohq/mql commit 5ea251258b, read with
	// `git log --format=%aI` on 2026-12-09.
	var dated github.Commit
	require.NoError(t, json.Unmarshal([]byte(`{
		"author": {"name": "a", "email": "a@example.com", "date": "2026-12-09T11:35:41-08:00"}
	}`), &dated))
	got := commitAuthorDate(dated.GetAuthor())
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2026, 12, 9, 19, 35, 41, 0, time.UTC)))

	// Synthetic: an identity without a date; no target showed this.
	var undated github.Commit
	require.NoError(t, json.Unmarshal([]byte(`{
		"author": {"name": "a", "email": "a@example.com"}
	}`), &undated))
	assert.Nil(t, commitAuthorDate(undated.GetAuthor()), "an absent date is null, not year 1")

	// Synthetic: a commit without a committer identity; no target showed this.
	assert.Nil(t, commitAuthorDate(undated.GetCommitter()), "an absent identity has no date")

	// Synthetic: a zero timestamp; no target showed this.
	assert.Nil(t, commitAuthorDate(&github.CommitAuthor{Date: &github.Timestamp{}}))
}
