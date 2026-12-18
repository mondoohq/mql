// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

func TestMemoryStoreArgs(t *testing.T) {
	// Synthetic: shape of the SDK's MemoryStore; no project with memory
	// stores was available.
	s := decodeJSON[openai.MemoryStore](t, `{"object": "agent.memory_store", "id": "mem_0001", "name": "support notes", "metadata": {"team": "support"}, "created_at": 1730419200}`)
	args := memoryStoreArgs(s)
	assert.Equal(t, "mem_0001", args["__id"].Value)
	assert.Equal(t, "support notes", args["name"].Value)
	assert.Equal(t, map[string]any{"team": "support"}, args["metadata"].Value)
	assert.Equal(t, int64(1730419200), timeValue(t, args, "createdAt").Unix())

	unnamed := memoryStoreArgs(decodeJSON[openai.MemoryStore](t, `{"id": "mem_0002", "name": "", "metadata": null, "created_at": 0}`))
	assertNullFields(t, unnamed, "name", "metadata", "createdAt")
}

func TestMemoryStoreNoteArgs(t *testing.T) {
	// Synthetic: shape of the SDK's MemoryNoteMetadata. Two stores can hold
	// notes with the same id, so the store scopes the cache key.
	n := decodeJSON[openai.MemoryNoteMetadata](t, `{"id": "note_1", "path": "customers/acme.md", "revision": 4, "created_at": 1730419200, "updated_at": 1730505600}`)
	args := memoryStoreNoteArgs("mem_0001", n)
	assert.Equal(t, "mem_0001/note/note_1", args["__id"].Value)
	assert.Equal(t, "note_1", args["id"].Value)
	assert.Equal(t, "customers/acme.md", args["path"].Value)
	assert.Equal(t, int64(4), args["revision"].Value)
	assert.Equal(t, int64(1730505600), timeValue(t, args, "updatedAt").Unix())
	assert.NotEqual(t, args["__id"].Value, memoryStoreNoteArgs("mem_0002", n)["__id"].Value)
}

func TestHistoryStoreArgs(t *testing.T) {
	// Synthetic: shape of the SDK's HistoryStore.
	s := decodeJSON[openai.HistoryStore](t, `{"object": "agent.history_store", "id": "hist_0001", "name": "triage", "metadata": {}, "created_at": 1730419200}`)
	args := historyStoreArgs(s)
	assert.Equal(t, "hist_0001", args["__id"].Value)
	assert.Equal(t, "triage", args["name"].Value)
	assert.Equal(t, map[string]any{}, args["metadata"].Value)
}
