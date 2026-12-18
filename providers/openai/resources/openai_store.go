// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// openai.memoryStore

func memoryStoreArgs(s openai.MemoryStore) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(s.ID),
		"id":        llx.StringData(s.ID),
		"name":      llx.StringDataPtr(emptyToNil(s.Name)),
		"metadata":  stringMapData(s.Metadata),
		"createdAt": llx.TimeDataPtr(unixToNullableTime(s.CreatedAt)),
	}
}

func (r *mqlOpenai) memoryStores() ([]any, error) {
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.memoryStores")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.MemoryStores.ListAutoPaging(context.Background(), openai.BetaAgentMemoryStoreListParams{Limit: openai.Int(100)}),
		func(s openai.MemoryStore) string { return s.ID },
		func(s openai.MemoryStore) error {
			mqlStore, err := CreateResource(r.MqlRuntime, "openai.memoryStore", memoryStoreArgs(s))
			if err != nil {
				return err
			}
			res = append(res, mqlStore)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "memory store list")
	}
	return res, nil
}

// memoryStoreNoteArgs maps the metadata of a note. The note content is not
// read: it is whatever an agent chose to remember, and can hold anything a
// conversation carried.
func memoryStoreNoteArgs(storeID string, n openai.MemoryNoteMetadata) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(storeID + "/note/" + n.ID),
		"id":        llx.StringData(n.ID),
		"path":      llx.StringData(n.Path),
		"revision":  llx.IntData(n.Revision),
		"createdAt": llx.TimeDataPtr(unixToNullableTime(n.CreatedAt)),
		"updatedAt": llx.TimeDataPtr(unixToNullableTime(n.UpdatedAt)),
	}
}

func (r *mqlOpenaiMemoryStore) notes() ([]any, error) {
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.memoryStore.notes")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.MemoryStores.Notes.ListAutoPaging(context.Background(), r.Id.Data, openai.BetaAgentMemoryStoreNoteListParams{Limit: openai.Int(100)}),
		func(n openai.MemoryNoteMetadata) string { return n.ID },
		func(n openai.MemoryNoteMetadata) error {
			mqlNote, err := CreateResource(r.MqlRuntime, "openai.memoryStore.note", memoryStoreNoteArgs(r.Id.Data, n))
			if err != nil {
				return err
			}
			res = append(res, mqlNote)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "notes of memory store "+r.Id.Data)
	}
	return res, nil
}

// resolveMemoryStore finds the memory store with the given id in the project
// memory store list. A deleted store leaves its id behind on the agent tools
// that named it, so a miss is (nil, nil) for the caller to null.
func resolveMemoryStore(runtime *plugin.Runtime, storeID string) (*mqlOpenaiMemoryStore, error) {
	if storeID == "" {
		return nil, nil
	}
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	stores := root.GetMemoryStores()
	if stores.Error != nil {
		return nil, stores.Error
	}
	for i := range stores.Data {
		s, ok := stores.Data[i].(*mqlOpenaiMemoryStore)
		if ok && s.Id.Data == storeID {
			return s, nil
		}
	}
	return nil, nil
}

// openai.historyStore

func historyStoreArgs(s openai.HistoryStore) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(s.ID),
		"id":        llx.StringData(s.ID),
		"name":      llx.StringDataPtr(emptyToNil(s.Name)),
		"metadata":  stringMapData(s.Metadata),
		"createdAt": llx.TimeDataPtr(unixToNullableTime(s.CreatedAt)),
	}
}

func (r *mqlOpenai) historyStores() ([]any, error) {
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.historyStores")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.HistoryStores.ListAutoPaging(context.Background(), openai.BetaAgentHistoryStoreListParams{Limit: openai.Int(100)}),
		func(s openai.HistoryStore) string { return s.ID },
		func(s openai.HistoryStore) error {
			mqlStore, err := CreateResource(r.MqlRuntime, "openai.historyStore", historyStoreArgs(s))
			if err != nil {
				return err
			}
			res = append(res, mqlStore)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "history store list")
	}
	return res, nil
}

// sessions lists the sessions the store indexes. The list endpoint returns
// full session objects, so each is built the same way as a session from the
// project session list and shares its cache entry.
func (r *mqlOpenaiHistoryStore) sessions() ([]any, error) {
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.historyStore.sessions")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.HistoryStores.Sessions.ListAutoPaging(context.Background(), r.Id.Data, openai.BetaAgentHistoryStoreSessionListParams{Limit: openai.Int(100)}),
		func(s openai.AgentSession) string { return s.ID },
		func(s openai.AgentSession) error {
			mqlSession, err := newAgentSession(r.MqlRuntime, s)
			if err != nil {
				return err
			}
			res = append(res, mqlSession)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "sessions of history store "+r.Id.Data)
	}
	return res, nil
}

// resolveHistoryStore finds the history store with the given id in the
// project history store list. A miss is (nil, nil) for the caller to null.
func resolveHistoryStore(runtime *plugin.Runtime, storeID string) (*mqlOpenaiHistoryStore, error) {
	if storeID == "" {
		return nil, nil
	}
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	stores := root.GetHistoryStores()
	if stores.Error != nil {
		return nil, stores.Error
	}
	for i := range stores.Data {
		s, ok := stores.Data[i].(*mqlOpenaiHistoryStore)
		if ok && s.Id.Data == storeID {
			return s, nil
		}
	}
	return nil, nil
}
