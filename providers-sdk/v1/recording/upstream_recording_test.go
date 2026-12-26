// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package recording

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/status"
)

// fakeExplorer has the asset and one file. It fails every read while err is set.
type fakeExplorer struct {
	ResourcesExplorer
	err   error
	calls int
}

func (f *fakeExplorer) GetResourcesData(_ context.Context, req *EntityResourcesReq) (*EntityResourcesRes, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	res := &EntityResourcesRes{}
	switch req.Resources[0].Resource + req.Resources[0].Id {
	case "asset":
		res.Resources = []*llx.ResourceRecording{{Resource: "asset", Fields: map[string]*llx.Result{"name": llx.StringData("web").Result()}}}
	case "file/f":
		res.Resources = []*llx.ResourceRecording{{Resource: "file", Id: "/f", Fields: map[string]*llx.Result{"exists": llx.BoolTrue.Result()}}}
	}
	return res, nil
}

// Synthetic: the answers of an upstream service that fails at times.
func TestUpstreamRecordingFailedRead(t *testing.T) {
	service := &fakeExplorer{}
	r, err := NewUpstreamRecording(t.Context(), service, "asset-mrn")
	require.NoError(t, err)

	service.err = errors.New("connection reset")
	data, ok := r.GetData(llx.AssetRecordingLookup{}, "file", "/f", "exists")
	require.True(t, ok)
	require.ErrorIs(t, data.Error, service.err)
	_, err = r.ReadResource("file", "/f")
	require.ErrorIs(t, err, service.err)
	_, ok = r.GetResource(llx.AssetRecordingLookup{}, "file", "/f")
	assert.False(t, ok)

	service.err = nil
	data, ok = r.GetData(llx.AssetRecordingLookup{}, "file", "/f", "exists")
	require.True(t, ok, "a failed read is not kept")
	require.NoError(t, data.Error)
	assert.Equal(t, true, data.Value)
}

func TestUpstreamRecordingMissingResource(t *testing.T) {
	for name, answer := range map[string]error{
		"empty answer":    nil,
		"not found error": status.Error(codes.NotFound, "no such resource"),
	} {
		t.Run(name, func(t *testing.T) {
			service := &fakeExplorer{}
			r, err := NewUpstreamRecording(t.Context(), service, "asset-mrn")
			require.NoError(t, err)

			service.err = answer
			service.calls = 0
			for range 2 {
				_, ok := r.GetResource(llx.AssetRecordingLookup{}, "file", "/missing")
				assert.False(t, ok)
				_, ok = r.GetData(llx.AssetRecordingLookup{}, "file", "/missing", "exists")
				assert.False(t, ok)
			}
			assert.Equal(t, 1, service.calls, "the answer is kept")
		})
	}
}

func TestNewUpstreamRecordingFailedRead(t *testing.T) {
	service := &fakeExplorer{err: errors.New("connection reset")}
	_, err := NewUpstreamRecording(t.Context(), service, "asset-mrn")
	require.ErrorIs(t, err, service.err)
}
