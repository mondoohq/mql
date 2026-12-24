// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package recording

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/utils/syncx"
)

func TestAssetRecording(t *testing.T) {
	t.Run("add asset without mrn or platform ids is ignored", func(t *testing.T) {
		rec := &recording{
			assets: syncx.Map[*Asset]{},
			Assets: []*Asset{},
		}

		asset := &inventory.Asset{
			Id:          "asset-id",
			PlatformIds: []string{},
			Platform:    &inventory.Platform{},
		}
		conf := &inventory.Config{
			Type: "local",
		}
		rec.EnsureAsset(asset, "provider", 1, conf)

		require.Len(t, rec.Assets, 0)
	})

	t.Run("add asset by mrn", func(t *testing.T) {
		rec := &recording{
			assets: syncx.Map[*Asset]{},
			Assets: []*Asset{},
		}

		asset := &inventory.Asset{
			Mrn:         "asset-mrn",
			PlatformIds: []string{"platform-id"},
			Platform:    &inventory.Platform{},
		}
		conf := &inventory.Config{
			Type: "local",
			Id:   1,
		}
		rec.EnsureAsset(asset, "provider", 1, conf)

		require.Len(t, rec.Assets, 1)
		require.Len(t, rec.Assets[0].connections, 1)
		require.Len(t, rec.Assets[0].Resources, 0)
		a := rec.Assets[0].Asset
		require.Equal(t, "asset-mrn", a.Mrn)
		require.Equal(t, []string{"platform-id"}, a.PlatformIds)

		// re-add again by MRN, ensure nothing gets duplicated
		asset.Mrn = "asset-mrn"
		asset.PlatformIds = []string{"platform-id", "asset-mrn"}
		rec.EnsureAsset(asset, "provider", 1, conf)
		require.Len(t, rec.Assets, 1)
		require.Len(t, rec.Assets[0].connections, 1)
		require.Len(t, rec.Assets[0].Resources, 0)
		a = rec.Assets[0].Asset

		require.Equal(t, "asset-mrn", a.Mrn)
		require.Equal(t, []string{"platform-id", "asset-mrn"}, a.PlatformIds)
	})

	t.Run("add asset by platform id and mrn", func(t *testing.T) {
		rec := &recording{
			assets: syncx.Map[*Asset]{},
			Assets: []*Asset{},
		}

		asset := &inventory.Asset{
			Mrn:         "asset-mrn",
			PlatformIds: []string{"platform-id"},
			Platform:    &inventory.Platform{},
		}
		conf := &inventory.Config{
			Type: "local",
			Id:   1,
		}
		rec.EnsureAsset(asset, "provider", 1, conf)

		require.Len(t, rec.Assets, 1)
		require.Len(t, rec.Assets[0].connections, 1)
		require.Len(t, rec.Assets[0].Resources, 0)
		a := rec.Assets[0].Asset
		require.Equal(t, "asset-mrn", a.Mrn)
		require.Equal(t, []string{"platform-id"}, a.PlatformIds)

		// re-add again by platform id only (no MRN), ensure nothing gets duplicated
		asset2 := &inventory.Asset{
			PlatformIds: []string{"platform-id"},
			Platform:    &inventory.Platform{},
		}
		rec.EnsureAsset(asset2, "provider", 1, conf)
		require.Len(t, rec.Assets, 1)
		require.Len(t, rec.Assets[0].connections, 1)
		require.Len(t, rec.Assets[0].Resources, 0)
		a = rec.Assets[0].Asset

		require.Equal(t, "asset-mrn", a.Mrn)
		require.Equal(t, []string{"platform-id"}, a.PlatformIds)

		// re-add again by mrn, ensure nothing gets duplicated
		asset3 := &inventory.Asset{
			Mrn:         "asset-mrn",
			PlatformIds: []string{"platform-id"},
			Platform:    &inventory.Platform{},
		}
		rec.EnsureAsset(asset3, "provider", 1, conf)
		require.Len(t, rec.Assets, 1)
		require.Len(t, rec.Assets[0].connections, 1)
		require.Len(t, rec.Assets[0].Resources, 0)
		a = rec.Assets[0].Asset

		require.Equal(t, "asset-mrn", a.Mrn)
		require.Equal(t, []string{"platform-id"}, a.PlatformIds)
	})
}

// Synthetic: a second run records into the file of the first one and connects
// the assets in another order, so each gets a connection ID the other one had.
func TestReusedRecordingConnectionIds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recording.json")
	assets := map[string]*inventory.Asset{}
	for _, name := range []string{"one", "two"} {
		assets[name] = &inventory.Asset{Mrn: name, PlatformIds: []string{"pid-" + name}, Platform: &inventory.Platform{Name: "debian"}}
	}
	record := func(r llx.Recording, connID uint32, name string) {
		r.EnsureAsset(assets[name], "os", connID, &inventory.Config{Id: connID, Type: "local"})
	}
	hostname := func(r llx.Recording, connID uint32) any {
		data, ok := r.GetData(llx.AssetRecordingLookup{ConnectionId: connID}, "os", "", "hostname")
		if !ok {
			return nil
		}
		return data.Value
	}

	first, err := NewWithFile(path, RecordingOptions{DoRecord: true})
	require.NoError(t, err)
	for i, name := range []string{"one", "two"} {
		record(first, uint32(i+1), name)
		first.AddData(llx.AddDataReq{ConnectionID: uint32(i + 1), Resource: "os", Field: "hostname", Data: llx.StringData(name)})
	}
	require.NoError(t, first.Save())

	second, err := NewWithFile(path, RecordingOptions{DoRecord: true})
	require.NoError(t, err)
	assert.Nil(t, hostname(second, 1), "no connection exists yet")
	record(second, 1, "two")
	record(second, 2, "one")
	assert.Equal(t, "two", hostname(second, 1))
	assert.Equal(t, "one", hostname(second, 2))
}

func TestSaveWhileRecording(t *testing.T) {
	r := &recording{Path: filepath.Join(t.TempDir(), "recording.json")}
	ensure := func(id uint32) {
		name := strconv.Itoa(int(id))
		r.EnsureAsset(&inventory.Asset{Mrn: name, Platform: &inventory.Platform{Name: "debian"}}, "os", id, &inventory.Config{Id: id, Type: "local"})
	}
	ensure(1)

	// Other assets close while this one is recorded.
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		for range 20 {
			assert.NoError(t, r.Save())
		}
	}()
	const fields = 500
	saving := true
	for i := 0; saving || i < fields; i++ {
		field := strconv.Itoa(i % fields)
		r.AddData(llx.AddDataReq{ConnectionID: 1, Resource: "file", ResourceID: "f", RequestResourceId: field, Field: field, Data: llx.StringData(field)})
		if i < 10 {
			ensure(uint32(i + 2))
		}
		select {
		case <-saved:
			saving = false
		default:
		}
	}
	require.NoError(t, r.Save())

	loaded, err := LoadRecordingFile(r.Path)
	require.NoError(t, err)
	assert.Len(t, loaded.Assets, 11)
	recorded, ok := loaded.GetResource(llx.AssetRecordingLookup{Mrn: "1"}, "file", "f")
	require.True(t, ok)
	assert.Len(t, recorded, fields)
}
