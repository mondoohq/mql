// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/sharetypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestListShareTypes(t *testing.T) {
	// Synthetic: no cloud was read. The keys and the value spellings ("True",
	// "false", a JSON boolean, null required specifications) are the ones of
	// gophercloud's share type fixtures; the three records are made up to
	// cover both names of the visibility key and an answer without it.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/types", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"share_types": [
			{"id": "type-renamed", "name": "replicated",
			 "share_type_access:is_public": true,
			 "description": "replicated shares", "is_default": true,
			 "required_extra_specs": {"driver_handles_share_servers": "True"},
			 "extra_specs": {"driver_handles_share_servers": "True", "snapshot_support": "false", "replication_type": "dr"}},
			{"id": "type-legacy", "name": "private-tier",
			 "os-share-type-access:is_public": false,
			 "required_extra_specs": {"driver_handles_share_servers": false},
			 "extra_specs": {"driver_handles_share_servers": "False"}},
			{"id": "type-bare", "name": "bare",
			 "required_extra_specs": null,
			 "extra_specs": {"driver_handles_share_servers": "True", "snapshot_support": true}}
		]}`))
	})

	items, err := listShareTypes(client)
	require.NoError(t, err)
	require.Len(t, items, 3)

	renamed := items[0]
	assert.Equal(t, "type-renamed", renamed.ID)
	assert.Equal(t, "replicated", renamed.Name)
	require.NotNil(t, renamed.public(), "the renamed visibility key must be read")
	assert.True(t, *renamed.public())
	require.NotNil(t, renamed.Description)
	assert.Equal(t, "replicated shares", *renamed.Description)
	require.NotNil(t, renamed.IsDefault)
	assert.True(t, *renamed.IsDefault)
	require.NotNil(t, renamed.driverHandlesShareServers())
	assert.True(t, *renamed.driverHandlesShareServers())
	snap := specBool(renamed.ExtraSpecs, shareTypeSpecSnapshotSupport)
	require.NotNil(t, snap)
	assert.False(t, *snap)
	assert.Equal(t, map[string]any{
		"driver_handles_share_servers": "True",
		"snapshot_support":             "false",
		"replication_type":             "dr",
	}, specStrings(renamed.ExtraSpecs))

	legacy := items[1]
	require.NotNil(t, legacy.public(), "the old visibility key must be read")
	assert.False(t, *legacy.public())
	assert.Nil(t, legacy.Description, "an absent description is null, not empty")
	assert.Nil(t, legacy.IsDefault, "an absent default flag is unknown, not false")
	require.NotNil(t, legacy.driverHandlesShareServers())
	assert.False(t, *legacy.driverHandlesShareServers())
	assert.Nil(t, specBool(legacy.ExtraSpecs, shareTypeSpecSnapshotSupport), "an absent specification is unknown, not false")

	bare := items[2]
	assert.Nil(t, bare.public(), "an answer without a visibility key is unknown, not private")
	require.NotNil(t, bare.driverHandlesShareServers(), "the extra specifications carry the value when there are no required ones")
	assert.True(t, *bare.driverHandlesShareServers())
	assert.Empty(t, specStrings(bare.RequiredExtraSpecs))
}

func TestListShareTypesEmpty(t *testing.T) {
	// Synthetic: a Manila without share types.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"share_types": []}`))
	})

	items, err := listShareTypes(client)
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestListShareTypesErrors(t *testing.T) {
	// Synthetic: no cloud was read. 406 stands for a Manila below the
	// microversion the connection asks for and reads as no share types, as in
	// the other Manila lists. A refusal or a failure is an error, so that it
	// does not read as "no share types".
	tests := []struct {
		status int
		empty  bool
		kind   llx.ErrorKind
	}{
		{http.StatusNotAcceptable, true, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusForbidden, false, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, false, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusInternalServerError, false, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			items, err := listShareTypes(client)
			if tt.empty {
				require.NoError(t, err)
				assert.Empty(t, items)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func TestManilaMicroversionUnsupportedTransport(t *testing.T) {
	// Synthetic: an error that is no HTTP answer must not read as a Manila
	// below the microversion.
	assert.False(t, manilaMicroversionUnsupported(errors.New("connection reset: 406")))
}

func TestSpecBool(t *testing.T) {
	// Synthetic: no cloud was read. "True", "false" and the JSON boolean are
	// the spellings of gophercloud's share type fixtures; the other values
	// cover what must stay unknown.
	specs := map[string]any{
		"capital":  "True",
		"lower":    "false",
		"padded":   " TRUE ",
		"json":     false,
		"operator": "<is> True",
		"number":   float64(1),
		"word":     "yes",
		"empty":    "",
		"null":     nil,
	}
	tests := []struct {
		key  string
		want *bool
	}{
		{"capital", new(true)},
		{"lower", new(false)},
		{"padded", new(true)},
		{"json", new(false)},
		{"operator", nil},
		{"number", nil},
		{"word", nil},
		{"empty", nil},
		{"null", nil},
		{"absent", nil},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			got := specBool(specs, tt.key)
			if tt.want == nil {
				assert.Nil(t, got, "a value that is neither true nor false is unknown")
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, *tt.want, *got)
		})
	}
	assert.Nil(t, specBool(nil, "capital"), "no specifications at all is unknown")
}

func TestShareTypeDriverHandlesShareServers(t *testing.T) {
	// Synthetic: the required specification wins over the extra one, and the
	// extra one answers only when the required one says nothing.
	required := shareTypeRecord{
		RequiredExtraSpecs: map[string]any{"driver_handles_share_servers": "false"},
		ExtraSpecs:         map[string]any{"driver_handles_share_servers": "True"},
	}
	got := required.driverHandlesShareServers()
	require.NotNil(t, got)
	assert.False(t, *got, "the required specification is read first")

	unreadable := shareTypeRecord{
		RequiredExtraSpecs: map[string]any{"driver_handles_share_servers": "maybe"},
		ExtraSpecs:         map[string]any{"driver_handles_share_servers": "True"},
	}
	got = unreadable.driverHandlesShareServers()
	require.NotNil(t, got)
	assert.True(t, *got)

	none := shareTypeRecord{ExtraSpecs: map[string]any{"snapshot_support": "True"}}
	assert.Nil(t, none.driverHandlesShareServers(), "another specification must not answer for this one")
}

func TestSpecStrings(t *testing.T) {
	// Synthetic: values of the JSON kinds an extra specification can have.
	got := specStrings(map[string]any{
		"text":   "<is> True",
		"flag":   true,
		"number": float64(3),
		"null":   nil,
	})
	assert.Equal(t, map[string]any{
		"text":   "<is> True",
		"flag":   "true",
		"number": "3",
		"null":   "",
	}, got)
	assert.Empty(t, specStrings(nil), "no specifications is an empty map")
}

func TestListShareTypeAccess(t *testing.T) {
	// Synthetic: no cloud was read. The body has the keys gophercloud's
	// ShareTypeAccess decodes; the repeated and the empty project are made up.
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/types/type-1/share_type_access", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"share_type_access": [
			{"share_type_id": "type-1", "project_id": "project-b"},
			{"share_type_id": "type-1", "project_id": "project-a"},
			{"share_type_id": "type-1", "project_id": "project-b"},
			{"share_type_id": "type-1", "project_id": ""}
		]}`))
	})

	ids, err := listShareTypeAccess(client, "type-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"project-b", "project-a"}, ids,
		"the projects, not the share type ids, once each and in the order of the answer")
}

func TestListShareTypeAccessErrors(t *testing.T) {
	// Synthetic: a refused access list is an error, so that it does not read
	// as a share type shared with nobody.
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			ids, err := listShareTypeAccess(client, "type-1")
			require.Error(t, err)
			assert.Nil(t, ids)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func TestAccessProjectIDsEmpty(t *testing.T) {
	// Synthetic: a private share type shared with nobody.
	assert.Empty(t, accessProjectIDs([]sharetypes.ShareTypeAccess{}))
}

func testShare(id, typeID string) *mqlOpenstackSharedfilesystemShare {
	return &mqlOpenstackSharedfilesystemShare{
		Id:        plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		ShareType: plugin.TValue[string]{Data: typeID, State: plugin.StateIsSet},
	}
}

func TestListedShareType(t *testing.T) {
	// Synthetic: a share type list of three, with one id a prefix of another.
	shareType := func(id string) *mqlOpenstackSharedfilesystemShareType {
		return &mqlOpenstackSharedfilesystemShareType{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	wanted := shareType("type-2")
	list := []any{shareType("type-1"), wanted, shareType("type-22")}

	assert.Same(t, wanted, listedShareType(list, "type-2"))
	assert.Nil(t, listedShareType(list, "type-3"), "a share type the token cannot see is not resolved")
	assert.Nil(t, listedShareType(nil, "type-2"))
}

func TestListedShare(t *testing.T) {
	// Synthetic: a share list of three, with one id a prefix of another.
	wanted := testShare("share-2", "type-1")
	list := []any{testShare("share-1", "type-1"), wanted, testShare("share-22", "type-1")}

	assert.Same(t, wanted, listedShare(list, "share-2"))
	assert.Nil(t, listedShare(list, "share-3"), "a share that is gone is not resolved")
	assert.Nil(t, listedShare(nil, "share-2"))
}

func TestSharesOfType(t *testing.T) {
	// Synthetic: three shares over two share types.
	first := testShare("share-1", "type-1")
	second := testShare("share-2", "type-2")
	third := testShare("share-3", "type-1")
	list := []any{first, second, third}

	assert.Equal(t, []any{first, third}, sharesOfType(list, "type-1"))
	got := sharesOfType(list, "type-3")
	assert.NotNil(t, got, "a share type without shares is an empty list, not null")
	assert.Empty(t, got)
}
