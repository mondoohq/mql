// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/hypervisors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/keypairs"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerImage(t *testing.T) {
	t.Run("nil returns empty", func(t *testing.T) {
		assert.Equal(t, "", serverImage(nil))
	})
	t.Run("non-map returns empty", func(t *testing.T) {
		assert.Equal(t, "", serverImage(""))
		assert.Equal(t, "", serverImage("some-string"))
		assert.Equal(t, "", serverImage(123))
	})
	t.Run("map with id returns id", func(t *testing.T) {
		assert.Equal(t, "img-1", serverImage(map[string]any{"id": "img-1"}))
	})
	t.Run("map without id returns empty", func(t *testing.T) {
		assert.Equal(t, "", serverImage(map[string]any{"name": "n"}))
	})
	t.Run("map with non-string id returns empty", func(t *testing.T) {
		assert.Equal(t, "", serverImage(map[string]any{"id": 123}))
	})
}

func TestServerFlavorRef(t *testing.T) {
	t.Run("nil returns empty pair", func(t *testing.T) {
		id, name := serverFlavorRef(nil)
		assert.Equal(t, "", id)
		assert.Equal(t, "", name)
	})
	t.Run("microversion <2.47: id only", func(t *testing.T) {
		id, name := serverFlavorRef(map[string]any{"id": "uuid-1"})
		assert.Equal(t, "uuid-1", id)
		assert.Equal(t, "", name)
	})
	t.Run("microversion >=2.47: original_name only", func(t *testing.T) {
		id, name := serverFlavorRef(map[string]any{"original_name": "m1.small"})
		assert.Equal(t, "", id)
		assert.Equal(t, "m1.small", name)
	})
	t.Run("both fields present", func(t *testing.T) {
		id, name := serverFlavorRef(map[string]any{"id": "uuid-1", "original_name": "m1.small"})
		assert.Equal(t, "uuid-1", id)
		assert.Equal(t, "m1.small", name)
	})
	t.Run("non-string values are ignored", func(t *testing.T) {
		id, name := serverFlavorRef(map[string]any{"id": 1, "original_name": true})
		assert.Equal(t, "", id)
		assert.Equal(t, "", name)
	})
}

func TestServerSecurityGroupNames(t *testing.T) {
	t.Run("nil and empty return empty slice", func(t *testing.T) {
		assert.Empty(t, serverSecurityGroupNames(nil))
		assert.Empty(t, serverSecurityGroupNames([]map[string]any{}))
	})
	t.Run("extracts names, skipping empty and non-string", func(t *testing.T) {
		got := serverSecurityGroupNames([]map[string]any{
			{"name": "default"},
			{"name": ""},
			{"name": 42},
			{"id": "no-name"},
			{"name": "web"},
		})
		assert.Equal(t, []string{"default", "web"}, got)
	})
}

func TestServerVolumeIDs(t *testing.T) {
	t.Run("nil and empty return empty slice", func(t *testing.T) {
		assert.Empty(t, serverVolumeIDs(nil))
	})
	t.Run("extracts non-empty IDs", func(t *testing.T) {
		got := serverVolumeIDs([]servers.AttachedVolume{
			{ID: "v-1"},
			{ID: ""},
			{ID: "v-2"},
		})
		assert.Equal(t, []string{"v-1", "v-2"}, got)
	})
}

func TestDerefStrings(t *testing.T) {
	t.Run("nil pointer returns nil", func(t *testing.T) {
		assert.Nil(t, derefStrings(nil))
	})
	t.Run("non-nil pointer returns slice", func(t *testing.T) {
		s := []string{"a", "b"}
		assert.Equal(t, s, derefStrings(&s))
	})
	t.Run("pointer to empty slice returns empty", func(t *testing.T) {
		s := []string{}
		assert.Equal(t, s, derefStrings(&s))
	})
}

func TestCPUInfoDictIsADict(t *testing.T) {
	// Measured: the QEMU hypervisor of a single-node cloud, 2026-12-30.
	// `openstack hypervisor show` reports vendor AMD, model kvm64 and topology
	// sockets 1, cores 4, threads 2. The SDK carries the topology as int,
	// which a dict cannot hold, so reading cpuInfo failed.
	info := hypervisors.CPUInfo{
		Vendor: "AMD", Arch: "x86_64", Model: "kvm64", Features: []string{"xsaveerptr", "umip", "pge"},
		Topology: hypervisors.Topology{Sockets: 1, Cores: 4, Threads: 2},
	}
	require.Empty(t, dictData(cpuInfoDict(info)).Result().Error)
	got := dictMap(cpuInfoDict(info))
	assert.Equal(t, map[string]any{"sockets": int64(1), "cores": int64(4), "threads": int64(2)}, got["topology"])
	assert.Equal(t, []any{"xsaveerptr", "umip", "pge"}, got["features"])
}

func TestServerGroupMetadata(t *testing.T) {
	t.Run("nil and empty inputs return nil", func(t *testing.T) {
		assert.Nil(t, serverGroupMetadata(nil))
		assert.Nil(t, serverGroupMetadata(map[string]any{}))
	})

	t.Run("strings pass through unchanged", func(t *testing.T) {
		got := serverGroupMetadata(map[string]any{
			"a": "alpha",
			"b": "",
		})
		assert.Equal(t, map[string]string{"a": "alpha", "b": ""}, got)
	})

	t.Run("nil values are skipped", func(t *testing.T) {
		got := serverGroupMetadata(map[string]any{
			"present": "x",
			"absent":  nil,
		})
		assert.Equal(t, map[string]string{"present": "x"}, got)
	})

	t.Run("non-string scalars are JSON-encoded", func(t *testing.T) {
		got := serverGroupMetadata(map[string]any{
			"flag":    true,
			"count":   float64(123),
			"missing": false,
		})
		assert.Equal(t, map[string]string{
			"flag":    "true",
			"count":   "123",
			"missing": "false",
		}, got)
	})

	t.Run("collections render as JSON", func(t *testing.T) {
		got := serverGroupMetadata(map[string]any{
			"tags":    []any{"a", "b"},
			"nested":  map[string]any{"k": "v"},
			"numbers": []any{float64(1), float64(2)},
		})
		assert.Equal(t, `["a","b"]`, got["tags"])
		assert.Equal(t, `{"k":"v"}`, got["nested"])
		assert.Equal(t, `[1,2]`, got["numbers"])
	})
}

func TestListKeypairsRequestsTypeMicroversion(t *testing.T) {
	// Synthetic: a Nova endpoint that, like real Nova, includes the keypair
	// type only when the request asks for microversion 2.2 or later.
	var gotVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotVersion = r.Header.Get("X-OpenStack-Nova-API-Version")
		keypair := `"name": "deploy", "fingerprint": "aa:bb", "public_key": "ssh-ed25519 AAAA"`
		if gotVersion != "" && gotVersion != "2.1" {
			keypair += `, "type": "ssh"`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keypairs": [{"keypair": {` + keypair + `}}]}`))
	}))
	defer srv.Close()

	client := &gophercloud.ServiceClient{
		ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()},
		Endpoint:       srv.URL + "/",
		Type:           "compute",
	}
	items, err := listKeypairs(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, keypairMicroversion, gotVersion)
	assert.Equal(t, "ssh", items[0].Type)
	assert.Equal(t, "deploy", items[0].Name)
	// The shared compute client must stay unpinned for every other Nova call.
	assert.Empty(t, client.Microversion)
}

func TestKeypairOwnerID(t *testing.T) {
	// Synthetic: the list body follows Nova's keypair index view, which
	// carries name, public_key, fingerprint and (from 2.2) type, never user_id.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keypairs": [{"keypair": {"name": "deploy", "fingerprint": "aa:bb", "public_key": "ssh-ed25519 AAAA", "type": "ssh"}}]}`))
	}))
	defer srv.Close()
	client := &gophercloud.ServiceClient{
		ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()},
		Endpoint:       srv.URL + "/",
		Type:           "compute",
	}
	items, err := listKeypairs(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, items, 1)

	// A listed keypair belongs to the token's user.
	assert.Equal(t, "token-user", keypairOwnerID(items[0], "token-user"))
	// Unknown token user: null, not a guess.
	assert.Empty(t, keypairOwnerID(items[0], ""))
	// Synthetic: a response that does name the owner keeps it.
	assert.Equal(t, "other-user", keypairOwnerID(keypairs.KeyPair{Name: "deploy", UserID: "other-user"}, "token-user"))
}

func TestListServerGroupsRequestsOwnerMicroversion(t *testing.T) {
	// Synthetic: a Nova endpoint that, like real Nova, includes project_id and
	// user_id in a server group only when the request asks for 2.13 or later.
	var gotVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotVersion = r.Header.Get("X-OpenStack-Nova-API-Version")
		group := `"id": "sg-1", "name": "web", "policies": ["anti-affinity"], "members": [], "metadata": {}`
		if gotVersion == "2.13" {
			group += `, "project_id": "p-1", "user_id": "u-1"`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_groups": [{` + group + `}]}`))
	}))
	defer srv.Close()

	client := &gophercloud.ServiceClient{
		ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()},
		Endpoint:       srv.URL + "/",
		Type:           "compute",
	}
	items, err := listServerGroups(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, serverGroupMicroversion, gotVersion)
	assert.Equal(t, "p-1", items[0].ProjectID)
	assert.Equal(t, "u-1", items[0].UserID)
	assert.Equal(t, []string{"anti-affinity"}, items[0].Policies)
	// The shared compute client must stay unpinned for every other Nova call.
	assert.Empty(t, client.Microversion)
}
