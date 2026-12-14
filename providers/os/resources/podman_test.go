// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

// newPodmanLookupRuntime answers the podman commands with what podman 6.2.1
// printed in quay.io/podman/stable, holding 15 containers, 8 images and 6
// pods. "podman info" is left unanswered, so the version comes from
// "podman --version".
func newPodmanLookupRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()

	images := readPodmanFixture(t, "images-6.2.1.json")
	entries, err := parsePodmanImages(images)
	require.NoError(t, err)
	ids := []string{}
	for _, entry := range podmanUniqueImages(entries) {
		ids = append(ids, entry.ID)
	}

	commands := map[string]*mock.Command{
		"podman --version":                               {Stdout: "podman version 6.2.1\n"},
		"podman ps --all --format json":                  {Stdout: readPodmanFixture(t, "containers-6.2.1.json")},
		"podman images --format json":                    {Stdout: images},
		"podman image inspect " + strings.Join(ids, " "): {Stdout: readPodmanFixture(t, "image-inspect-6.2.1.json")},
		"podman pod ps --format json":                    {Stdout: readPodmanFixture(t, "pods-6.2.1.json")},
	}
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// Measured: podman 6.2.1 in quay.io/podman/stable, 2026-12-04. Each id is one
// podman resolved the same way ("podman container inspect b" fails with "more
// than one result", "podman container inspect ba" finds c3).
func TestInitPodmanByID(t *testing.T) {
	cases := []struct {
		resource string
		id       string
		wantID   string
		err      string
	}{
		{resource: "podman.container", id: "bab10f6a8c0f9cc1803f36637e32026059a9cab94dba8c865ca75a7b021e32e5", wantID: "bab10f6a8c0f9cc1803f36637e32026059a9cab94dba8c865ca75a7b021e32e5"},
		{resource: "podman.container", id: "bab10f6a8c0f", wantID: "bab10f6a8c0f9cc1803f36637e32026059a9cab94dba8c865ca75a7b021e32e5"},
		{resource: "podman.container", id: "ba", wantID: "bab10f6a8c0f9cc1803f36637e32026059a9cab94dba8c865ca75a7b021e32e5"},
		{resource: "podman.container", id: "b", err: `podman.container id "b" is ambiguous, 2 ids start with it`},
		{resource: "podman.container", id: "0b", err: `podman.container id "0b" is ambiguous, 2 ids start with it`},
		{resource: "podman.container", id: "fff", err: `podman.container with id "fff" not found`},

		{resource: "podman.image", id: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927", wantID: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927"},
		{resource: "podman.image", id: "d2482869a6b8", wantID: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927"},
		{resource: "podman.image", id: "sha256:d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927", wantID: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927"},
		{resource: "podman.image", id: "sha256:d2482869a6b8", wantID: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927"},
		{resource: "podman.image", id: "d", err: `podman.image id "d" is ambiguous, 2 ids start with it`},
		{resource: "podman.image", id: "9", err: `podman.image id "9" is ambiguous, 2 ids start with it`},
		{resource: "podman.image", id: "ffff", err: `podman.image with id "ffff" not found`},

		{resource: "podman.pod", id: "e35d9b8172549bbeaffe9dcd73ba36db0580aca595cf318200cbbc6c5ec9965e", wantID: "e35d9b8172549bbeaffe9dcd73ba36db0580aca595cf318200cbbc6c5ec9965e"},
		{resource: "podman.pod", id: "e35d9b817254", wantID: "e35d9b8172549bbeaffe9dcd73ba36db0580aca595cf318200cbbc6c5ec9965e"},
		{resource: "podman.pod", id: "32", wantID: "322aeff9b9b0e3cd8d86fdab900f000b053cd3d4c196eac7e7c60daf489a083e"},
		{resource: "podman.pod", id: "3", err: `podman.pod id "3" is ambiguous, 2 ids start with it`},
		{resource: "podman.pod", id: "ffff", err: `podman.pod with id "ffff" not found`},
	}

	for _, kase := range cases {
		t.Run(kase.resource+"/"+kase.id, func(t *testing.T) {
			runtime := newPodmanLookupRuntime(t)
			res, err := NewResource(runtime, kase.resource, map[string]*llx.RawData{
				"id": llx.StringData(kase.id),
			})
			if kase.err != "" {
				require.EqualError(t, err, kase.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, kase.wantID, podmanID(res))
		})
	}
}

// A short id and the full id resolve to the resource podman.containers
// listed, so they share its cache entry. The mock answers only the unfiltered
// listings, so a lookup that asked podman once per id would fail here.
func TestInitPodmanContainerSharesTheListedResource(t *testing.T) {
	// Measured: podman 6.2.1 in quay.io/podman/stable, 2026-12-04.
	runtime := newPodmanLookupRuntime(t)

	short, err := NewResource(runtime, "podman.container", map[string]*llx.RawData{"id": llx.StringData("bab10f6a8c0f")})
	require.NoError(t, err)
	full, err := NewResource(runtime, "podman.container", map[string]*llx.RawData{"id": llx.StringData("bab10f6a8c0f9cc1803f36637e32026059a9cab94dba8c865ca75a7b021e32e5")})
	require.NoError(t, err)
	assert.Same(t, short, full)
	assert.Equal(t, "c3", short.(*mqlPodmanContainer).Name.Data)

	podman, err := CreateResource(runtime, "podman", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := podman.(*mqlPodman).GetContainers()
	require.NoError(t, list.Error)
	assert.Contains(t, list.Data, short)

	// the container's image and pod resolve through their lists as well
	image := short.(*mqlPodmanContainer).GetImage()
	require.NoError(t, image.Error)
	assert.Equal(t, []any{"docker.io/library/alpine:latest"}, image.Data.Names.Data)

	inPod, err := NewResource(runtime, "podman.container", map[string]*llx.RawData{"id": llx.StringData("38c54093ee05")})
	require.NoError(t, err)
	pod := inPod.(*mqlPodmanContainer).GetPod()
	require.NoError(t, pod.Error)
	assert.Equal(t, "p1", pod.Data.Name.Data)
}
