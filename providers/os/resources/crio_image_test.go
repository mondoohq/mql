// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The fixtures in testdata/crio-image come from the minikube node of
// `minikube start --driver=docker --container-runtime=cri-o` (CRI-O 1.35.7,
// arm64): /var/lib/containers/storage/overlay-images/images.json,
// /var/lib/containers/storage/overlay-layers/layers.json, and the
// overlay-images directories of registry.k8s.io/pause:3.10.2,
// registry.k8s.io/coredns/coredns:v1.14.6 and
// docker.io/kindest/kindnetd:v20250512-df8de77b.
const (
	crioPauseID    = "3884a337192318652b28de0de1aeb07f446a14f220feb5066f03e93f23ea3b60"
	crioCorednsID  = "fbccbf70a429fb9ce1cdb13a40ed96b16272ef763dafe050b2c0d121dd29811b"
	crioKindnetdID = "b1a8c6f707935fd5f346ce5846d21ff8dd65e14c15406a14dbd16b9b897b9b4c"
)

func readCrioImageFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "crio-image", name))
	require.NoError(t, err)
	return string(data)
}

func crioFixtureImages(t *testing.T) map[string]crioStorageImage {
	t.Helper()
	images, err := parseCrioStorageImages(readCrioImageFixture(t, "images.json"))
	require.NoError(t, err)
	res := map[string]crioStorageImage{}
	for _, img := range images {
		res[img.ID] = img
	}
	return res
}

func TestParseCrioStorageImages(t *testing.T) {
	images := crioFixtureImages(t)
	require.Len(t, images, 10)
	pause := images[crioPauseID]
	assert.Equal(t, []string{"registry.k8s.io/pause:3.10.2"}, pause.Names)
	assert.Equal(t, "sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4", pause.Digest)
	assert.NotEmpty(t, pause.Layer)

	none, err := parseCrioStorageImages("")
	require.NoError(t, err)
	assert.Empty(t, none)
	_, err = parseCrioStorageImages("{not json")
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

// The expected sizes are what `crictl images -o json` reported on the same node.
func TestCrioImageSize(t *testing.T) {
	images := crioFixtureImages(t)
	layers, err := parseCrioStorageLayers(readCrioImageFixture(t, "layers.json"))
	require.NoError(t, err)

	assert.Equal(t, int64(520240), crioImageSize(images[crioPauseID], layers))
	assert.Equal(t, int64(73021099), crioImageSize(images[crioCorednsID], layers))
	assert.Equal(t, int64(111333938), crioImageSize(images[crioKindnetdID], layers))

	loop := map[string]crioStorageLayer{
		"a": {ID: "a", Parent: "b", DiffSize: 1},
		"b": {ID: "b", Parent: "a", DiffSize: 2},
	}
	assert.Equal(t, int64(3), crioImageSize(crioStorageImage{Layer: "a"}, loop), "a parent cycle ends the chain")

	_, err = parseCrioStorageLayers("[{")
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

// Measured: CRI-O 1.35.7 in gcr.io/k8s-minikube/kicbase:v0.0.51 on Docker
// Desktop (arm64), 2026-12-04, after `crictl pull
// registry.access.redhat.com/ubi9/ubi-micro:latest` with sigstore attachments
// enabled for that registry. testdata/crio-image/signed holds the image's
// images.json record and its layer's layers.json record. `crictl images -o
// json` reported 24666548; `podman image inspect` of the same record in
// quay.io/podman/stable reported 24633144, which leaves out the 33404 bytes of
// the eight signatures listed in the metadata.
func TestCrioImageSizeSigned(t *testing.T) {
	images, err := parseCrioStorageImages(readCrioImageFixture(t, "signed/images.json"))
	require.NoError(t, err)
	require.Len(t, images, 1)
	layers, err := parseCrioStorageLayers(readCrioImageFixture(t, "signed/layers.json"))
	require.NoError(t, err)

	assert.Equal(t, int64(24666548), crioImageSize(images[0], layers))
}

// Synthetic: metadata that does not decode adds nothing, and a layer whose
// size is unknown is not counted; no target showed either.
func TestCrioImageSizeEdgeCases(t *testing.T) {
	layers := map[string]crioStorageLayer{
		"a": {ID: "a", Parent: "b", DiffSize: 10},
		"b": {ID: "b", DiffSize: -1},
	}
	img := crioStorageImage{Layer: "a", BigDataSizes: map[string]int64{"signatures": 7}}
	assert.Equal(t, int64(17), crioImageSize(img, layers))

	img.Metadata = `{"signature-sizes":[3,4],"signatures-sizes":{"sha256:aa":[3,4]}}`
	assert.Equal(t, int64(24), crioImageSize(img, layers), "only signature-sizes counts")

	img.Metadata = `{not json`
	assert.Equal(t, int64(17), crioImageSize(img, layers))
}

func TestCrioBigDataFileName(t *testing.T) {
	assert.Equal(t, "manifest", crioBigDataFileName("manifest"))
	name := crioBigDataFileName("sha256:" + crioPauseID)
	assert.Equal(t, "=c2hhMjU2OjM4ODRhMzM3MTkyMzE4NjUyYjI4ZGUwZGUxYWViMDdmNDQ2YTE0ZjIyMGZlYjUwNjZmMDNlOTNmMjNlYTNiNjA=", name)
	_, err := os.Stat(filepath.Join("testdata", "crio-image", "overlay-images", crioPauseID, name))
	assert.NoError(t, err, "the file containers/storage wrote")
}

func TestCrioImageConfigKey(t *testing.T) {
	images := crioFixtureImages(t)
	assert.Equal(t, "sha256:"+crioPauseID, crioImageConfigKey(images[crioPauseID]))

	// an image whose ID is not its configuration's digest
	other := crioStorageImage{ID: crioPauseID, BigDataNames: []string{"manifest", "manifest-sha256:" + crioCorednsID, "sha256:" + crioCorednsID}}
	assert.Equal(t, "sha256:"+crioCorednsID, crioImageConfigKey(other))
	assert.Empty(t, crioImageConfigKey(crioStorageImage{ID: crioPauseID, BigDataNames: []string{"manifest"}}))
}

func TestCrioImageConfig(t *testing.T) {
	read := func(id string) ocispec.Image {
		raw := readCrioImageFixture(t, filepath.Join("overlay-images", id, crioBigDataFileName("sha256:"+id)))
		var img ocispec.Image
		require.NoError(t, json.Unmarshal([]byte(raw), &img))
		return img
	}

	pause := read(crioPauseID)
	assert.Equal(t, "65535:65535", pause.Config.User)
	assert.False(t, imageUserIsRoot(pause.Config.User))
	assert.Equal(t, []string{"/pause"}, pause.Config.Entrypoint)
	assert.Equal(t, "arm64", pause.Architecture)
	require.NotNil(t, pause.Created)
	assert.Equal(t, time.Date(2026, 2, 26, 23, 48, 23, 255251471, time.UTC), pause.Created.UTC())

	coredns := read(crioCorednsID)
	assert.Equal(t, "nonroot:nonroot", coredns.Config.User)
	assert.Equal(t, []any{"53/tcp", "53/udp"}, sortedPorts(coredns.Config.ExposedPorts))
	assert.Len(t, coredns.RootFS.DiffIDs, 13)

	kindnetd := read(crioKindnetdID)
	assert.Empty(t, kindnetd.Config.User)
	assert.True(t, imageUserIsRoot(kindnetd.Config.User))
	assert.Equal(t, []string{"/bin/kindnetd"}, kindnetd.Config.Cmd)
}

func TestCrioRepoDigests(t *testing.T) {
	images := crioFixtureImages(t)
	assert.Equal(t, []string{
		"docker.io/kindest/kindnetd@sha256:07a4b3fe0077a0ae606cc0a200fc25a28fa64dcc30b8d311b461089969449f9a",
		"docker.io/kindest/kindnetd@sha256:2bdc3188f2ddc8e54841f69ef900a8dde1280057c97500f966a7ef31364021f1",
	}, crioRepoDigests(images[crioKindnetdID]))
	assert.Empty(t, crioRepoDigests(crioStorageImage{Digest: "sha256:aa"}), "an untagged image has no repository")

	// Measured: the fixture records carry their current name in names-history.
	assert.Equal(t, []string{"docker.io/kindest/kindnetd:v20250512-df8de77b"}, images[crioKindnetdID].NamesHistory)
}

// containers/storage keeps names-history newest first and without duplicates,
// and leaves it in place when the image loses its last name. CRI-O reports such
// an image to crictl as the repository of the newest entry with the image
// digest (server/image_list.go, ConvertImage).
func TestCrioRepoDigestsNamesHistory(t *testing.T) {
	// Measured: Podman 6.2.1 (quay.io/podman/stable on Docker Desktop,
	// 2026-12-04), after `podman pull busybox:1.36`, `podman pull busybox:1.37`
	// and `podman tag busybox:1.37 busybox:1.36`. The busybox:1.36 image lost
	// its only name; this is its images.json record, unchanged.
	images, err := parseCrioStorageImages(`[{"id":"b7c873bd97bdc9046fc894e0b216c8aef31e0db4c5b761fb53022e40577ab6c0","digest":"sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662","names-history":["docker.io/library/busybox:1.36"],"layer":"6d0cc19a6875e48bdb50fd93fbd8c4ba85d1024d1a35552a1f61e1e286c39afd","metadata":"{}","big-data-names":["sha256:b7c873bd97bdc9046fc894e0b216c8aef31e0db4c5b761fb53022e40577ab6c0","manifest-sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662","manifest-sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05","manifest"],"big-data-sizes":{"manifest":610,"manifest-sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662":9535,"manifest-sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05":610,"sha256:b7c873bd97bdc9046fc894e0b216c8aef31e0db4c5b761fb53022e40577ab6c0":477},"big-data-digests":{"manifest":"sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05","manifest-sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662":"sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662","manifest-sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05":"sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05","sha256:b7c873bd97bdc9046fc894e0b216c8aef31e0db4c5b761fb53022e40577ab6c0":"sha256:b7c873bd97bdc9046fc894e0b216c8aef31e0db4c5b761fb53022e40577ab6c0"},"created":"2023-05-18T22:34:17Z"}]`)
	require.NoError(t, err)
	require.Len(t, images, 1)
	assert.Empty(t, images[0].Names)
	assert.Equal(t, []string{"docker.io/library/busybox:1.36"}, images[0].NamesHistory)
	assert.Equal(t, []string{
		"docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
	}, crioRepoDigests(images[0]), "the image digest, not the platform manifest's")

	// Synthetic: a repository listed twice in the history (two former tags)
	// gives one reference.
	assert.Equal(t, []string{"quay.io/app@sha256:aa"}, crioRepoDigests(crioStorageImage{
		Digest:       "sha256:aa",
		NamesHistory: []string{"quay.io/app:2", "quay.io/app:1"},
	}))

	// Measured record (minikube CRI-O 1.35.7, see the fixture header) with its
	// names removed, as a pull of the same tag for a newer image leaves it.
	// Synthetic: the untagging itself.
	kindnetd := crioFixtureImages(t)[crioKindnetdID]
	kindnetd.Names = nil
	assert.Equal(t, []string{
		"docker.io/kindest/kindnetd@sha256:07a4b3fe0077a0ae606cc0a200fc25a28fa64dcc30b8d311b461089969449f9a",
	}, crioRepoDigests(kindnetd), "only the image digest, not every manifest digest, as CRI-O reports it")

	// Synthetic: current names win over the history.
	tagged := crioStorageImage{
		Digest:       "sha256:aa",
		Names:        []string{"quay.io/app:2"},
		NamesHistory: []string{"quay.io/app:2", "docker.io/library/old:1"},
	}
	assert.Equal(t, []string{"quay.io/app@sha256:aa"}, crioRepoDigests(tagged))

	// Synthetic: an empty history gives no references.
	assert.Empty(t, crioRepoDigests(crioStorageImage{Digest: "sha256:aa", NamesHistory: []string{}}))

	// Synthetic: the newest entry is used, and a registry port stays in the repository.
	assert.Equal(t, []string{"localhost:5000/app@sha256:aa"}, crioRepoDigests(crioStorageImage{
		Digest:       "sha256:aa",
		NamesHistory: []string{"localhost:5000/app:2", "quay.io/older:1"},
	}))

	// Synthetic: without a digest field, the digest of the manifest big data item.
	assert.Equal(t, []string{"quay.io/app@sha256:bb"}, crioRepoDigests(crioStorageImage{
		NamesHistory:  []string{"quay.io/app:1"},
		BigDataDigest: map[string]string{"manifest": "sha256:bb"},
	}))
	assert.Empty(t, crioRepoDigests(crioStorageImage{NamesHistory: []string{"quay.io/app:1"}}), "no digest, no reference")
}

func TestImageRepository(t *testing.T) {
	for ref, want := range map[string]string{
		"registry.k8s.io/pause:3.10.2": "registry.k8s.io/pause",
		"localhost:5000/app:1":         "localhost:5000/app",
		"localhost:5000/app":           "localhost:5000/app",
		"quay.io/app@sha256:aa":        "quay.io/app",
		"quay.io/app:1@sha256:aa":      "quay.io/app",
		"docker.io/library/alpine":     "docker.io/library/alpine",
	} {
		assert.Equal(t, want, imageRepository(ref), ref)
	}
}

// Synthetic: the default graphroot /var/lib/containers/storage is mode 0700,
// so a non-root scan cannot stat anything under it. The container and image
// lists are then forbidden with structured errors, and empty without, as in
// v13. A storage that does not exist has no containers or images in either
// mode.
func TestCrioStorageUnreadable(t *testing.T) {
	denied := &denyFs{Fs: crioStorageFS(t), deny: "/var/lib/containers/storage"}

	for _, structured := range []bool{true, false} {
		withStructuredErrors(t, structured)

		c := &mqlCrio{MqlRuntime: memFSRuntime(t, denied)}
		containers, err := c.containers()
		if structured {
			assert.ErrorIs(t, err, llx.ErrForbidden)
			assert.Contains(t, err.Error(), "/var/lib/containers/storage/overlay-containers/volatile-containers.json")
		} else {
			require.NoError(t, err)
			assert.Empty(t, containers)
		}
		images, err := c.images()
		if structured {
			assert.ErrorIs(t, err, llx.ErrForbidden)
			assert.Contains(t, err.Error(), "/var/lib/containers/storage/overlay-images/images.json")
		} else {
			require.NoError(t, err)
			assert.Empty(t, images)
		}

		c = &mqlCrio{MqlRuntime: memFSRuntime(t, afero.NewMemMapFs())}
		containers, err = c.containers()
		require.NoError(t, err)
		assert.Empty(t, containers)
		images, err = c.images()
		require.NoError(t, err)
		assert.Empty(t, images)
	}

	// the readable storage still lists its containers
	c := &mqlCrio{MqlRuntime: memFSRuntime(t, crioStorageFS(t))}
	containers, err := c.containers()
	require.NoError(t, err)
	assert.NotEmpty(t, containers)
}

// Synthetic: CRI-O's configuration files are readable by root only on the
// reported hosts; with structured errors the configuration is forbidden,
// without it reads as empty, as in v13.
func TestCrioConfigurationUnreadable(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/crio/crio.conf.d/10-crio.conf", []byte("[crio.runtime]\nallowed_devices = [\"/dev/fuse\"]\n"))
	fs := &openDeniedFs{Fs: mem, path: "/etc/crio/crio.conf.d/10-crio.conf"}

	withStructuredErrors(t, true)
	c := &mqlCrio{MqlRuntime: memFSRuntime(t, fs)}
	_, err := c.configuration()
	assert.ErrorIs(t, err, llx.ErrForbidden)

	withStructuredErrors(t, false)
	c = &mqlCrio{MqlRuntime: memFSRuntime(t, fs)}
	cfg, err := c.configuration()
	require.NoError(t, err)
	assert.Empty(t, cfg)
}

// Synthetic: an image's configuration that a non-root scan may not read is an
// error, a configuration that is not stored is null.
func TestCrioImageLoadRefused(t *testing.T) {
	const p = "/var/lib/containers/storage/overlay-images/" + crioPauseID + "/config.json"
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, p, []byte(readCrioImageFixture(t, filepath.Join("overlay-images", crioPauseID, crioBigDataFileName("sha256:"+crioPauseID)))))

	image := func(fsys afero.Fs) *mqlCrioImage {
		img := &mqlCrioImage{MqlRuntime: memFSRuntime(t, fsys)}
		img.configPath = p
		return img
	}

	c, err := image(mem).load()
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.Equal(t, "65535:65535", c.config.Config.User)

	c, err = image(&denyFs{Fs: mem, deny: "/var/lib/containers/storage"}).load()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, c)

	c, err = image(afero.NewMemMapFs()).load()
	require.NoError(t, err)
	assert.Nil(t, c)
}
