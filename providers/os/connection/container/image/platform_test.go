// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package image

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// platformImage returns a random image whose config says it is platform p.
func platformImage(t *testing.T, p v1.Platform) v1.Image {
	t.Helper()
	img, err := random.Image(64, 1)
	require.NoError(t, err)
	cfg, err := img.ConfigFile()
	require.NoError(t, err)
	cfg = cfg.DeepCopy()
	cfg.OS = p.OS
	cfg.Architecture = p.Architecture
	cfg.Variant = p.Variant
	img, err = mutate.ConfigFile(img, cfg)
	require.NoError(t, err)
	return img
}

type testRegistry struct {
	host  string
	opts  []remote.Option
	index v1.ImageIndex
	amd64 v1.Image
	arm64 v1.Image
}

// newTestRegistry serves a multi-platform index (linux/amd64, linux/arm64/v8
// and a buildx attestation manifest) at <host>/test/multi:1 and a
// single-platform linux/amd64 image at <host>/test/single:1.
func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	r := &testRegistry{
		host: strings.TrimPrefix(srv.URL, "http://"),
		opts: []remote.Option{remote.WithTransport(http.DefaultTransport)},
	}

	r.amd64 = platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"})
	r.arm64 = platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"})
	attestation, err := random.Image(32, 1)
	require.NoError(t, err)

	r.index = mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: r.amd64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: r.arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
		mutate.IndexAddendum{Add: attestation, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}}},
	)
	require.NoError(t, remote.WriteIndex(r.ref(t, "test/multi:1"), r.index, r.opts...))
	require.NoError(t, remote.Write(r.ref(t, "test/single:1"), r.amd64, r.opts...))
	return r
}

func (r *testRegistry) ref(t *testing.T, repo string) name.Reference {
	t.Helper()
	ref, err := name.ParseReference(r.host + "/" + repo)
	require.NoError(t, err)
	return ref
}

func digestOf(t *testing.T, img v1.Image) v1.Hash {
	t.Helper()
	d, err := img.Digest()
	require.NoError(t, err)
	return d
}

// Synthetic: --platform values, valid and malformed; no target showed this.
func TestParsePlatform(t *testing.T) {
	for _, s := range []string{"", "all", " all "} {
		p, err := ParsePlatform(s)
		require.NoError(t, err, s)
		assert.Nil(t, p, s)
	}

	p, err := ParsePlatform("linux/arm64")
	require.NoError(t, err)
	assert.Equal(t, v1.Platform{OS: "linux", Architecture: "arm64"}, *p)

	p, err = ParsePlatform("linux/arm/v7")
	require.NoError(t, err)
	assert.Equal(t, v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, *p)

	for _, s := range []string{"arm64", "linux/", "/arm64", "every"} {
		_, err := ParsePlatform(s)
		assert.Error(t, err, s)
	}

	assert.True(t, IsAllPlatforms("all"))
	assert.False(t, IsAllPlatforms("linux/amd64"))
	assert.False(t, IsAllPlatforms(""))
}

// Synthetic: a two-platform index with one attestation manifest.
func TestIndexPlatformsSkipsAttestations(t *testing.T) {
	r := newTestRegistry(t)
	children, err := IndexPlatforms(r.index)
	require.NoError(t, err)
	require.Len(t, children, 2)
	assert.Equal(t, "linux/amd64", children[0].Platform.String())
	assert.Equal(t, "linux/arm64/v8", children[1].Platform.String())
}

// Synthetic: an in-memory registry with a two-platform index and a
// single-platform image; covers selection, mismatch and the default.
func TestLoadImageFromRegistryForPlatform(t *testing.T) {
	r := newTestRegistry(t)
	multi := r.ref(t, "test/multi:1")

	t.Run("without a platform an index resolves to linux/amd64", func(t *testing.T) {
		img, err := LoadImageFromRegistryForPlatform(multi, nil, r.opts...)
		require.NoError(t, err)
		assert.Equal(t, digestOf(t, r.amd64), digestOf(t, img))
	})

	t.Run("a platform selects that image", func(t *testing.T) {
		img, err := LoadImageFromRegistryForPlatform(multi, &v1.Platform{OS: "linux", Architecture: "arm64"}, r.opts...)
		require.NoError(t, err)
		assert.Equal(t, digestOf(t, r.arm64), digestOf(t, img))
	})

	t.Run("an unknown platform lists the available ones", func(t *testing.T) {
		_, err := LoadImageFromRegistryForPlatform(multi, &v1.Platform{OS: "linux", Architecture: "s390x"}, r.opts...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "has no linux/s390x variant")
		assert.Contains(t, err.Error(), "linux/amd64, linux/arm64/v8")
		assert.NotContains(t, err.Error(), "unknown")
	})

	single := r.ref(t, "test/single:1")
	t.Run("a single-platform image of the requested platform loads", func(t *testing.T) {
		img, err := LoadImageFromRegistryForPlatform(single, &v1.Platform{OS: "linux", Architecture: "amd64"}, r.opts...)
		require.NoError(t, err)
		assert.Equal(t, digestOf(t, r.amd64), digestOf(t, img))
	})

	t.Run("a single-platform image of another platform errors", func(t *testing.T) {
		_, err := LoadImageFromRegistryForPlatform(single, &v1.Platform{OS: "linux", Architecture: "arm64"}, r.opts...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "single-platform linux/amd64 image, not linux/arm64")
	})
}

// Measured: index.docker.io/library/alpine:3, an OCI index read with curl from
// the registry API on 2026-12-04. It lists eight platforms, each followed by
// its buildx attestation manifest ("unknown/unknown"). The fixture rebuilds
// that manifest list in the same order, with random images in place of the
// real ones.
func TestIndexPlatformsAlpine(t *testing.T) {
	measured := []v1.Platform{
		{OS: "linux", Architecture: "amd64"},
		{OS: "linux", Architecture: "arm", Variant: "v6"},
		{OS: "linux", Architecture: "arm", Variant: "v7"},
		{OS: "linux", Architecture: "arm64", Variant: "v8"},
		{OS: "linux", Architecture: "386"},
		{OS: "linux", Architecture: "ppc64le"},
		{OS: "linux", Architecture: "riscv64"},
		{OS: "linux", Architecture: "s390x"},
	}
	addenda := []mutate.IndexAddendum{}
	images := map[string]v1.Image{}
	for _, p := range measured {
		img := platformImage(t, p)
		images[p.String()] = img
		attestation, err := random.Image(32, 1)
		require.NoError(t, err)
		addenda = append(addenda,
			mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &p}},
			mutate.IndexAddendum{Add: attestation, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}}},
		)
	}
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), addenda...)

	children, err := IndexPlatforms(idx)
	require.NoError(t, err)
	got := []string{}
	for _, c := range children {
		got = append(got, c.Platform.String())
	}
	assert.Equal(t, []string{
		"linux/386", "linux/amd64", "linux/arm/v6", "linux/arm/v7",
		"linux/arm64/v8", "linux/ppc64le", "linux/riscv64", "linux/s390x",
	}, got)

	// linux/arm64 matches the arm64/v8 image: the variant is not required
	img, err := SelectPlatform(idx, "alpine:3", v1.Platform{OS: "linux", Architecture: "arm64"})
	require.NoError(t, err)
	assert.Equal(t, digestOf(t, images["linux/arm64/v8"]), digestOf(t, img))

	_, err = SelectPlatform(idx, "alpine:3", v1.Platform{OS: "windows", Architecture: "amd64"})
	require.EqualError(t, err, `the container image "alpine:3" has no windows/amd64 variant, available platforms: linux/386, linux/amd64, linux/arm/v6, linux/arm/v7, linux/arm64/v8, linux/ppc64le, linux/riscv64, linux/s390x`)
}
