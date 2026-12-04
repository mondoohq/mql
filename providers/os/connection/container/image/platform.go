// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package image

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"go.mondoo.com/mql/providers/os/connection/container/auth"
)

// PlatformAll asks for every platform of a multi-platform image.
const PlatformAll = "all"

// ParsePlatform reads a --platform value. It returns nil for an empty value
// (keep the default) and for "all", which callers check with IsAllPlatforms.
// Anything else must be os/arch[/variant], e.g. linux/arm64 or linux/arm/v7.
func ParsePlatform(s string) (*v1.Platform, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == PlatformAll {
		return nil, nil
	}
	if !strings.Contains(s, "/") {
		return nil, fmt.Errorf("invalid platform %q: use os/arch[/variant], e.g. linux/arm64, or %q", s, PlatformAll)
	}
	p, err := v1.ParsePlatform(s)
	if err != nil {
		return nil, fmt.Errorf("invalid platform %q: %w", s, err)
	}
	if p.OS == "" || p.Architecture == "" {
		return nil, fmt.Errorf("invalid platform %q: use os/arch[/variant], e.g. linux/arm64, or %q", s, PlatformAll)
	}
	return p, nil
}

// IsAllPlatforms reports whether a --platform value asks for every platform.
func IsAllPlatforms(s string) bool {
	return strings.TrimSpace(s) == PlatformAll
}

// isImagePlatform reports whether an index child is a runnable image rather
// than an attestation manifest, which buildx stores as "unknown/unknown".
func isImagePlatform(p *v1.Platform) bool {
	return p != nil && p.OS != "" && p.OS != "unknown" && p.Architecture != "" && p.Architecture != "unknown"
}

// IndexPlatforms returns the image manifests of an index, without
// attestation manifests, sorted by platform.
func IndexPlatforms(idx v1.ImageIndex) ([]v1.Descriptor, error) {
	manifest, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	children := []v1.Descriptor{}
	for _, d := range manifest.Manifests {
		if !d.MediaType.IsImage() || !isImagePlatform(d.Platform) {
			continue
		}
		children = append(children, d)
	}
	sort.SliceStable(children, func(i, j int) bool {
		return children[i].Platform.String() < children[j].Platform.String()
	})
	return children, nil
}

// SelectPlatform picks the image for platform out of an index. When no child
// matches, the error lists the platforms the index has.
func SelectPlatform(idx v1.ImageIndex, ref string, platform v1.Platform) (v1.Image, error) {
	children, err := IndexPlatforms(idx)
	if err != nil {
		return nil, err
	}
	available := make([]string, 0, len(children))
	for _, d := range children {
		if d.Platform.Satisfies(platform) {
			return idx.Image(d.Digest)
		}
		available = append(available, d.Platform.String())
	}
	return nil, fmt.Errorf("the container image %q has no %s variant, available platforms: %s", ref, platform.String(), strings.Join(available, ", "))
}

// checkImagePlatform checks that a single-platform image is the platform the
// user asked for, since there is nothing to choose from.
func checkImagePlatform(img v1.Image, ref string, platform v1.Platform) error {
	cfg, err := img.ConfigFile()
	if err != nil {
		return err
	}
	have := cfg.Platform()
	if have == nil {
		// the config does not say, so there is nothing to check against
		return nil
	}
	if !have.Satisfies(platform) {
		return fmt.Errorf("the container image %q is a single-platform %s image, not %s", ref, have.String(), platform.String())
	}
	return nil
}

// LoadImageFromRegistryForPlatform loads ref, picking platform out of a
// multi-platform index. A nil platform keeps LoadImageFromRegistry's
// behavior, which resolves an index to its linux/amd64 image.
func LoadImageFromRegistryForPlatform(ref name.Reference, platform *v1.Platform, opts ...remote.Option) (v1.Image, error) {
	if platform == nil {
		return LoadImageFromRegistry(ref, opts...)
	}
	if len(opts) == 0 {
		opts = auth.DefaultOpts(ref.Name(), false)
	}
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		if errors.Is(err, remote.ErrSchema1) {
			return nil, fmt.Errorf("the container image %q uses Docker schema1 manifests which are no longer supported, try upgrading the image to a newer version", ref.Name())
		}
		return nil, err
	}
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, err
		}
		return SelectPlatform(idx, ref.Name(), *platform)
	}
	img, err := desc.Image()
	if err != nil {
		return nil, err
	}
	if err := checkImagePlatform(img, ref.Name(), *platform); err != nil {
		return nil, err
	}
	return img, nil
}
