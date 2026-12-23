// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package container

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/cli/tmp"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/container/auth"
	"go.mondoo.com/mql/providers/os/connection/container/image"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/providers/os/id/containerid"
	"go.mondoo.com/mql/providers/os/resources/discovery/container_registry"
)

const (
	// used to cache the oci format tar file when the inventory requests to create it alongside the extracted file system tar
	OPTION_FILE_OCI = "oci-path"
	// tar the image in the format you get when running `docker save <image> > <image>.tar` containing layers and manifest.json
	INCLUDE_OCI_TAR_OPT_KEY             = "include-oci-tar"
	optionRuntimeImageMaxBytes          = "runtime-cache-max-image-bytes"
	optionRuntimeImageMaxBytesRemaining = "runtime-cache-max-image-bytes-remaining"
)

var ErrRuntimeImageTooLarge = errors.New("runtime image exceeds configured byte limit")

// NewImageConnection uses a container image reference as input and creates a tar connection.
func NewImageConnection(id uint32, conf *inventory.Config, asset *inventory.Asset, img v1.Image, ref name.Reference) (*tar.Connection, error) {
	return NewImageConnectionWithCloseFn(id, conf, asset, img, ref, nil)
}

// NewImageConnectionWithCloseFn is NewImageConnection with a closeFn called
// and the optional cleanupDirs removed when the connection is closed.
func NewImageConnectionWithCloseFn(id uint32, conf *inventory.Config, asset *inventory.Asset, img v1.Image, ref name.Reference, closeFn func(), cleanupDirs ...string) (*tar.Connection, error) {
	// FIXME: DEPRECATED, remove in v12.0 vv
	// The DelayDiscovery flag should always be set from v12
	if conf.Options == nil || conf.Options[plugin.DISABLE_DELAYED_DISCOVERY_OPTION] == "" {
		conf.DelayDiscovery = true // Delay discovery, to make sure we don't directly download the image
	}
	// ^^
	return newImageTarConnectionWithCloseFn(id, conf, asset, img, ref, includeOciTar(conf), closeFn, cleanupDirs...)
}

// newImageTarConnection extracts img's flattened filesystem to a temporary tar
// file and wraps it in a tar.Connection. When includeOci is true and ref is
// non-nil, it also writes a sibling OCI-format tarball alongside. The temp
// files are removed on connection close, along with any cleanupDirs.
func newImageTarConnection(id uint32, conf *inventory.Config, asset *inventory.Asset, img v1.Image, ref name.Reference, includeOci bool, cleanupDirs ...string) (*tar.Connection, error) {
	return newImageTarConnectionWithCloseFn(id, conf, asset, img, ref, includeOci, nil, cleanupDirs...)
}

func newImageTarConnectionWithCloseFn(id uint32, conf *inventory.Config, asset *inventory.Asset, img v1.Image, ref name.Reference, includeOci bool, closeFn func(), cleanupDirs ...string) (*tar.Connection, error) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	maxBytes := int64(-1)
	raw := conf.Options[optionRuntimeImageMaxBytesRemaining]
	internalBudget := raw != ""
	if raw == "" {
		raw = conf.Options[optionRuntimeImageMaxBytes]
	}
	if raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || parsed < 0 || (!internalBudget && parsed < 1) {
			return nil, fmt.Errorf("invalid runtime image byte budget %q", raw)
		}
		maxBytes = parsed
	}

	extractedFsTar, err := tmp.File()
	if err != nil {
		return nil, err
	}
	conf.Options[tar.OPTION_FILE] = extractedFsTar.Name()

	var ociTar *os.File
	var closeOnce sync.Once
	cleanup := func() {
		closeOnce.Do(func() {
			_ = extractedFsTar.Close()
			if err := os.Remove(extractedFsTar.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Warn().Err(err).Str("tar", extractedFsTar.Name()).Msg("tar> failed to remove temporary tar file")
			}
			if ociTar != nil {
				_ = ociTar.Close()
				if err := os.Remove(ociTar.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
					log.Warn().Err(err).Str("tar", ociTar.Name()).Msg("tar> failed to remove temporary OCI tar file")
				}
			}
			for _, dir := range cleanupDirs {
				if dir == "" {
					continue
				}
				if err := os.RemoveAll(dir); err != nil {
					log.Warn().Err(err).Str("dir", dir).Msg("tar> failed to remove temporary cache directory")
				}
			}
			if closeFn != nil {
				closeFn()
			}
		})
	}
	if includeOci && ref != nil {
		ociTar, err = tmp.File()
		if err != nil {
			cleanup()
			return nil, err
		}
		conf.Options[OPTION_FILE_OCI] = ociTar.Name()
	}

	conn, err := tar.NewConnection(id, conf, asset,
		tar.WithFetchFn(func() (string, error) {
			limit, err := imageSizeLimit()
			if err != nil {
				// Reuse cleanup(), not just the file removal: the scan's image
				// slot (closeFn) and cleanupDirs are released now rather than
				// when the connection closes.
				cleanup()
				return "", err
			}
			log.Debug().Str("tar", extractedFsTar.Name()).Msg("tar> starting image extract to temporary file")
			// Two independent caps apply: the env-wide limit and the byte
			// budget the caller passed for this connection. A limit of 0
			// disables the env-wide one.
			var extractErr error
			src := limitImageSize(mutate.Extract(img), limit)
			if maxBytes >= 0 {
				extractErr = streamToTmpFileLimited(src, extractedFsTar, maxBytes)
			} else {
				extractErr = tar.StreamToTmpFile(src, extractedFsTar)
			}
			if extractErr != nil {
				log.Debug().Str("tar", extractedFsTar.Name()).Msg("tar> failed to save image tar")
				cleanup()
				return "", extractErr
			}
			if ociTar != nil {
				log.Debug().Str("oci_tar", ociTar.Name()).Msg("tar> saving image in oci format")
				if err := tarball.Write(ref, img, ociTar); err != nil {
					cleanup()
					return "", err
				}
			}
			log.Debug().Str("tar", extractedFsTar.Name()).Msg("tar> extracted image to temporary file")
			return extractedFsTar.Name(), nil
		}),
		tar.WithCloseFn(func() {
			log.Debug().Str("tar", extractedFsTar.Name()).Msg("tar> remove temporary tar file on connection close")
			cleanup()
		}),
	)
	if err != nil {
		cleanup()
		return nil, err
	}
	return conn, nil
}

type limitedFileWriter struct {
	file         *os.File
	written, max int64
}

func (w *limitedFileWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.max-w.written {
		return 0, ErrRuntimeImageTooLarge
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	return n, err
}
func streamToTmpFileLimited(r io.ReadCloser, out *os.File, max int64) (err error) {
	// Always close both streams, even when the copy fails, and surface any
	// close error to the caller as tar.StreamToTmpFile does.
	defer func() { err = errors.Join(err, r.Close()) }()
	defer func() { err = errors.Join(err, out.Close()) }()
	_, err = io.Copy(&limitedFileWriter{file: out, max: max}, r)
	return err
}

func includeOciTar(conf *inventory.Config) bool {
	return conf.Options[INCLUDE_OCI_TAR_OPT_KEY] == "true"
}

// NewRegistryImage loads a container image from a remote registry
func NewRegistryImage(id uint32, conf *inventory.Config, asset *inventory.Asset) (*tar.Connection, error) {
	ref, err := name.ParseReference(conf.Host, name.WeakValidation)
	if err != nil {
		return nil, errors.New("invalid container registry reference: " + conf.Host)
	}
	log.Debug().Str("ref", ref.Name()).Msg("found valid container registry reference")

	registryOpts, err := container_registry.RemoteOptionsFromConfigOptions(conf)
	if err != nil {
		return nil, err
	}
	registryOpts = append(registryOpts, auth.AuthOption(ref.Name(), conf.Credentials))
	// "all" was already expanded into one asset per platform by discovery, so
	// here it falls back to the default like an unset value.
	platform, err := image.ParsePlatform(conf.Options[shared.ImagePlatformOption])
	if err != nil {
		return nil, err
	}
	img, err := image.LoadImageFromRegistryForPlatform(ref, platform, registryOpts...)
	if err != nil {
		return nil, err
	}
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}

	// The layers are read once, straight from the registry, while the image is
	// flattened into the temporary tar file. They are not held in memory and
	// not written to disk a second time.
	conn, err := NewImageConnection(id, conf, asset, img, ref)
	if err != nil {
		return nil, err
	}

	var identifier string
	hash, err := img.Digest()
	if err == nil {
		identifier = containerid.MondooContainerImageID(hash.String())
	}

	conn.PlatformIdentifier = identifier
	conn.Metadata.Name = containerid.ShortContainerImageID(hash.String())

	repoName := ref.Context().Name()
	imgDigest := hash.String()
	containerAssetName := repoName + "@" + containerid.ShortContainerImageID(imgDigest)
	if asset.Name == "" {
		asset.Name = containerAssetName
	}
	if len(asset.PlatformIds) == 0 {
		asset.PlatformIds = []string{identifier}
	} else {
		if !slices.Contains(asset.PlatformIds, identifier) {
			asset.PlatformIds = append(asset.PlatformIds, identifier)
		}
	}

	// set the platform architecture using the image configuration
	var arch string
	imgConfig, err := img.ConfigFile()
	if err == nil {
		conn.PlatformArchitecture = imgConfig.Architecture
		conn.ImageConfig = tar.ImageConfigFrom(imgConfig)
		arch = imgConfig.Architecture
	}

	// Seed-lane claim: the resolved platform image's digest plus its
	// manifest as proof of possession. It sits next to any discovery claim that
	// carries the index digest, which is how the server learns the alias.
	AttachResolvedImageClaim(asset, img, conf.Host, arch)

	labels := map[string]string{}
	labels["docker.io/digests"] = ref.String()

	manifest, err := img.Manifest()
	if err == nil {
		labels["mondoo.com/image-id"] = manifest.Config.Digest.String()
	}
	// Where the image comes from: its source repository and revision.
	if imgConfig != nil {
		containerid.CopyProvenanceLabels(labels, imgConfig.Config.Labels)
	}

	conn.Metadata.Labels = labels
	if asset.Labels == nil {
		asset.Labels = map[string]string{}
	}

	maps.Copy(asset.Labels, labels)

	return conn, err
}

// maxClaimManifestBytes caps the manifest attached to a seed-lane claim. The
// server rejects requests over 8 MiB and SynchronizeAssets batches many assets
// into one request, so a single oversized manifest (base64 adds a third on top)
// could fail the whole batch. Real image manifests are a few KiB; a manifest
// over the cap is dropped and the claim is sent with digest, ref and arch only.
const maxClaimManifestBytes = 256 * 1024

// AttachResolvedImageClaim appends a container-image claim for the image the
// registry connection resolved to: its digest, the reference it was addressed
// by, its architecture (left out when empty) and its base64-encoded raw
// manifest. The claim is only attached when both the digest and the manifest
// can be read. A manifest larger than maxClaimManifestBytes is left out of the
// claim, which is still attached. Claims are best-effort: failures are logged
// at debug level and never affect the connection.
func AttachResolvedImageClaim(asset *inventory.Asset, img v1.Image, ref, arch string) {
	digest, err := img.Digest()
	if err != nil {
		log.Debug().Err(err).Msg("skipping image claim, cannot read image digest")
		return
	}
	manifest, err := img.RawManifest()
	if err != nil {
		log.Debug().Err(err).Msg("skipping image claim, cannot read image manifest")
		return
	}
	claim := inventory.NewContainerImageClaim(digest.String(), ref, arch)
	if len(manifest) > maxClaimManifestBytes {
		log.Debug().
			Str("digest", digest.String()).
			Int("manifest_bytes", len(manifest)).
			Int("max_bytes", maxClaimManifestBytes).
			Msg("image claim manifest exceeds the size cap, attaching the claim without it")
	} else {
		claim.Claims[inventory.AssetClaimManifest] = base64.StdEncoding.EncodeToString(manifest)
	}
	asset.AddClaim(claim)
}

// NewFromTar opens a container-image tar file (OCI format) and exposes its
// flattened filesystem as a tar.Connection. The input tar is re-extracted to a
// temporary flat tar; the original file is left untouched.
func NewFromTar(id uint32, conf *inventory.Config, asset *inventory.Asset) (*tar.Connection, error) {
	if conf == nil || len(conf.Options[tar.OPTION_FILE]) == 0 {
		return nil, errors.New("tar provider requires a valid tar file")
	}

	img, err := tarball.ImageFromPath(conf.Options[tar.OPTION_FILE], nil)
	if err != nil {
		return nil, err
	}
	return NewFromTarImage(id, conf, asset, img)
}

// NewFromTarImage is NewFromTar for an image tarball the caller already
// opened, so the archive is not parsed twice.
func NewFromTarImage(id uint32, conf *inventory.Config, asset *inventory.Asset, img v1.Image) (*tar.Connection, error) {

	// Resolve the digest before creating the tar connection so a Digest()
	// failure doesn't leak the temp file that newImageTarConnection allocates,
	// and so the caller surfaces the same error the pre-refactor code did
	// instead of silently ending up with an empty PlatformIdentifier.
	hash, err := img.Digest()
	if err != nil {
		return nil, err
	}

	// includeOci=false because the input *is* an OCI tar already; we don't need
	// to emit a second one. Pass nil ref since the OCI-write path is skipped.
	conn, err := newImageTarConnection(id, conf, asset, img, nil, false)
	if err != nil {
		return nil, err
	}

	conn.PlatformIdentifier = containerid.MondooContainerImageID(hash.String())
	if imgConfig, err := img.ConfigFile(); err == nil && imgConfig != nil {
		conn.ImageConfig = tar.ImageConfigFrom(imgConfig)
		conn.PlatformArchitecture = imgConfig.Architecture
	}
	return conn, nil
}

// OpenImageTarball opens path as a saved image (`docker save`, which carries
// a manifest.json). It reports false for anything else, such as an exported
// filesystem.
func OpenImageTarball(path string) (v1.Image, bool) {
	if path == "" {
		return nil, false
	}
	img, err := tarball.ImageFromPath(path, nil)
	if err != nil {
		return nil, false
	}
	return img, true
}
