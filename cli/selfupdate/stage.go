// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/cli/config"
	"go.mondoo.com/mql/providers/core/resources/versions/semver"
)

// CheckAndUpdate and CheckLocalAndUpdate replace the process as soon as they
// find a newer version. That suits a command, which checks before it does any
// work. A long-running service has to pick the moment itself, between two units
// of work, and has to be able to pass over a version that did not work for it.
// Stage and LocalUpdate are the same flow without the restart.

// manifestTimeout bounds reading the release manifest, retries included.
const manifestTimeout = 60 * time.Second

// Staged is a binary in the bin path that is newer than the running one.
type Staged struct {
	Path    string
	Version string
}

// LocalUpdate returns the binary in the bin path when it is newer than
// cfg.CurrentVersion, and nil when there is none or when self-update is
// disabled. It performs no network access and does not start the new version.
func LocalUpdate(cfg Config) (*Staged, error) {
	binPath, binName, currentVersion, ok, err := updatePreflight(cfg)
	if err != nil || !ok {
		return nil, err
	}
	return newerLocalBinary(binPath, binName, currentVersion)
}

// newerLocalBinary returns the binary in binPath if it is newer than
// currentVersion, nil otherwise.
func newerLocalBinary(binPath, binName, currentVersion string) (*Staged, error) {
	localBinary := filepath.Join(binPath, binName)
	if _, err := os.Stat(localBinary); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	// Get the version of the local binary by running it with "version" command
	// and parsing the output
	localVersion, err := getLocalBinaryVersion(localBinary)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get local binary version")
	}

	cmp, err := semver.Parser{}.Compare(localVersion, currentVersion)
	if err != nil {
		return nil, errors.Wrap(err, "failed to compare versions")
	}
	if cmp <= 0 {
		return nil, nil
	}
	return &Staged{Path: localBinary, Version: localVersion}, nil
}

// Stage downloads the newest release into the bin path when it is newer than
// cfg.CurrentVersion, and returns it without starting it. It returns nil when
// there is nothing to install.
//
// skip, when set, is asked about the offered version before the download; true
// passes over it. The caller decides how often to call this, so RefreshInterval
// is not consulted.
//
// The download is unpacked and started once with "version" in a directory of
// its own. Only a binary that runs and reports the version the manifest named
// replaces the one in the bin path, so a broken release leaves the previous
// update in place. It always installs as with Config.StrictInstall.
func Stage(ctx context.Context, cfg Config, skip func(version string) bool) (*Staged, error) {
	binPath, binName, currentVersion, ok, err := updatePreflight(cfg)
	if err != nil || !ok {
		return nil, err
	}

	manifestCtx, cancel := context.WithTimeout(ctx, manifestTimeout)
	defer cancel()
	release, err := getLatestReleaseFrom(manifestCtx, cfg.releaseURLs())
	if err != nil {
		return nil, errors.Wrap(err, "failed to fetch latest release")
	}

	// The same rule as in CheckAndUpdate: stable never installs a pre-release.
	if channel := config.GetUpdateChannel(); channel != config.ChannelPreview &&
		config.IsPrereleaseVersion(release.Version) {
		return nil, errors.Newf("refusing pre-release %s offered on the %s channel", release.Version, channel)
	}

	cmp, err := semver.Parser{}.Compare(release.Version, currentVersion)
	if err != nil {
		return nil, errors.Wrap(err, "failed to compare versions")
	}
	if cmp <= 0 || (skip != nil && skip(release.Version)) {
		return nil, nil
	}

	if err := checkWritable(binPath); err != nil {
		return nil, err
	}
	if err := cfg.checkSignature(manifestCtx, release); err != nil {
		return nil, err
	}
	// Inside the bin path, so the final rename stays on one filesystem.
	tmpDir, err := os.MkdirTemp(binPath, ".stage-*")
	if err != nil {
		return nil, errors.Wrap(err, "failed to create staging directory")
	}
	defer os.RemoveAll(tmpDir)

	log.Info().
		Str("current", currentVersion).
		Str("latest", release.Version).
		Msgf("new version of %s available, downloading", cfg.BinaryName)
	downloaded, err := downloadAndInstall(ctx, release, tmpDir, cfg.BinaryName, true)
	if err != nil {
		return nil, errors.Wrap(err, "failed to download update")
	}

	version, err := getLocalBinaryVersion(downloaded)
	if err != nil {
		return nil, errors.Wrapf(err, "downloaded %s %s does not run", cfg.BinaryName, release.Version)
	}
	if version != release.Version {
		return nil, errors.Newf("downloaded %s reports version %q, the release manifest says %q",
			cfg.BinaryName, version, release.Version)
	}

	staged := filepath.Join(binPath, binName)
	if err := os.Rename(downloaded, staged); err != nil {
		return nil, errors.Wrap(err, "failed to install update")
	}
	return &Staged{Path: staged, Version: version}, nil
}
