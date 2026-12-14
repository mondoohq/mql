// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/connection/tar"
)

// The macOS computer name becomes the asset name as written, accents and
// typographic apostrophes included.
func TestAssetNameKeepsNonASCII(t *testing.T) {
	const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>System</key>
	<dict>
		<key>System</key>
		<dict>
			<key>ComputerName</key>
			<string>André’s MacBook Pro</string>
		</dict>
	</dict>
</dict>
</plist>`
	mfs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mfs, "/Library/Preferences/SystemConfiguration/preferences.plist", []byte(plist), 0o644))

	asset := &inventory.Asset{Name: "host", Platform: &inventory.Platform{Name: "macos"}}
	conn, err := fs.NewFileSystemConnectionWithFs(1, &inventory.Config{}, asset, "/", nil, mfs)
	require.NoError(t, err)

	(&Service{}).assetName(asset, conn)
	assert.Equal(t, "André’s MacBook Pro", asset.Name)
}

// Synthetic: an image whose filesystem could not be saved from the engine (the
// image was removed after discovery, the temporary directory filled up). The
// scan has to fail with the reason instead of reporting a "scratch" image.
func TestDetectFailsWhenImageCannotBeLoaded(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))

	conf := &inventory.Config{
		Type:    "docker-image",
		Options: map[string]string{tar.OPTION_FILE: empty},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	saveErr := errors.New("Error response from daemon: No such image: sha256:a36824f1b4c6")
	conn, err := tar.NewConnection(1, conf, asset, tar.WithFetchFn(func() (string, error) {
		return "", saveErr
	}))
	require.NoError(t, err)

	err = (&Service{}).detect(asset, conn)
	require.ErrorIs(t, err, saveErr)
	assert.Nil(t, asset.Platform)
}
