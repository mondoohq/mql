// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package detector

import (
	archivetar "archive/tar"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/docker"
	"go.mondoo.com/mql/providers/os/connection/tar"
)

// debian:12's os-release, as exported from a stopped container
const debian12OsRelease = `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
`

// A stopped container is scanned from an export of its filesystem. It was
// reported as kind baremetal with no runtime ("Bare metal system"), because
// only the tar and running-container connections set the kind.
func TestStoppedContainerIsAContainer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	tw := archivetar.NewWriter(f)
	require.NoError(t, tw.WriteHeader(&archivetar.Header{Name: "etc/os-release", Typeflag: archivetar.TypeReg, Mode: 0o644, Size: int64(len(debian12OsRelease))}))
	_, err = tw.Write([]byte(debian12OsRelease))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	tc, err := tar.NewConnection(0, &inventory.Config{Type: "docker-snapshot", Options: map[string]string{tar.OPTION_FILE: path}}, &inventory.Asset{})
	require.NoError(t, err)

	pf, ok := DetectOS(&docker.SnapshotConnection{Connection: tc})
	require.True(t, ok)
	assert.Equal(t, "debian", pf.Name)
	assert.Equal(t, "container", pf.Kind)
	assert.Equal(t, "docker-container", pf.Runtime)
}

// A stopped container reports the architecture it reports while it runs, and
// the one a local scan inside it reports: the image config's arm64, spelled
// the way uname does (aarch64).
func TestStoppedContainerArchitecture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	tw := archivetar.NewWriter(f)
	require.NoError(t, tw.WriteHeader(&archivetar.Header{Name: "etc/os-release", Typeflag: archivetar.TypeReg, Mode: 0o644, Size: int64(len(debian12OsRelease))}))
	_, err = tw.Write([]byte(debian12OsRelease))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	tc, err := tar.NewConnection(0, &inventory.Config{Type: "docker-snapshot", Options: map[string]string{tar.OPTION_FILE: path}}, &inventory.Asset{})
	require.NoError(t, err)
	tc.PlatformArchitecture = "arm64"

	pf, ok := DetectOS(&docker.SnapshotConnection{Connection: tc})
	require.True(t, ok)
	assert.Equal(t, "aarch64", pf.Arch)
}

// Measured: alpine:3.25 on arm64, 2026-12-05. A local scan inside the
// container reported aarch64 (uname -m), a scan of the image arm64 (its
// config), so one image had two platform purls.
func TestContainerImageArchitecture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(path)
	require.NoError(t, err)
	tw := archivetar.NewWriter(f)
	require.NoError(t, tw.WriteHeader(&archivetar.Header{Name: "etc/os-release", Typeflag: archivetar.TypeReg, Mode: 0o644, Size: int64(len(debian12OsRelease))}))
	_, err = tw.Write([]byte(debian12OsRelease))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	for config, want := range map[string]string{"arm64": "aarch64", "amd64": "x86_64"} {
		tc, err := tar.NewConnection(0, &inventory.Config{Type: "tar", Options: map[string]string{tar.OPTION_FILE: path}}, &inventory.Asset{})
		require.NoError(t, err)
		tc.PlatformArchitecture = config

		pf, ok := DetectOS(tc)
		require.True(t, ok)
		assert.Equal(t, "container-image", pf.Kind)
		assert.Equal(t, want, pf.Arch, config)
	}
}

func TestImageArch(t *testing.T) {
	linux := &inventory.Platform{Family: []string{"debian", "linux", "unix", "os"}}
	assert.Equal(t, "aarch64", imageArch(linux, "arm64"))
	assert.Equal(t, "x86_64", imageArch(linux, "amd64"))
	// Synthetic: uname spells 32-bit arm by ISA revision, which the config's
	// arm does not carry, and an empty config stays empty.
	assert.Equal(t, "arm", imageArch(linux, "arm"))
	assert.Equal(t, "", imageArch(linux, ""))
	// Synthetic: Windows images keep the config's value.
	windows := &inventory.Platform{Family: []string{"windows", "os"}}
	assert.Equal(t, "amd64", imageArch(windows, "amd64"))
}
