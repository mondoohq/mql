// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Measured: /var/lib/chisel/manifest.wall of docker.io/ubuntu/python:3.12-24.04_stable
// (linux/amd64), 2026-12-14, cut down to these records. The full manifest
// lists 26 packages, 100 slices and 1312 paths.
const chiselManifestMeasured = `{"jsonwall":"1.0","schema":"1.0","count":2755}
{"kind":"content","slice":"openssl_config","path":"/etc/ssl/certs/"}
{"kind":"package","name":"ca-certificates","version":"20260816ubuntu0.24.04.2","sha256":"f9fbacd417b515450b831032cc39d18059e9874e67525679a43c16071dabf9a0","arch":"all"}
{"kind":"package","name":"libc6","version":"2.39-0ubuntu8.12","sha256":"d821b41fc59cb4978ecd53bc83e5c964ac15d305c8d2ac4c8a35aebe55010fb9","arch":"amd64"}
{"kind":"package","name":"python3.12-minimal","version":"3.12.3-1ubuntu0.17","sha256":"d452689b9660845345a4c3e05e4ad82c082d5474e04031b7aa47f1a6d5610a6e","arch":"amd64"}
{"kind":"path","path":"/etc/ssl/certs/","mode":"0755","slices":["openssl_config","openssl_data"]}
{"kind":"path","path":"/etc/ssl/certs/ca-certificates.crt","mode":"0644","slices":["ca-certificates_data"],"sha256":"8f2adf96b87e9da120f700d292f446ffe20062d9f57eaa2449ae67a09af970c3","final_sha256":"64e7c24b0536b525fb19b145768bd5e6e12ced0df3db837c34553ea789acd143","size":180744}
{"kind":"path","path":"/usr/bin/python3.12","mode":"0755","slices":["python3.12-minimal_bins"],"sha256":"e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f","size":8020928}
{"kind":"slice","name":"ca-certificates_data"}
{"kind":"slice","name":"python3.12-minimal_bins"}
`

func zstdBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	require.NoError(t, err)
	_, err = w.Write([]byte(s))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

var chiselPlatform = &inventory.Platform{
	Name:    "ubuntu",
	Version: "24.04",
	Arch:    "x86_64",
	Family:  []string{"debian", "linux", "unix", "os"},
}

// assertSameAsDpkgStatus checks that a package read from a chisel manifest has
// the identity the dpkg status parser gives the same package on a full image,
// so vulnerability matching treats both the same.
func assertSameAsDpkgStatus(t *testing.T, got Package) {
	t.Helper()
	stanza := "Package: " + got.Name + "\nStatus: install ok installed\nArchitecture: " + got.Arch + "\nVersion: " + got.Version + "\n"
	want, err := ParseDpkgPackages(chiselPlatform, strings.NewReader(stanza))
	require.NoError(t, err)
	require.Len(t, want, 1)
	assert.Equal(t, want[0].PUrl, got.PUrl)
	assert.Equal(t, want[0].CPEs, got.CPEs)
	assert.Equal(t, want[0].Epoch, got.Epoch)
}

func TestParseChiselManifest(t *testing.T) {
	pkgs, err := parseChiselManifest(chiselPlatform, bytes.NewReader(zstdBytes(t, chiselManifestMeasured)))
	require.NoError(t, err)
	require.Len(t, pkgs, 3)

	byName := map[string]Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}

	ca := byName["ca-certificates"]
	assert.Equal(t, "20260816ubuntu0.24.04.2", ca.Version)
	assert.Equal(t, "all", ca.Arch)
	assert.Equal(t, DpkgPkgFormat, ca.Format)
	assert.Equal(t, PkgFilesIncluded, ca.FilesAvailable)
	assert.Equal(t, []FileRecord{{Path: "/etc/ssl/certs/ca-certificates.crt"}}, ca.Files)
	assertSameAsDpkgStatus(t, ca)

	py := byName["python3.12-minimal"]
	assert.Equal(t, "3.12.3-1ubuntu0.17", py.Version)
	assert.Equal(t, []FileRecord{{Path: "/usr/bin/python3.12"}}, py.Files)
	assert.True(t, py.pythonCandidate)

	// libc6 placed no path in this cut-down manifest; the shared directory
	// /etc/ssl/certs/ is nobody's file.
	assert.Empty(t, byName["libc6"].Files)
	assert.NotEmpty(t, byName["libc6"].CPEs)
}

func TestParseChiselManifestEpochAndSharedPath(t *testing.T) {
	// Synthetic: an epoch version and a file two packages' slices both place;
	// no measured manifest showed either.
	manifest := `{"jsonwall":"1.0","schema":"1.0","count":4}
{"kind":"package","name":"zlib1g","version":"1:1.3.dfsg-3.1ubuntu2.1","arch":"amd64"}
{"kind":"package","name":"zlib1g-dev","version":"1:1.3.dfsg-3.1ubuntu2.1","arch":"amd64"}
{"kind":"path","path":"/usr/share/doc/zlib1g/copyright","mode":"0644","slices":["zlib1g_copyright","zlib1g-dev_copyright","zlib1g_libs"]}
`
	pkgs, err := parseChiselManifest(chiselPlatform, bytes.NewReader(zstdBytes(t, manifest)))
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	assert.Equal(t, "1", pkgs[0].Epoch)
	assertSameAsDpkgStatus(t, pkgs[0])
	// One file record per package, even when two of its slices place the file.
	assert.Equal(t, []FileRecord{{Path: "/usr/share/doc/zlib1g/copyright"}}, pkgs[0].Files)
	assert.Equal(t, []FileRecord{{Path: "/usr/share/doc/zlib1g/copyright"}}, pkgs[1].Files)
}

func TestParseChiselManifestErrors(t *testing.T) {
	// Synthetic: broken manifests.
	_, err := parseChiselManifest(chiselPlatform, bytes.NewReader(zstdBytes(t, `{"jsonwall":"1.0","schema":"1.0","count":0}`+"\n")))
	assert.Error(t, err, "a manifest without packages")

	_, err = parseChiselManifest(chiselPlatform, bytes.NewReader(zstdBytes(t, "{\"kind\":\"package\",\n")))
	assert.Error(t, err, "a truncated record")

	_, err = parseChiselManifest(chiselPlatform, strings.NewReader(chiselManifestMeasured))
	assert.Error(t, err, "a manifest that is not zstd-compressed")

	// Synthetic: a valid manifest padded past the size cap with blank lines,
	// which compress to almost nothing.
	padded := chiselManifestMeasured + strings.Repeat("\n", chiselMaxManifest)
	_, err = parseChiselManifest(chiselPlatform, bytes.NewReader(zstdBytes(t, padded)))
	assert.ErrorContains(t, err, "size limit")
}

func TestDebPkgManagerListChiselManifest(t *testing.T) {
	// Measured shape: a chiseled Ubuntu image has the manifest and no
	// /var/lib/dpkg/status or status.d.
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, chiselManifestPath, zstdBytes(t, chiselManifestMeasured), 0o644))

	dpm := &DebPkgManager{conn: &dpkgImageConn{fs: fs}, platform: chiselPlatform}
	pkgs, err := dpm.List()
	require.NoError(t, err)
	names := []string{}
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	assert.ElementsMatch(t, []string{"ca-certificates", "libc6", "python3.12-minimal"}, names)
}

func TestDebPkgManagerListWithoutAnyDatabase(t *testing.T) {
	// Synthetic: no dpkg database and no chisel manifest is still an error.
	dpm := &DebPkgManager{conn: &dpkgImageConn{fs: afero.NewMemMapFs()}, platform: chiselPlatform}
	_, err := dpm.List()
	assert.Error(t, err)
}
