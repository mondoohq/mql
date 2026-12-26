// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/container"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/utils/syncx"
)

// References that normalize to the same name are separate resources, each
// reporting the reference it was asked for.
func TestContainerImageIsKeyedByReference(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	refs := []string{
		"alpine",
		"docker.io/library/alpine:latest",
		"index.docker.io/library/alpine",
	}
	for _, ref := range refs {
		_, res, err := initContainerImage(runtime, map[string]*llx.RawData{
			"reference": llx.StringData(ref),
		})
		require.NoError(t, err)
		img := res.(*mqlContainerImage)
		assert.Equal(t, ref, img.Reference.Data)
		assert.Equal(t, "index.docker.io/library/alpine:latest", img.Name.Data)
	}
}

func TestResolveContainerID(t *testing.T) {
	idOf := func(s string) string { return s }
	// Synthetic: ids shaped like engine ids; the rule matters, not the values.
	ids := []string{
		"sha256:d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927",
		"sha256:db0c453ec2f712af2dd84861feb7ac1d3a082f21ca08a8dde52d5d1e1bf69e91",
		"sha256:1c3ba173e3fb1617630b113a9388a568220cb505b52e5b356d637105925ea999",
		// the same image again, as an engine lists it once per tag
		"sha256:1c3ba173e3fb1617630b113a9388a568220cb505b52e5b356d637105925ea999",
	}

	cases := []struct {
		name     string
		id       string
		want     string
		err      string
		notFound bool
	}{
		{name: "full id", id: ids[0], want: ids[0]},
		{name: "full id without algorithm", id: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927", want: ids[0]},
		{name: "short id", id: "d2482869a6b8", want: ids[0]},
		{name: "short id with algorithm", id: "sha256:d2482869a6b8", want: ids[0]},
		{name: "duplicates count once", id: "1c3b", want: ids[2]},
		{name: "ambiguous prefix", id: "d", err: `docker.image id "d" is ambiguous, 2 ids start with it`},
		{name: "ambiguous prefix with algorithm", id: "sha256:d", err: `docker.image id "sha256:d" is ambiguous, 2 ids start with it`},
		{name: "no match", id: "ffff", err: `docker.image with id "ffff" not found`, notFound: true},
		{name: "empty", id: "", err: "cannot look for a docker.image with an empty id"},
		{name: "algorithm only", id: "sha256:", err: "cannot look for a docker.image with an empty id"},
	}
	for _, kase := range cases {
		t.Run(kase.name, func(t *testing.T) {
			got, err := resolveContainerID("docker.image", kase.id, ids, idOf)
			if kase.err != "" {
				require.EqualError(t, err, kase.err)
				assert.Equal(t, kase.notFound, errors.Is(err, llx.ErrNotFound), "not found kind")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, kase.want, got)
		})
	}
}

// An exact id wins over a longer id it is the start of. Engine ids all have
// the same length, so this only shows up for ids of mixed length.
func TestResolveContainerIDExactWins(t *testing.T) {
	// Synthetic: ids of mixed length; no engine showed this.
	ids := []string{"abcdef", "abc", "abcxyz"}
	got, err := resolveContainerID("podman.pod", "abc", ids, func(s string) string { return s })
	require.NoError(t, err)
	assert.Equal(t, "abc", got)
}

// scanImage saves an image with this configuration to a file and connects to
// it the way a scan of that file does. ref is the reference the image was
// found under, "" for a saved image.
func scanImage(t *testing.T, cfg v1.ConfigFile, ref string) *plugin.Runtime {
	t.Helper()
	img, err := mutate.ConfigFile(empty.Image, &cfg)
	require.NoError(t, err)
	tag, err := name.NewTag("example.com/app:1")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, tarball.WriteToFile(path, tag, img))

	conf := &inventory.Config{Options: map[string]string{tar.OPTION_FILE: path}}
	conn, err := container.NewFromTar(1, conf, &inventory.Asset{Connections: []*inventory.Config{conf}})
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	if ref != "" {
		conn.Metadata.Labels = map[string]string{"docker.io/digests": ref}
	}
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func containerImage(t *testing.T, runtime *plugin.Runtime, args map[string]*llx.RawData) *mqlContainerImage {
	t.Helper()
	_, res, err := initContainerImage(runtime, args)
	require.NoError(t, err)
	return res.(*mqlContainerImage)
}

// Synthetic: an image with every field the configuration can hold.
func TestScannedContainerImageConfig(t *testing.T) {
	const ref = "registry.example.com/app:1"
	built := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	runtime := scanImage(t, v1.ConfigFile{
		OS:      "linux",
		Created: v1.Time{Time: built},
		Config: v1.Config{
			User:         "1001:1001",
			Entrypoint:   []string{"/bin/app", "--listen=example"},
			Cmd:          []string{"serve"},
			ExposedPorts: map[string]struct{}{"8080/tcp": {}, "53/udp": {}},
			Healthcheck:  &v1.HealthConfig{Test: []string{"CMD", "true"}},
			// The base has the name the image is published under.
			Labels: map[string]string{"org.opencontainers.image.base.name": ref},
		},
	}, ref)

	// Asked for with and without its reference, it is the scanned image.
	for _, args := range []map[string]*llx.RawData{{}, {"reference": llx.StringData(ref)}} {
		img := containerImage(t, runtime, args)
		assert.Equal(t, ref, img.Reference.Data)
		assert.Equal(t, "1001:1001", img.GetUser().Data)
		assert.False(t, img.GetRunsAsRoot().Data)
		assert.False(t, img.RunsAsRoot.IsNull())
		assert.Equal(t, "/bin/app", img.GetProgram().Data)
		assert.Equal(t, []any{"53/udp", "8080/tcp"}, img.GetExposedPorts().Data)
		assert.True(t, img.GetHasHealthcheck().Data)
		require.NotNil(t, img.GetCreatedAt().Data)
		assert.True(t, built.Equal(*img.GetCreatedAt().Data))

		base := img.GetBaseImage()
		require.NoError(t, base.Error)
		require.NotNil(t, base.Data)
		assert.Equal(t, ref, base.Data.Reference.Data)
		assert.True(t, base.Data.GetRunsAsRoot().IsNull(), "the base image was not read")
	}

	other := containerImage(t, runtime, map[string]*llx.RawData{"reference": llx.StringData("debian:12")})
	assert.True(t, other.GetUser().IsNull())
	assert.True(t, other.GetRunsAsRoot().IsNull())
	assert.True(t, other.GetProgram().IsNull())
	assert.True(t, other.GetExposedPorts().IsNull())
	assert.True(t, other.GetHasHealthcheck().IsNull())
	assert.True(t, other.GetCreatedAt().IsNull())
	assert.True(t, other.GetBaseImage().IsNull())
}

// Synthetic: a saved image that sets nothing. It has no reference, runs as
// root, and what it does not record is null.
func TestSavedContainerImageConfig(t *testing.T) {
	img := containerImage(t, scanImage(t, v1.ConfigFile{OS: "linux"}, ""), map[string]*llx.RawData{})
	assert.True(t, img.Reference.IsNull())
	assert.True(t, img.Name.IsNull())
	assert.True(t, img.GetRepository().IsNull())
	assert.Equal(t, "", img.GetUser().Data)
	assert.False(t, img.User.IsNull(), "no USER is known")
	assert.True(t, img.GetRunsAsRoot().Data)
	assert.Equal(t, []any{}, img.GetExposedPorts().Data)
	assert.False(t, img.GetHasHealthcheck().Data)
	assert.False(t, img.HasHealthcheck.IsNull())
	assert.True(t, img.GetProgram().IsNull())
	assert.True(t, img.GetCreatedAt().IsNull())
	assert.True(t, img.GetBaseImage().IsNull())

	windows := containerImage(t, scanImage(t, v1.ConfigFile{OS: "windows"}, ""), map[string]*llx.RawData{})
	assert.True(t, windows.GetRunsAsRoot().IsNull())

	malformed := containerImage(t, scanImage(t, v1.ConfigFile{Config: v1.Config{
		Labels: map[string]string{"org.opencontainers.image.base.name": "${BASE}"},
	}}, ""), map[string]*llx.RawData{})
	assert.ErrorIs(t, malformed.GetBaseImage().Error, llx.ErrMalformedData)
}

// A connection to a file system that is not an image has nothing to describe.
func TestContainerImageWithoutReference(t *testing.T) {
	runtime := &plugin.Runtime{Connection: &tar.Connection{}}
	for _, args := range []map[string]*llx.RawData{{}, {"reference": llx.StringData("")}, {"reference": llx.NilData}} {
		_, _, err := initContainerImage(runtime, args)
		assert.ErrorContains(t, err, "needs a reference")
	}
}

func TestScannedImageReference(t *testing.T) {
	conn := func(labels map[string]string) *tar.Connection {
		c := &tar.Connection{}
		c.Metadata.Labels = labels
		return c
	}
	// Synthetic: labels as the local engine discovery writes them.
	assert.Equal(t, "a.example.com/app@sha256:1", scannedImageReference(conn(map[string]string{
		"docker.io/digests": "a.example.com/app@sha256:1,b.example.com/app@sha256:2",
		"docker.io/tags":    "app:1",
	})))
	assert.Equal(t, "app:1", scannedImageReference(conn(map[string]string{
		"docker.io/digests": "",
		"docker.io/tags":    "app:1,app:latest",
	})), "an image built locally has no digest to pull it by")
	assert.Equal(t, "", scannedImageReference(conn(nil)))
	assert.Equal(t, "", scannedImageReference(nil))
}

// Synthetic: the ways an image stores its command.
func TestImageProgram(t *testing.T) {
	cases := []struct {
		name string
		cfg  tar.ImageConfig
		want string
	}{
		{"entrypoint wins", tar.ImageConfig{Entrypoint: []string{"/entry.sh"}, Cmd: []string{"nginx"}}, "/entry.sh"},
		{"command only", tar.ImageConfig{Cmd: []string{"nginx", "-g", "daemon off;"}}, "nginx"},
		{"shell form", tar.ImageConfig{Cmd: []string{"/bin/sh", "-c", "app --listen example"}}, "/bin/sh"},
		{"a command line in one entry", tar.ImageConfig{Cmd: []string{"app --listen example"}}, "app"},
		{"windows shell form", tar.ImageConfig{OS: "windows", ArgsEscaped: true, Cmd: []string{"cmd /S /C app --listen example"}}, "cmd"},
		{"windows quoted program", tar.ImageConfig{OS: "windows", ArgsEscaped: true, Cmd: []string{`"C:\Program Files\app.exe" --listen example`}}, `C:\Program Files\app.exe`},
		{"windows exec form", tar.ImageConfig{OS: "windows", Cmd: []string{`C:\Program Files\app.exe`, "--listen"}}, `C:\Program Files\app.exe`},
		{"windows command line, not marked escaped", tar.ImageConfig{OS: "windows", Cmd: []string{`app.exe --listen example`}}, `app.exe`},
		{"windows quoted path, not marked escaped", tar.ImageConfig{OS: "windows", Cmd: []string{`"C:\Program Files\App\app.exe" --listen example`}}, `C:\Program Files\App\app.exe`},
		{"windows unquoted program files", tar.ImageConfig{OS: "windows", Cmd: []string{`C:\Program Files\App\app.EXE --listen example`}}, `C:\Program Files\App\app.EXE`},
		{"windows unquoted program files x86", tar.ImageConfig{OS: "windows", Cmd: []string{`C:\Program Files (x86)\App\app.exe --listen example`}}, `C:\Program Files (x86)\App\app.exe`},
		{"windows program among the arguments", tar.ImageConfig{OS: "windows", Cmd: []string{`powershell -Listen example -File C:\run.ps1`}}, `powershell`},
		{"windows path cut at a space", tar.ImageConfig{OS: "windows", Cmd: []string{`C:\My App\app.exe --listen example`}}, ``},
		{"windows unterminated quote", tar.ImageConfig{OS: "windows", Cmd: []string{`"app.exe --listen example`}}, `app.exe`},
		{"unterminated quote", tar.ImageConfig{Cmd: []string{`"app --listen example`}}, "app"},
		{"quoted command line", tar.ImageConfig{Cmd: []string{`"app --listen example"`}}, "app"},
		{"tab before the arguments", tar.ImageConfig{Entrypoint: []string{"/bin/app\t--listen example"}}, "/bin/app"},
		{"variable before the program", tar.ImageConfig{Cmd: []string{"LISTEN=example app"}}, ""},
		{"only arguments", tar.ImageConfig{Cmd: []string{"--listen=example"}}, ""},
		{"nothing", tar.ImageConfig{}, ""},
		{"blank", tar.ImageConfig{Cmd: []string{" "}}, ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, imageProgram(&c.cfg), c.name)
	}
}

// Synthetic: the same reference on the connection to an image and on another
// one. Only the first can be the scanned image.
func TestContainerImageConnectionBound(t *testing.T) {
	args := func() map[string]*llx.RawData {
		return map[string]*llx.RawData{"reference": llx.StringData("example.com/app:1")}
	}
	scanned := containerImage(t, scanImage(t, v1.ConfigFile{OS: "linux"}, "example.com/app:1"), args())
	assert.True(t, scanned.ConnectionBound())
	other := containerImage(t, &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}, args())
	assert.False(t, other.ConnectionBound())
	var _ plugin.ConnectionBound = other
}
