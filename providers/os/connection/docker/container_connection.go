// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	containertypes "github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/cli/tmp"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/container"
	"go.mondoo.com/mql/providers/os/connection/container/image"
	"go.mondoo.com/mql/providers/os/connection/dockerclient"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/providers/os/id/containerid"
	"go.mondoo.com/mql/providers/os/resources/discovery/container_registry"
	dockerDiscovery "go.mondoo.com/mql/providers/os/resources/discovery/docker_engine"
)

const (
	ContainerConnectionType shared.ConnectionType = "docker-container"
)

var _ shared.Connection = &ContainerConnection{}

type ContainerConnection struct {
	plugin.Connection
	asset *inventory.Asset

	Client    *client.Client
	container string
	Fs        *FS

	PlatformIdentifier   string
	PlatformArchitecture string
	// optional metadata to store additional information
	Metadata struct {
		Name   string
		Labels map[string]string
	}

	kind    string
	runtime string
}

func NewContainerConnection(id uint32, conf *inventory.Config, asset *inventory.Asset) (*ContainerConnection, error) {
	// expect unix shell by default
	dockerClient, err := GetDockerClient()
	if err != nil {
		return nil, err
	}

	// check if we are having a container
	inspectRes, err := dockerClient.ContainerInspect(context.Background(), conf.Host, client.ContainerInspectOptions{})
	if err != nil {
		return nil, errors.New("cannot find container " + conf.Host)
	}
	data := inspectRes.Container

	if !data.State.Running {
		return nil, errors.New("container " + data.ID + " is not running")
	}

	conn := &ContainerConnection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
		Client:     dockerClient,
		container:  conf.Host,
		kind:       "container",
		runtime:    "docker",
	}

	conn.PlatformArchitecture = inspectedContainerArchitecture(dockerClient, data)

	conn.Fs = &FS{
		dockerClient: conn.Client,
		Container:    conn.container,
		Connection:   conn,
		catFS:        cat.NewCached(conn),
		runner:       conn,
	}
	return conn, nil
}

// inspectedContainerArchitecture returns the architecture of an inspected
// container.
func inspectedContainerArchitecture(dockerClient *client.Client, data containertypes.InspectResponse) string {
	// The container runs its image's architecture, which is not the daemon's
	// when the image was pulled for another platform (an amd64 image under
	// emulation on an arm64 host). The daemon's is only the fallback.
	//
	// The platform-specific manifest the container was created from names it
	// exactly. With the containerd image store an image can be a multi-platform
	// index, and inspecting the image then reports no architecture at all.
	var manifestArch, imageArch, daemonArch string
	if d := data.ImageManifestDescriptor; d != nil && d.Platform != nil {
		manifestArch = d.Platform.Architecture
	}
	if manifestArch == "" {
		imageRes, err := dockerClient.ImageInspect(context.Background(), data.Image)
		if err != nil {
			log.Debug().Err(err).Str("image", data.Image).Msg("docker> cannot inspect the container's image")
		} else {
			imageArch = imageRes.Architecture
		}
	}
	if manifestArch == "" && imageArch == "" {
		serverVersionRes, err := dockerClient.ServerVersion(context.Background(), client.ServerVersionOptions{})
		if err != nil {
			log.Debug().Err(err).Msg("docker> cannot get server version")
		} else {
			log.Debug().Interface("serverVersion", serverVersionRes).Msg("docker> server version")
			daemonArch = serverVersionRes.Arch
		}
	}
	return containerArchitecture(manifestArch, imageArch, daemonArch)
}

// containerArchitecture picks the architecture a container runs: the one of
// the manifest it was created from, else its image's, else the daemon's. All
// three are in the OCI naming (amd64, arm64) that the image scan paths report.
func containerArchitecture(manifestArch, imageArch, daemonArch string) string {
	for _, arch := range []string{manifestArch, imageArch, daemonArch} {
		if arch != "" {
			return arch
		}
	}
	return ""
}

func GetDockerClient() (*client.Client, error) {
	// Route through the shared builder so we honor DOCKER_HOST *and* the active
	// docker CLI context (rootless / remote contexts), not just DOCKER_HOST.
	return dockerclient.NewDockerClient()
}

func (c *ContainerConnection) Name() string {
	return string(ContainerConnectionType)
}

func (c *ContainerConnection) Type() shared.ConnectionType {
	return ContainerConnectionType
}

func (c *ContainerConnection) Asset() *inventory.Asset {
	return c.asset
}

func (p *ContainerConnection) UpdateAsset(asset *inventory.Asset) {
	p.asset = asset
}

func (c *ContainerConnection) ContainerId() string {
	return c.container
}

func (c *ContainerConnection) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_RunCommand
}

func (c *ContainerConnection) FileInfo(path string) (shared.FileInfoDetails, error) {
	// lstat, so a dangling symlink is reported as the link, as on a local
	// connection; any other symlink carries its target's metadata.
	stat, _, err := c.Fs.LstatIfPossible(path)
	if err != nil {
		return shared.FileInfoDetails{}, err
	}

	mode := stat.Mode()

	uid := int64(-1)
	gid := int64(-1)

	if stat, ok := stat.Sys().(*shared.FileInfo); ok {
		uid = stat.Uid
		gid = stat.Gid
	}

	return shared.FileInfoDetails{
		Mode: shared.FileModeDetails{FileMode: mode},
		Size: stat.Size(),
		Uid:  uid,
		Gid:  gid,
	}, nil
}

func (c *ContainerConnection) FileSystem() afero.Fs {
	return c.Fs
}

// hasShell reports whether the container can start /bin/sh, which every
// command of this connection runs in. Docker answers an exec of a missing or
// unusable binary with exit 126 or 127 and the runtime's "exec failed"
// message. Anything else, an error reaching the daemon included, keeps the
// exec-based connection.
func (c *ContainerConnection) hasShell() bool {
	cmd, err := (&Command{Client: c.Client, Container: c.container}).Exec("exit 0")
	if err != nil || cmd.ExitStatus == 0 {
		return true
	}
	var out []byte
	if cmd.Stdout != nil {
		out, _ = io.ReadAll(cmd.Stdout)
	}
	if cmd.Stderr != nil {
		e, _ := io.ReadAll(cmd.Stderr)
		out = append(out, e...)
	}
	return !shellMissing(cmd.ExitStatus, string(out))
}

// shellMissing reports whether an exec's result says the runtime could not
// start the shell, not that the shell ran and failed: it is missing or not
// executable ("exec failed", 126 or 127), or built for another architecture
// the host cannot run ("exec format error", 255).
func shellMissing(exitStatus int, output string) bool {
	switch exitStatus {
	case 126, 127:
		return strings.Contains(output, "exec failed")
	case 255:
		return strings.Contains(output, "exec format error")
	}
	return false
}

func (c *ContainerConnection) RunCommand(command string) (*shared.Command, error) {
	return c.RunCommandContext(context.Background(), command)
}

func (c *ContainerConnection) RunCommandContext(ctx context.Context, command string) (*shared.Command, error) {
	log.Debug().Str("command", command).Msg("docker> run command")
	cmd := &Command{Client: c.Client, Container: c.container}
	res, err := cmd.ExecContext(ctx, command)
	// this happens, when we try to run /bin/sh in a container, which does not have it
	if err == nil && res.ExitStatus == 126 {
		output := ""
		var b []byte
		b, err = io.ReadAll(res.Stdout)
		if err == nil {
			output = string(b)
		}
		err = errors.New("could not execute command: " + output)
	}
	return res, err
}

func NewDockerEngineContainer(id uint32, conf *inventory.Config, asset *inventory.Asset) (shared.Connection, error) {
	// could be an image id/name, container id/name or a short reference to an image in docker engine
	ded, err := dockerDiscovery.NewDockerEngineDiscovery()
	if err != nil {
		return nil, err
	}

	ci, err := ded.ContainerInfo(conf.Host)
	if err != nil {
		return nil, err
	}

	platformID := containerid.MondooContainerID(ci.ID)
	shortID := containerid.ShortContainerImageID(ci.ID)

	asset.Name = ci.Name
	asset.PlatformIds = []string{platformID}
	// A container found by discovery arrives with only its connection, so
	// the container ID, name and image are added here, as for one named
	// directly.
	if asset.Labels == nil {
		asset.Labels = map[string]string{}
	}
	for k, v := range ci.Labels {
		if _, ok := asset.Labels[k]; !ok {
			asset.Labels[k] = v
		}
	}

	if ci.Running {
		log.Debug().Msg("found running container " + ci.ID)
		conn, err := NewContainerConnection(id, &inventory.Config{Host: ci.ID}, asset)
		if err != nil {
			return nil, err
		}
		conn.PlatformIdentifier = platformID
		conn.Metadata.Name = shortID
		conn.Metadata.Labels = ci.Labels

		// A container without a shell (distroless, a static binary on
		// scratch) cannot run a command, and the file stats and directory
		// listings of this connection run through one: every file read as
		// unreadable and the package list failed, while a scan of its image
		// read everything. Read its filesystem from an export instead, as for
		// a stopped container.
		if !conn.hasShell() {
			log.Info().Str("container", shortID).Msg("the container cannot start a shell, reading its filesystem from an export")
			if err := conn.Client.Close(); err != nil {
				log.Debug().Err(err).Msg("docker> could not close the client of a container without a shell")
			}
			return newContainerSnapshot(id, conf, asset, ci.ID, platformID, shortID, ci.Labels)
		}
		return conn, nil
	}

	log.Debug().Msg("found stopped container " + ci.ID)
	return newContainerSnapshot(id, conf, asset, ci.ID, platformID, shortID, ci.Labels)
}

// newContainerSnapshot scans a container from an export of its filesystem.
func newContainerSnapshot(id uint32, conf *inventory.Config, asset *inventory.Asset, containerID string, platformID string, shortID string, labels map[string]string) (shared.Connection, error) {
	conn, err := NewSnapshotConnection(id, &inventory.Config{Host: containerID}, asset)
	if err != nil {
		return nil, err
	}
	// The same architecture the container reports while it runs: the one of
	// its image, in the OCI naming. Detection on the exported filesystem
	// reported the kernel's name instead (aarch64 for arm64), so the
	// container's asset changed when it stopped.
	if dockerClient, err := GetDockerClient(); err == nil {
		if inspectRes, err := dockerClient.ContainerInspect(context.Background(), containerID, client.ContainerInspectOptions{}); err == nil {
			conn.PlatformArchitecture = inspectedContainerArchitecture(dockerClient, inspectRes.Container)
		}
		if err := dockerClient.Close(); err != nil {
			log.Debug().Err(err).Msg("docker> could not close the client used to inspect a stopped container")
		}
	}
	conn.PlatformIdentifier = platformID
	conn.Metadata.Name = shortID
	conn.Metadata.Labels = labels
	// FIXME: DEPRECATED, remove in v12.0 vv
	// The DelayDiscovery flag should always be set from v12
	if conf.Options == nil || conf.Options[plugin.DISABLE_DELAYED_DISCOVERY_OPTION] == "" {
		conf.DelayDiscovery = true // Delay discovery, to make sure we don't directly download the image
	}
	// ^^
	return conn, nil
}

func NewContainerImageConnection(id uint32, conf *inventory.Config, asset *inventory.Asset) (*tar.Connection, error) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}

	disableInmemoryCache := false
	if v, ok := conf.Options["disable-cache"]; ok {
		var err error
		disableInmemoryCache, err = strconv.ParseBool(v)
		if err != nil {
			return nil, err
		}
	}

	// FIXME: DEPRECATED, remove in v12.0 vv
	// The DelayDiscovery flag should always be set from v12
	if conf.Options[plugin.DISABLE_DELAYED_DISCOVERY_OPTION] == "" {
		conf.DelayDiscovery = true // Delay discovery, to make sure we don't directly download the image
	}
	// ^^

	// Try the local docker engine first. If the image isn't present (or docker isn't
	// available), pre-populate the asset metadata from the registry and then pull
	// from there. The registry pre-fill keeps asset.Name keyed by the top-level
	// manifest digest, which is stable across architectures for multi-arch tags.
	platform, err := image.ParsePlatform(conf.Options[shared.ImagePlatformOption])
	if err != nil {
		return nil, err
	}

	ded, dockerErr := dockerDiscovery.NewDockerEngineDiscovery()
	if dockerErr != nil {
		log.Debug().Err(dockerErr).Str("image", conf.Host).Msg("could not reach local docker engine, resolving image from registry instead")
		if err := fillAssetFromRegistry(asset, conf); err != nil {
			return nil, err
		}
		return container.NewRegistryImage(id, conf, asset)
	}

	ii, err := ded.ImageInfo(conf.Host)
	if err != nil {
		// The local lookup failed, so we treat conf.Host as a registry reference.
		// Surface the underlying reason: when the engine is unreachable (e.g. a
		// rootless socket not picked up, see FromDockerEnv) a bare image ID cannot
		// be resolved from a registry and the ensuing error is otherwise cryptic.
		log.Debug().Err(err).Str("image", conf.Host).Msg("image not found in local docker engine, resolving from registry instead")
		if err := fillAssetFromRegistry(asset, conf); err != nil {
			return nil, err
		}
		return container.NewRegistryImage(id, conf, asset)
	}

	// The engine stores one platform of an image. When it is not the one the
	// user asked for, pull the requested platform from the registry instead.
	if platform != nil && !localImagePlatformMatches(ii, *platform) {
		if isLocalImageID(conf.Host, ii.ID) {
			return nil, errors.New("the local image " + conf.Host + " is " + ii.OS + "/" + ii.Architecture +
				", not " + platform.String() + ", and an image ID cannot be pulled from a registry; scan it by name instead")
		}
		log.Debug().Str("image", conf.Host).Str("platform", platform.String()).
			Str("local_platform", ii.OS+"/"+ii.Architecture).
			Msg("local docker image is a different platform, resolving image from registry instead")
		if err := fillAssetFromRegistry(asset, conf); err != nil {
			return nil, err
		}
		return container.NewRegistryImage(id, conf, asset)
	}

	labelImageId := ii.ID
	splitLabels := strings.Split(ii.Labels["docker.io/digests"], ",")
	if len(splitLabels) > 1 {
		labelImageIdFull := splitLabels[0]
		splitFullLabel := strings.Split(labelImageIdFull, "@")
		if len(splitFullLabel) > 1 {
			labelImageId = strings.Split(labelImageIdFull, "@")[1]
		}
	}

	// This is the image id that is used to pull the image from the registry.
	log.Debug().Msg("found docker engine image " + labelImageId)

	identifier := containerid.MondooContainerImageID(labelImageId)

	asset.PlatformIds = []string{identifier}
	asset.Name = ii.Name
	asset.Labels = ii.Labels

	// cache file locally
	var filename string
	tmpFile, err := tmp.File()
	if err != nil {
		return nil, err
	}
	filename = tmpFile.Name()

	conf.Options[tar.OPTION_FILE] = filename

	imageRef := ii.ID
	// if containerd store is enabled, the image reference needs to be the image name
	// instead of the image id, otherwise we will not be able to pull the image from the registry
	if kind := getImageStoreKind(); kind == "overlayfs" {
		imageRef = conf.Host
	}

	var tarConn *tar.Connection
	tarConn, err = tar.NewConnection(
		id,
		conf,
		asset,
		tar.WithFetchFn(func() (string, error) {
			img, err := image.LoadImageFromDockerEngine(imageRef, disableInmemoryCache)
			if err != nil {
				return filename, err
			}

			// Carry the architecture over from the image config, the same way the
			// registry path does. A tar connection has no command capability to ask
			// `uname -m`, so without this the asset reports an empty architecture.
			// This runs before platform detection reads the field back.
			if imgConfig, cfgErr := img.ConfigFile(); cfgErr == nil && imgConfig != nil {
				tarConn.PlatformArchitecture = imgConfig.Architecture
				tarConn.ImageConfig = tar.ImageConfigFrom(imgConfig)
			}

			err = tar.StreamToTmpFile(mutate.Extract(img), tmpFile)
			if err != nil {
				_ = os.Remove(filename)
				return filename, err
			}
			return filename, nil
		}),
		tar.WithCloseFn(func() {
			log.Debug().Str("tar", filename).Msg("tar> remove temporary tar file on connection close")
			_ = os.Remove(filename)
		}))
	if err != nil {
		return nil, err
	}
	tarConn.PlatformIdentifier = identifier
	tarConn.Metadata.Name = ii.Name
	tarConn.Metadata.Labels = ii.Labels
	return tarConn, nil
}

// isLocalImageID reports whether target names a local image by its ID (full,
// short, with or without "sha256:") rather than by a registry reference.
func isLocalImageID(target, imageID string) bool {
	id := strings.TrimPrefix(imageID, "sha256:")
	t := strings.TrimPrefix(target, "sha256:")
	return t != "" && strings.HasPrefix(id, t)
}

// localImagePlatformMatches reports whether an image in the local engine is
// the platform the user asked for.
func localImagePlatformMatches(ii dockerDiscovery.ImageInfo, want v1.Platform) bool {
	have := v1.Platform{OS: ii.OS, Architecture: ii.Architecture, Variant: ii.Variant}
	return have.Satisfies(want)
}

// fillAssetFromRegistry pre-populates asset.Name, asset.PlatformIds, and asset.Labels
// from the registry-side view of conf.Host. The follow-up registry pull will then
// see those fields already set and skip its own (per-architecture) values, which
// keeps asset.Name stable across architectures for multi-arch tags. Errors are
// returned so the caller can bail out — matching the pre-refactor behavior where
// a registry resolution failure failed the connection attempt outright instead of
// silently falling through to a pull that would either fail with a less specific
// error or succeed with platform-specific (non-stable) identity.
func fillAssetFromRegistry(asset *inventory.Asset, conf *inventory.Config) error {
	resolved, err := (&container_registry.Resolver{NoStrictValidation: true}).Resolve(context.Background(), asset, conf, nil)
	if err != nil {
		return err
	}
	if len(resolved) == 0 {
		return errors.New("could not resolve container image: " + conf.Host)
	}
	asset.Name = resolved[0].Name
	asset.PlatformIds = resolved[0].PlatformIds
	asset.Labels = resolved[0].Labels
	return nil
}

func getImageStoreKind() string {
	cli, err := GetDockerClient()
	if err != nil {
		log.Warn().Err(err).Msg("docker> cannot create docker client")
		return "unknown"
	}

	infoRes, err := cli.Info(context.Background(), client.InfoOptions{})
	if err != nil {
		log.Warn().Err(err).Msg("docker> cannot get docker info")
		return "unknown"
	}

	return infoRes.Info.Driver
}

// FindDockerObjectConnectionType tries to find out what kind of connection we are dealing with, this can be either a
// 1. a container, referenced by name or id
// 2. a locally present image, referenced by tag or digest
// 3. a remote image, referenced by tag or digest
func FindDockerObjectConnectionType(target string) (string, error) {
	ded, err := dockerDiscovery.NewDockerEngineDiscovery()
	if err != nil {
		return "", err
	}

	if ded != nil {
		_, err = ded.ContainerInfo(target)
		if err == nil {
			return "docker-container", nil
		}
		_, err = ded.ImageInfo(target)
		if err == nil {
			return "docker-image", nil
		}
	}
	_, err = name.ParseReference(target, name.WeakValidation)
	if err == nil {
		return "docker-image", nil
	}

	return "", errors.New("could not find container or image " + target)
}
