// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tar

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/fsutil"
)

const (
	OPTION_FILE = "path"
)

var (
	_ shared.Connection = (*Connection)(nil)
	_ plugin.Closer     = (*Connection)(nil)
)

type Connection struct {
	plugin.Connection
	asset     *inventory.Asset
	conf      *inventory.Config
	fetchFn   func() (string, error)
	fetchOnce sync.Once
	loadErr   error

	fs      *FS
	closeFN func()
	// fields are exposed since the tar backend is re-used for the docker backend
	PlatformKind         string
	PlatformRuntime      string
	PlatformIdentifier   string
	PlatformArchitecture string
	// ImageConfig is the process the scanned container image starts, nil
	// when the tar is not an image (an exported filesystem, a rootfs).
	ImageConfig *ImageConfig
	// optional metadata to store additional information
	Metadata struct {
		Name   string
		Labels map[string]string
	}
}

func (p *Connection) Name() string {
	return string(shared.Type_Tar)
}

func (p *Connection) Type() shared.ConnectionType {
	return shared.Type_Tar
}

func (p *Connection) Asset() *inventory.Asset {
	return p.asset
}

func (p *Connection) UpdateAsset(asset *inventory.Asset) {
	p.asset = asset
}

func (p *Connection) Conf() *inventory.Config {
	return p.conf
}

func (c *Connection) Identifier() (string, error) {
	return c.PlatformIdentifier, nil
}

func (c *Connection) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_FileSearch | shared.Capability_FindFile
}

func (p *Connection) RunCommand(command string) (*shared.Command, error) {
	res := shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, ExitStatus: -1}
	return &res, nil
}

// EnsureLoaded fetches and indexes the tar file on first use. A failure is
// kept and returned by Fetch.
func (p *Connection) EnsureLoaded() {
	_ = p.Fetch()
}

// Fetch fetches and indexes the tar file once and returns the error if that
// failed. Without it a tar that could not be fetched (an empty container id,
// a missing file) scanned as an empty filesystem: no platform, no packages,
// no files, and no failure.
func (p *Connection) Fetch() error {
	if p.fetchFn != nil {
		p.fetchOnce.Do(func() {
			f, err := p.fetchFn()
			if err != nil {
				log.Error().Err(err).Msg("tar> could not fetch tar file")
				p.loadErr = fmt.Errorf("could not fetch tar file: %w", err)
				return
			}
			if err := p.LoadFile(f); err != nil {
				log.Error().Err(err).Str("file", f).Msg("tar> could not load tar file")
				p.loadErr = fmt.Errorf("could not load tar file %s: %w", f, err)
				return
			}
		})
	}
	return p.loadErr
}

// baseImageNameLabel is the annotation a builder sets to the reference of the
// image it built on
// (https://github.com/opencontainers/image-spec/blob/main/annotations.md).
const baseImageNameLabel = "org.opencontainers.image.base.name"

// ImageConfig is what a container image's configuration says about the
// process a container runs when started without a command, and about how the
// image was built.
type ImageConfig struct {
	Entrypoint []string
	Cmd        []string
	// Env holds NAME=value entries.
	Env        []string
	WorkingDir string
	User       string

	// OS is the operating system the image is built for (linux, windows).
	OS string
	// ArgsEscaped is set when the first entry of the command is a whole
	// command line, which is how Windows images store the shell form.
	ArgsEscaped bool
	// ExposedPorts holds port/protocol keys, for example 80/tcp.
	ExposedPorts map[string]struct{}
	// HasHealthcheck is false for HEALTHCHECK NONE.
	HasHealthcheck bool
	// Created is nil when the image does not record a build time.
	Created *time.Time
	// BaseImageName is empty when the builder set no label for it.
	BaseImageName string
}

// LaunchConfig returns the process the scanned image starts, nil when the
// tar is not an image. Some image connections read the configuration only
// when they fetch the image, so this fetches it first.
func (p *Connection) LaunchConfig() *ImageConfig {
	p.EnsureLoaded()
	return p.ImageConfig
}

func (p *Connection) FileSystem() afero.Fs {
	p.EnsureLoaded()
	return p.fs
}

// FileInfo reports on a path the way the local connection does. A symlink is
// reported with its target's mode and size plus the symlink bit, a dangling
// symlink exists as the link itself, and a link loop is an error. Using Stat
// alone reported every link as its target (permissions.isSymlink was always
// false) and a dangling link as absent.
func (c *Connection) FileInfo(path string) (shared.FileInfoDetails, error) {
	c.EnsureLoaded()

	info, _, err := c.fs.LstatIfPossible(path)
	if err != nil {
		return shared.FileInfoDetails{}, err
	}
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 {
		target, err := c.fs.Stat(path)
		switch {
		case err == nil:
			info = target
			mode = target.Mode() | os.ModeSymlink
		case !os.IsNotExist(err):
			return shared.FileInfoDetails{}, err
		}
	}

	uid := int64(-1)
	gid := int64(-1)
	if h, ok := info.Sys().(*tar.Header); ok {
		uid = int64(h.Uid)
		gid = int64(h.Gid)
	}

	return shared.FileInfoDetails{
		Mode: shared.FileModeDetails{FileMode: mode},
		Size: info.Size(),
		Uid:  uid,
		Gid:  gid,
	}, nil
}

func (c *Connection) Close() {
	if c.closeFN != nil {
		c.closeFN()
	}
	if c.fs != nil {
		c.fs.FileMap = nil
		c.fs.dataOffsets = nil
	}
}

func (c *Connection) Load(stream io.Reader) error {
	// The reader counts what the tar reader consumed: right after Next, that
	// is where the entry's data starts in the archive.
	cr := &countingReader{r: stream}
	tr := tar.NewReader(cr)
	names := map[string]int{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Error().Err(err).Msg("tar> error reading tar stream")
			return err
		}

		path := Abs(h.Name)
		names[h.Name]++
		if names[h.Name] == 1 && h.Size > 0 && isContiguous(h) {
			c.fs.dataOffsets[h] = cr.n
		}

		// The map key holds the entry name with a leading separator, so the name is stored
		// twice. Point the header name at the tail of the key when the bytes are the same.
		// Both strings then share one backing array, and the header keeps its exact value.
		if strings.HasSuffix(path, h.Name) {
			h.Name = path[len(path)-len(h.Name):]
		}
		c.fs.FileMap[path] = h
	}
	// A name the archive holds more than once is read the way it always
	// was, every copy concatenated, by scanning the archive for it.
	for h := range c.fs.dataOffsets {
		if names[h.Name] > 1 {
			delete(c.fs.dataOffsets, h)
		}
	}
	log.Debug().Int("files", len(c.fs.FileMap)).Msg("tar> successfully loaded")
	return nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// isContiguous reports whether the entry's data is stored as one run of
// bytes. A sparse file's data is a list of fragments the tar reader puts
// together, so it cannot be read at an offset.
func isContiguous(h *tar.Header) bool {
	if h.Typeflag == tar.TypeGNUSparse {
		return false
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return false
		}
	}
	return true
}

func (c *Connection) LoadFile(path string) error {
	log.Debug().Str("path", path).Msg("tar> load tar file into backend")

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return c.Load(f)
}

func (c *Connection) Kind() string {
	return c.PlatformKind
}

func (c *Connection) Runtime() string {
	return c.PlatformRuntime
}

type tarConnectionOptions struct {
	// provide a close function which is called when the connection is closed
	closeFn func()
	// function to fetch the tar file from a remote location on first access
	fetchFn func() (string, error)
}

type tarClientOption func(*tarConnectionOptions)

func WithCloseFn(closeFn func()) tarClientOption {
	return func(o *tarConnectionOptions) {
		o.closeFn = closeFn
	}
}

func WithFetchFn(fetchFn func() (string, error)) tarClientOption {
	return func(o *tarConnectionOptions) {
		o.fetchFn = fetchFn
	}
}

// NewConnection is opening a tar file and creating a new tar connection. The tar file is expected to be a valid
// tar file and contains a flattened file structure. Nested tar files as used in docker images are not supported and
// need to be extracted before using this connection.
func NewConnection(id uint32, conf *inventory.Config, asset *inventory.Asset, opts ...tarClientOption) (*Connection, error) {
	if conf == nil || len(conf.Options[OPTION_FILE]) == 0 {
		return nil, errors.New("tar provider requires a valid tar file")
	}

	filename := conf.Options[OPTION_FILE]
	var identifier string

	hash, err := fsutil.LocalFileSha256(filename)
	if err != nil {
		return nil, err
	}
	identifier = "//platformid.api.mondoo.app/runtime/tar/hash/" + hash

	params := &tarConnectionOptions{}
	for _, o := range opts {
		o(params)
	}

	c := &Connection{
		Connection:      plugin.NewConnection(id, asset),
		asset:           asset,
		fs:              NewFs(filename),
		closeFN:         params.closeFn,
		fetchFn:         params.fetchFn,
		PlatformKind:    conf.Type,
		PlatformRuntime: conf.Runtime,
		conf:            conf,
	}

	// if no fetch function is provided, we use the local file as source which allows to use load the tar file
	// from a local file system asynchronous.
	if params.fetchFn == nil {
		c.fetchFn = func() (string, error) {
			return filename, nil
		}
	}

	c.PlatformIdentifier = identifier
	return c, nil
}

// ImageConfigFrom copies what an image configuration says about the process
// it starts and about its build. It returns nil for a nil configuration.
func ImageConfigFrom(cfg *v1.ConfigFile) *ImageConfig {
	if cfg == nil {
		return nil
	}
	res := &ImageConfig{
		Entrypoint:    cfg.Config.Entrypoint,
		Cmd:           cfg.Config.Cmd,
		Env:           cfg.Config.Env,
		WorkingDir:    cfg.Config.WorkingDir,
		User:          cfg.Config.User,
		OS:            cfg.OS,
		ArgsEscaped:   cfg.Config.ArgsEscaped,
		ExposedPorts:  cfg.Config.ExposedPorts,
		BaseImageName: strings.TrimSpace(cfg.Config.Labels[baseImageNameLabel]),
	}
	if hc := cfg.Config.Healthcheck; hc != nil && len(hc.Test) > 0 {
		res.HasHealthcheck = hc.Test[0] != "NONE"
	}
	if !cfg.Created.IsZero() {
		res.Created = &cfg.Created.Time
	}
	return res
}
