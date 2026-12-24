// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/go-containerregistry/pkg/name"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/tar"
)

type mqlContainerImageInternal struct {
	// scanned is set on the image the connection scans. Its configuration is
	// the only one that has been read.
	scanned bool
}

func initContainerImage(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	tarConn, _ := runtime.Connection.(*tar.Connection)
	reference := scannedImageReference(tarConn)
	scanned := tarConn != nil
	if ref, ok := args["reference"]; ok {
		given, _ := ref.Value.(string)
		scanned = scanned && given != "" && given == reference
		reference = given
	}

	var imageArgs map[string]*llx.RawData
	var err error
	if reference == "" && scanned && tarConn.LaunchConfig() != nil {
		// A saved image names no reference it could be pulled by.
		imageArgs = map[string]*llx.RawData{
			"__id":           llx.StringData("container.image/scanned"),
			"reference":      llx.NilData,
			"name":           llx.NilData,
			"identifier":     llx.NilData,
			"identifierType": llx.NilData,
		}
	} else if reference == "" {
		return nil, nil, errors.New("container.image needs a reference, the scanned asset is not a container image")
	} else if imageArgs, err = containerImageArgs(reference); err != nil {
		return nil, nil, err
	}

	r, err := CreateResource(runtime, "container.image", imageArgs)
	if err != nil {
		return nil, nil, err
	}
	if scanned {
		r.(*mqlContainerImage).scanned = true
	}
	return nil, r, nil
}

// scannedImageReference is the reference of the image a connection scans, ""
// when it has none. An image in a local engine lists every digest it was
// pulled or pushed under, and only its tags when it was built there.
func scannedImageReference(conn *tar.Connection) string {
	if conn == nil {
		return ""
	}
	for _, label := range []string{"docker.io/digests", "docker.io/tags"} {
		if first, _, _ := strings.Cut(conn.Metadata.Labels[label], ","); first != "" {
			return first
		}
	}
	return ""
}

// containerImageArgs splits a reference into the fields of container.image.
func containerImageArgs(reference string) (map[string]*llx.RawData, error) {
	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, err
	}

	identifierType := ""
	switch ref.(type) {
	case name.Tag:
		identifierType = "tag"
	case name.Digest:
		identifierType = "digest"
	}

	// "index.docker.io/library/coredns:latest"
	// name: "index.docker.io/library/coredns:latest"
	// identifier: latest
	// identifierType: tag
	return map[string]*llx.RawData{
		"reference":      llx.StringData(reference),
		"name":           llx.StringData(ref.Name()),
		"identifier":     llx.StringData(ref.Identifier()),
		"identifierType": llx.StringData(identifierType),
	}, nil
}

// id is the reference as given. References that normalize to the same name
// ("alpine", "docker.io/library/alpine:latest") stay separate resources, so
// each reports the reference it was created from.
func (k *mqlContainerImage) id() (string, error) {
	return k.Reference.Data, nil
}

func (k *mqlContainerImage) repository() (*mqlContainerRepository, error) {
	if k.Name.Error != nil {
		return nil, k.Name.Error
	}

	if k.Name.IsNull() {
		k.Repository.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	ref, err := name.ParseReference(k.Name.Data)
	if err != nil {
		return nil, err
	}

	return newLumiContainerRepository(k.MqlRuntime, ref.Context())
}

// containerImageField reads one field of the image's configuration, or marks it
// null for an image that is not the one being scanned, whose configuration was
// not read.
func containerImageField[T any](k *mqlContainerImage, field *plugin.TValue[T], get func(*tar.ImageConfig) T) (T, error) {
	var zero T
	cfg, err := k.imageConfig()
	if err != nil {
		return zero, err
	}
	if cfg == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return zero, nil
	}
	return get(cfg), nil
}

// ConnectionBound implements plugin.ConnectionBound. An image that is created
// on the connection to an image can be the scanned one, which reads its
// configuration from that connection.
func (k *mqlContainerImage) ConnectionBound() bool {
	_, ok := k.MqlRuntime.Connection.(*tar.Connection)
	return ok
}

// imageConfig is the configuration of the scanned image, nil for any other.
func (k *mqlContainerImage) imageConfig() (*tar.ImageConfig, error) {
	conn, ok := k.MqlRuntime.Connection.(*tar.Connection)
	if !ok || !k.scanned {
		return nil, nil
	}
	// An image in a local engine has its configuration read with its content.
	if err := conn.Fetch(); err != nil {
		return nil, err
	}
	return conn.ImageConfig, nil
}

func (k *mqlContainerImage) user() (string, error) {
	return containerImageField(k, &k.User, func(c *tar.ImageConfig) string { return c.User })
}

func (k *mqlContainerImage) runsAsRoot() (bool, error) {
	cfg, err := k.imageConfig()
	if err != nil {
		return false, err
	}
	// Windows has no root account.
	if cfg == nil || cfg.OS == "windows" {
		k.RunsAsRoot.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return imageUserIsRoot(cfg.User), nil
}

func (k *mqlContainerImage) program() (string, error) {
	program, err := containerImageField(k, &k.Program, imageProgram)
	if err == nil && program == "" {
		k.Program.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return program, err
}

// windowsProgramFiles are the folders with a space in their name that programs
// are usually installed in.
var windowsProgramFiles = []string{`c:\program files\`, `c:\program files (x86)\`}

// imageProgram is the program the image starts, without its arguments, which
// can hold secrets. The first entry can be a whole command line on any system:
// Windows images store the shell form that way, with or without ArgsEscaped,
// and CMD ["app --token x"] is a common mistake. It is "" when the program
// cannot be told from its arguments.
//
// A space ends the program, except in the Program Files folders. Looking for
// the first .exe instead would return the arguments of
// `powershell -Password x -File C:\run.exe`.
func imageProgram(c *tar.ImageConfig) string {
	argv := c.Entrypoint
	if len(argv) == 0 {
		argv = c.Cmd
	}
	if len(argv) == 0 {
		return ""
	}
	line := strings.TrimLeft(strings.TrimSpace(argv[0]), `"'`)

	start := 0
	if c.OS == "windows" {
		for _, dir := range windowsProgramFiles {
			if len(line) >= len(dir) && strings.EqualFold(line[:len(dir)], dir) {
				start = len(dir)
			}
		}
	}
	program := line
	if i := strings.IndexFunc(line[start:], func(r rune) bool {
		return unicode.IsSpace(r) || r == '"' || r == '\''
	}); i >= 0 {
		program = line[:start+i]
	}

	switch {
	case strings.HasPrefix(program, "-"), strings.Contains(program, "="):
		// An argument, or a variable set in front of the program.
		return ""
	case c.OS == "windows" && program != line && strings.Contains(program, `\`) && !hasWindowsProgramExt(program):
		// Part of a path with a space in it.
		return ""
	}
	return program
}

func hasWindowsProgramExt(path string) bool {
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		if strings.HasSuffix(strings.ToLower(path), ext) {
			return true
		}
	}
	return false
}

func (k *mqlContainerImage) exposedPorts() ([]any, error) {
	return containerImageField(k, &k.ExposedPorts, func(c *tar.ImageConfig) []any { return sortedPorts(c.ExposedPorts) })
}

func (k *mqlContainerImage) hasHealthcheck() (bool, error) {
	return containerImageField(k, &k.HasHealthcheck, func(c *tar.ImageConfig) bool { return c.HasHealthcheck })
}

func (k *mqlContainerImage) createdAt() (*time.Time, error) {
	t, err := containerImageField(k, &k.CreatedAt, func(c *tar.ImageConfig) *time.Time { return c.Created })
	if err == nil && t == nil {
		k.CreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, err
}

// baseImage is the image the builder names as the base. It has an ID of its
// own: an image rebuilt under the name of its base is not the image scanned.
func (k *mqlContainerImage) baseImage() (*mqlContainerImage, error) {
	cfg, err := k.imageConfig()
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.BaseImageName == "" {
		k.BaseImage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args, err := containerImageArgs(cfg.BaseImageName)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse the base image label of the image: %w", err))
	}
	args["__id"] = llx.StringData("container.image/base/" + cfg.BaseImageName)
	r, err := CreateResource(k.MqlRuntime, "container.image", args)
	if err != nil {
		return nil, err
	}
	return r.(*mqlContainerImage), nil
}

func newLumiContainerRepository(runtime *plugin.Runtime, repo name.Repository) (*mqlContainerRepository, error) {
	r, err := CreateResource(runtime, "container.repository", map[string]*llx.RawData{
		"name":     llx.StringData(repo.RepositoryStr()),
		"scheme":   llx.StringData(repo.Scheme()),
		"fullName": llx.StringData(repo.Name()),
		"registry": llx.StringData(repo.RegistryStr()),
	})
	if err != nil {
		return nil, err
	}

	return r.(*mqlContainerRepository), nil
}

func (k *mqlContainerRepository) id() (string, error) {
	return k.FullName.Data, nil
}

// resolveContainerID picks the item that id names, the way the docker and
// podman engines look up a container, image or pod by id: an exact id wins,
// otherwise the one item whose id starts with id. More than one id with that
// prefix makes id ambiguous. Ids are compared without a "sha256:" prefix, so
// "sha256:1c3ba173e3fb" and "1c3ba173e3fb" name the same image. Items that
// share an id (an image listed once per tag) count once.
func resolveContainerID[T any](resource string, id string, items []T, idOf func(T) string) (T, error) {
	var zero T
	want := trimDigestAlgorithm(id)
	if want == "" {
		return zero, fmt.Errorf("cannot look for a %s with an empty id", resource)
	}

	var match T
	matched := map[string]struct{}{}
	for _, item := range items {
		itemID := trimDigestAlgorithm(idOf(item))
		if itemID == want {
			return item, nil
		}
		if !strings.HasPrefix(itemID, want) {
			continue
		}
		if len(matched) == 0 {
			match = item
		}
		matched[itemID] = struct{}{}
	}

	switch len(matched) {
	case 0:
		return zero, llx.NotFound(fmt.Errorf("%s with id %q not found", resource, id))
	case 1:
		return match, nil
	default:
		return zero, fmt.Errorf("%s id %q is ambiguous, %d ids start with it", resource, id, len(matched))
	}
}

// trimDigestAlgorithm removes the "sha256:" prefix that docker and containerd
// image ids carry.
func trimDigestAlgorithm(id string) string {
	return strings.TrimPrefix(id, "sha256:")
}
