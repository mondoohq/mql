// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/tar"
)

func initContainerImage(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	reference := ""
	if ref, ok := args["reference"]; ok {
		reference = ref.Value.(string)
	} else if tarConn, ok := runtime.Connection.(*tar.Connection); ok {
		reference = tarConn.Metadata.Labels["docker.io/digests"]
	}

	ref, err := name.ParseReference(reference)
	if err != nil {
		return nil, nil, err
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
	r, err := CreateResource(runtime, "container.image", map[string]*llx.RawData{
		"reference":      llx.StringData(reference),
		"name":           llx.StringData(ref.Name()),
		"identifier":     llx.StringData(ref.Identifier()),
		"identifierType": llx.StringData(identifierType),
	})
	if err != nil {
		return nil, nil, err
	}

	return nil, r, nil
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

	ref, err := name.ParseReference(k.Name.Data)
	if err != nil {
		return nil, err
	}

	return newLumiContainerRepository(k.MqlRuntime, ref.Context())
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
