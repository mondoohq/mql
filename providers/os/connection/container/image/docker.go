// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package image

import (
	"io"
	"os"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/daemon"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"go.mondoo.com/mql/providers/os/connection/dockerclient"
)

type ShaReference struct {
	SHA string
}

func (r ShaReference) Name() string {
	return r.SHA
}

func (r ShaReference) String() string {
	return r.SHA
}

func (r ShaReference) Context() name.Repository {
	return name.Repository{}
}

func (r ShaReference) Identifier() string {
	return r.SHA
}

func (r ShaReference) Scope(scope string) string {
	return ""
}

// engineImageRef is how the engine is asked for an image: a name as given,
// and an image ID with its "sha256:" prefix. The containerd image store reads
// a bare 64-character hex string as a repository name and rejects it ("invalid
// repository name ..., cannot specify 64-byte hexadecimal strings"), while the
// classic store accepts both forms of an ID.
func engineImageRef(ref string) string {
	if isHexDigest(ref) {
		return "sha256:" + ref
	}
	return ref
}

// isHexDigest reports whether s is a bare sha256 digest: 64 lowercase hex
// characters.
func isHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func LoadImageFromDockerEngine(ref string, disableBuffer bool) (v1.Image, error) {
	// Inject a context-aware docker client so rootless / remote docker contexts
	// are reached. daemon.Image otherwise defaults to client.FromEnv, which only
	// honors DOCKER_HOST and the compiled-in default socket.
	dc, err := dockerclient.NewDockerClient()
	if err != nil {
		return nil, err
	}
	// Buffer the `docker save` stream to a temporary file, not to memory.
	//
	// daemon.Image defaults to the in-memory opener, which reads the whole save
	// stream with io.ReadAll and keeps it alive for the lifetime of the image.
	// That single []byte holds the complete image, so the provider process grows
	// with the image and the Go heap target doubles it again. A 847 MB image cost
	// about 2.2 GB of peak RSS, which the container runtime turns into an OOM kill.
	//
	// The file-backed opener still runs exactly one `docker save`, so it does not
	// pay the repeated-save cost of the unbuffered opener.
	opts := []daemon.Option{daemon.WithClient(dc), daemon.WithFileBufferedOpener()}
	if disableBuffer {
		opts = append(opts, daemon.WithUnbufferedOpener())
	}
	img, err := daemon.Image(&ShaReference{SHA: engineImageRef(ref)}, opts...)
	if err != nil {
		return nil, err
	}

	return img, nil
}

func WriteCompressedTarImageToFile(img v1.Image, digest string, f *os.File) error {
	ref, err := name.ParseReference(digest, name.WeakValidation)
	if err != nil {
		return err
	}

	err = tarball.Write(ref, img, f)
	if err != nil {
		return err
	}

	// Rewind, to later read the complete file for uncompress
	_, err = f.Seek(0, io.SeekStart)
	return err
}
