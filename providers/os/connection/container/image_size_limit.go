// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package container

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// imageSizeLimitEnv caps the size of the flattened filesystem of one image,
// in bytes. It is unset by default, which means no limit.
//
// A scan extracts every image into the temporary directory. Where that
// directory is bounded, such as the ephemeral storage of a Kubernetes pod, an
// image that does not fit does not fail on its own: the pod is evicted and
// the scan of every other image ends with it. With the limit, the image is
// reported as too large and the scan goes on.
const imageSizeLimitEnv = "MONDOO_IMAGE_SIZE_LIMIT"

// ErrImageTooLarge reports an image whose flattened filesystem is larger than
// the limit set with MONDOO_IMAGE_SIZE_LIMIT.
var ErrImageTooLarge = errors.New("image is too large to scan")

// imageSizeLimit reads the limit from the environment. It returns 0 when no
// limit is set.
func imageSizeLimit() (int64, error) {
	value := strings.TrimSpace(os.Getenv(imageSizeLimitEnv))
	if value == "" {
		return 0, nil
	}
	limit, err := strconv.ParseInt(value, 10, 64)
	if err != nil || limit <= 0 {
		return 0, fmt.Errorf("invalid %s %q: expected a positive byte count", imageSizeLimitEnv, value)
	}
	return limit, nil
}

// limitImageSize returns a stream that fails with ErrImageTooLarge once more
// than limit bytes were read from r. A limit of 0 returns r unchanged.
func limitImageSize(r io.ReadCloser, limit int64) io.ReadCloser {
	if limit <= 0 {
		return r
	}
	return &sizeLimitedReader{ReadCloser: r, limit: limit}
}

type sizeLimitedReader struct {
	io.ReadCloser
	limit int64
	read  int64
}

// Read checks the total after the read, not before it. The bytes of the read
// that crosses the limit are returned with the error, so the caller may write
// up to one read buffer past the limit (32 KiB with io.Copy). That is fine for
// a limit that guards disk space, and it keeps the check exact: refusing a
// read because its buffer could cross the limit would fail an image that
// fits.
func (s *sizeLimitedReader) Read(p []byte) (int, error) {
	n, err := s.ReadCloser.Read(p)
	s.read += int64(n)
	if s.read > s.limit {
		return n, fmt.Errorf("%w: its filesystem is larger than %d bytes (%s)", ErrImageTooLarge, s.limit, imageSizeLimitEnv)
	}
	return n, err
}
