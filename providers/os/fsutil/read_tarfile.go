// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// A container image can come from an untrusted registry, and a malformed
// header can declare a size that the data does not match. Above this cap
// the buffer grows on demand instead, so the header alone cannot drive a
// huge allocation.
const maxHeaderPrealloc = 64 << 20

// ReadFileFromTarStream returns the content of every entry in the tar stream,
// concatenated in the order the entries appear.
//
// The tar header states the size of an entry, so the buffer is grown to that
// size before the copy. Without it the buffer doubles as it fills, which
// allocates about twice the content and copies the content on every step.
//
// TODO: check size of file to ensure we do not crash the process
func ReadFileFromTarStream(r io.Reader) ([]byte, error) {
	var fileBuffer bytes.Buffer

	// read stream tar, extract on the fly and put it on stdout
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		if hdr.Size > 0 && hdr.Size <= maxHeaderPrealloc {
			fileBuffer.Grow(int(hdr.Size))
		}

		if _, err := io.Copy(&fileBuffer, tr); err != nil {
			return nil, err
		}
	}

	return fileBuffer.Bytes(), nil
}

// ReadRegularFileFromTarStream returns the content and header of the tar
// stream's only entry, which must be a regular file. A stream with another
// kind of entry (a link, a directory, a FIFO) or with more than one entry is
// an error, so the header always describes the content returned. Like
// ReadFileFromTarStream it reads the whole entry: a caller that must bound
// the size wraps r in an io.LimitReader.
func ReadRegularFileFromTarStream(r io.Reader) ([]byte, *tar.Header, error) {
	tr := tar.NewReader(r)
	hdr, err := tr.Next()
	if err == io.EOF {
		return nil, nil, errors.New("tar stream holds no file")
	}
	if err != nil {
		return nil, nil, err
	}
	// '\x00' is tar.TypeRegA, a regular file of old archives
	if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != '\x00' {
		return nil, nil, fmt.Errorf("tar entry %s is not a regular file", hdr.Name)
	}
	var buf bytes.Buffer
	if hdr.Size > 0 && hdr.Size <= maxHeaderPrealloc {
		buf.Grow(int(hdr.Size))
	}
	if _, err := io.Copy(&buf, tr); err != nil {
		return nil, nil, err
	}
	if next, err := tr.Next(); err != io.EOF {
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("tar stream holds more than one entry: %s", next.Name)
	}
	return buf.Bytes(), hdr, nil
}
