// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamEndError(t *testing.T) {
	// Synthetic: the stream closed after a clean exit with nothing on stderr.
	assert.Equal(t, io.EOF, streamEndError("docker system dial-stdio", 0, ""))
	// Synthetic: the session ended without an exit status.
	assert.Equal(t, io.EOF, streamEndError("docker system dial-stdio", -1, "  \n"))

	// Measured: docker:dind (Alpine, Docker 29.10.2) over SSH, login user
	// outside the docker group, 2026-12-15.
	err := streamEndError("docker system dial-stdio", 1,
		"failed to open the raw stream connection: dial unix /var/run/docker.sock: connect: permission denied\n")
	require.Error(t, err)
	assert.Equal(t, "docker system dial-stdio: failed to open the raw stream connection: dial unix /var/run/docker.sock: connect: permission denied", err.Error())

	// Synthetic: a failing command that wrote nothing to stderr.
	err = streamEndError("docker system dial-stdio", 127, "")
	require.Error(t, err)
	assert.Equal(t, "docker system dial-stdio exited with status 127", err.Error())
}

func TestBoundedBuffer(t *testing.T) {
	b := &boundedBuffer{max: 8}
	n, err := b.Write([]byte("hello "))
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	// The writer is told every byte was taken, so the session never fails
	// on a chatty stderr; only the first max bytes are kept.
	n, err = b.Write([]byte("world"))
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello wo", b.String())
	_, _ = b.Write([]byte("more"))
	assert.Equal(t, "hello wo", b.String())
}
