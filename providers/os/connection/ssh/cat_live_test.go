// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
)

// TestLiveLimitedReadTimeout needs a real host: set MQL_TEST_SSH_HOST,
// MQL_TEST_SSH_USER and MQL_TEST_SSH_PASSWORD (the user needs passwordless
// sudo). It reads a regular file through the cat file system with sudo, then
// reads /tmp/hang-me, which has to hang: put a "head" script that blocks when
// its argument is /tmp/hang-me in /usr/local/bin (sudo finds it first). The
// test then waits so that you can check on the host with
// ps -eo pid,ppid,etime,args that nothing of the read is left.
func TestLiveLimitedReadTimeout(t *testing.T) {
	host := os.Getenv("MQL_TEST_SSH_HOST")
	if host == "" {
		t.Skip("MQL_TEST_SSH_HOST not set")
	}
	conf := &inventory.Config{
		Type:        shared.Type_SSH.String(),
		Host:        host,
		Insecure:    true,
		Sudo:        &inventory.Sudo{Active: true},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(os.Getenv("MQL_TEST_SSH_USER"), os.Getenv("MQL_TEST_SSH_PASSWORD"))},
	}
	conn, err := NewConnection(1, conf, &inventory.Asset{})
	require.NoError(t, err)
	defer conn.Close()

	fs, ok := conn.FileSystem().(*cat.Fs)
	require.True(t, ok, "sudo selects the cat file system")

	// a regular file reads as before
	normal := os.Getenv("MQL_TEST_SSH_FILE")
	if normal == "" {
		normal = "/etc/hostname"
	}
	nf, err := fs.OpenLimited(normal, 1024)
	require.NoError(t, err)
	got, err := io.ReadAll(nf)
	require.NoError(t, err)
	t.Logf("normal read of %s: %d bytes %q", normal, len(got), got)

	// a read that never ends
	cat.LimitedReadTimeout = 3 * time.Second
	f, err := fs.OpenLimited("/tmp/hang-me", 1024)
	require.NoError(t, err)
	start := time.Now()
	_, err = io.ReadAll(f)
	t.Logf("stuck read returned after %s: %v", time.Since(start), err)
	require.Error(t, err)
	// leave time to look at the host
	time.Sleep(15 * time.Second)
}
