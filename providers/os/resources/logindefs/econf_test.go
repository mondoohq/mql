// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs

import (
	"errors"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/internal/elftest"
)

func TestLinksLibeconf(t *testing.T) {
	// readelf -d /usr/sbin/useradd on RHEL 10 (shadow-utils 4.15)
	assert.True(t, LinksLibeconf(elftest.Build(t, "libcrypt.so.2", "libaudit.so.1", "libselinux.so.1", "libeconf.so.0", "libc.so.6")))
	// RHEL 9 (shadow-utils 4.9) and Ubuntu 26.04 (shadow 4.17)
	assert.False(t, LinksLibeconf(elftest.Build(t, "libaudit.so.1", "libselinux.so.1", "libsemanage.so.2", "libacl.so.1", "libc.so.6")))
	assert.False(t, LinksLibeconf([]byte("#!/bin/sh\nexec useradd.real \"$@\"\n")), "not an ELF file")
	assert.False(t, LinksLibeconf(nil))
}

func TestShadowLinksLibeconf(t *testing.T) {
	econf := elftest.Build(t, "libeconf.so.0", "libc.so.6")
	plain := elftest.Build(t, "libc.so.6")

	probe := func(fs afero.Fs) [2]bool {
		links, found := ShadowLinksLibeconf(fs)
		return [2]bool{links, found}
	}

	t.Run("RHEL 10 keeps useradd in /usr/sbin", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/sbin/useradd", econf, 0o755))
		assert.Equal(t, [2]bool{true, true}, probe(fs))
	})

	t.Run("Fedora 44 keeps useradd in /usr/bin", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/bin/useradd", econf, 0o755))
		assert.Equal(t, [2]bool{true, true}, probe(fs))
	})

	t.Run("useradd without libeconf", func(t *testing.T) {
		// Measured: SLES 12 SP5 (shadow 4.2.1), `ldd /usr/sbin/useradd`
		// lists libc.so.6 and no libeconf
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/sbin/useradd", plain, 0o755))
		assert.Equal(t, [2]bool{false, true}, probe(fs))
	})

	t.Run("file system without random access, as over SSH --sudo", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/sbin/useradd", econf, 0o755))
		assert.Equal(t, [2]bool{true, true}, probe(&streamOnlyFs{fs}))
	})

	t.Run("no useradd", func(t *testing.T) {
		assert.Equal(t, [2]bool{false, false}, probe(afero.NewMemMapFs()))
		assert.Equal(t, [2]bool{false, false}, probe(nil))
	})
}

func TestBinaryLinksLibeconf(t *testing.T) {
	// Synthetic: the first path that exists decides, even when a later one
	// would link libeconf.
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/b", elftest.Build(t, "libc.so.6"), 0o755))
	require.NoError(t, afero.WriteFile(fs, "/c", elftest.Build(t, "libeconf.so.0"), 0o755))
	links, found := BinaryLinksLibeconf(fs, []string{"/a", "/b", "/c"})
	assert.False(t, links)
	assert.True(t, found)

	links, found = BinaryLinksLibeconf(fs, []string{"/a", "/c"})
	assert.True(t, links)
	assert.True(t, found)
}

func TestPamUmaskLinksLibeconf(t *testing.T) {
	// DT_NEEDED entries measured on the registry.suse.com/bci/bci-base 15.5
	// and 16.0 images
	pamUmask := elftest.Build(t, "libpam.so.0", "libc.so.6")
	libpam15 := elftest.Build(t, "libaudit.so.1", "libdl.so.2", "libc.so.6")
	libpam16 := elftest.Build(t, "libaudit.so.1", "libeconf.so.0", "libc.so.6")

	probe := func(fs afero.Fs) [2]bool {
		links, found := PamUmaskLinksLibeconf(fs)
		return [2]bool{links, found}
	}

	t.Run("SLES 16 libpam links libeconf", func(t *testing.T) {
		// Measured: SLES 16.0, Linux-PAM 1.7.1
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/security/pam_umask.so", pamUmask, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/libpam.so.0", libpam16, 0o755))
		assert.Equal(t, [2]bool{true, true}, probe(fs))
	})

	t.Run("SLES 15 neither links libeconf", func(t *testing.T) {
		// Measured: SLES 15 SP5, Linux-PAM 1.3.0
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/lib64/security/pam_umask.so", pamUmask, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/lib64/libpam.so.0", libpam15, 0o755))
		assert.Equal(t, [2]bool{false, true}, probe(fs))
	})

	t.Run("pam_umask links libeconf itself", func(t *testing.T) {
		// Synthetic: no libpam.so.0 needed to decide
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/lib/x86_64-linux-gnu/security/pam_umask.so", elftest.Build(t, "libpam.so.0", "libeconf.so.0"), 0o644))
		assert.Equal(t, [2]bool{true, true}, probe(fs))
	})

	t.Run("libpam of the same directory", func(t *testing.T) {
		// Synthetic: the libpam.so.0 next to the security/ directory decides,
		// not one elsewhere
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/lib64/security/pam_umask.so", pamUmask, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/lib64/libpam.so.0", libpam15, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/usr/lib/libpam.so.0", libpam16, 0o755))
		assert.Equal(t, [2]bool{false, true}, probe(fs))
	})

	t.Run("no pam_umask", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/libpam.so.0", libpam16, 0o755))
		assert.Equal(t, [2]bool{false, false}, probe(fs))
		assert.Equal(t, [2]bool{false, false}, probe(nil))
	})
}

// streamOnlyFs serves files whose ReadAt fails, like the cat file system.
type streamOnlyFs struct{ afero.Fs }

type streamOnlyFile struct{ afero.File }

func (f streamOnlyFile) ReadAt([]byte, int64) (int, error) { return 0, errors.New("not implemented") }

func (s *streamOnlyFs) Open(name string) (afero.File, error) {
	f, err := s.Fs.Open(name)
	if err != nil {
		return nil, err
	}
	return streamOnlyFile{f}, nil
}
