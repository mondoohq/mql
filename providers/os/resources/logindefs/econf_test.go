// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs

import (
	"errors"
	"os"
	"slices"
	"strings"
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

func TestProbePamUmask(t *testing.T) {
	// Measured: DT_NEEDED entries, the */pam.d/%s formats of .rodata and the
	// libeconf functions that tell its versions apart, read from the binaries
	// of each release (pam_umask.so, libpam.so.0, libeconf.so.0)
	pamUmask := elftest.Build(t, "libpam.so.0", "libc.so.6")
	// RHEL 8.10, Linux-PAM 1.3.1
	libpamRHEL8 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libdl.so.2", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s"},
	})
	// RHEL 9.6, Linux-PAM 1.5.1 built with --enable-vendordir=/usr/share
	libpamRHEL9 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libeconf.so.0", "libm.so.6", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam.d/%s"},
	})
	// RHEL 10.0 and 10.2, Linux-PAM 1.6.1 built without a vendor directory
	libpamRHEL10 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libeconf.so.0", "libm.so.6", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s"},
	})
	// SLES 16.0, Linux-PAM 1.7.1 built with --enable-vendordir=/usr/etc
	libpamSLES16 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libeconf.so.0", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/etc/pam.d/%s"},
	})
	libeconf041 := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Exports: []string{"econf_readDirs"}})
	libeconf062 := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Exports: []string{"econf_readDirs", "econf_readDirsWithCallback", "econf_set_conf_dirs"}})
	libeconf079 := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Exports: []string{"econf_readDirs", "econf_readDirsWithCallback", "econf_set_conf_dirs", "econf_newKeyFile_with_options"}})

	system := func(t *testing.T, libpam []byte, libeconf []byte) afero.Fs {
		t.Helper()
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/security/pam_umask.so", pamUmask, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/libpam.so.0", libpam, 0o755))
		if libeconf != nil {
			require.NoError(t, afero.WriteFile(fs, "/usr/lib64/libeconf.so.0", libeconf, 0o755))
		}
		return fs
	}

	t.Run("RHEL 8 libpam without libeconf", func(t *testing.T) {
		// Measured: RHEL 8.10, `su` applies /etc/login.defs alone
		assert.Equal(t, PamUmask{Found: true}, ProbePamUmask(system(t, libpamRHEL8, nil)))
	})

	t.Run("RHEL 9 libeconf 0.4 reads the drop-ins", func(t *testing.T) {
		// Measured: RHEL 9.6 and 9.8, libeconf 0.4.1: `su` applies UMASK 027
		// of /etc/login.defs.d/60-fixumask.defs over UMASK 022 of
		// /etc/login.defs
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true, VendorDir: "/usr/share"},
			ProbePamUmask(system(t, libpamRHEL9, libeconf041)))
	})

	t.Run("RHEL 10 libeconf 0.6 without a vendor directory skips the drop-ins", func(t *testing.T) {
		// Measured: RHEL 10.0 and 10.2, libeconf 0.6.2: `su` applies UMASK
		// 022 of /etc/login.defs and ignores the drop-in
		assert.Equal(t, PamUmask{Found: true, Econf: true},
			ProbePamUmask(system(t, libpamRHEL10, libeconf062)))
	})

	t.Run("RHEL 10 libpam with libeconf 0.4", func(t *testing.T) {
		// Measured: RHEL 10.0, the same libpam run with RHEL 9's libeconf
		// 0.4.1 (LD_LIBRARY_PATH): `su` applies the drop-in
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true},
			ProbePamUmask(system(t, libpamRHEL10, libeconf041)))
	})

	t.Run("SLES 16 reads the drop-ins", func(t *testing.T) {
		// Measured: SLES 16.0, libeconf 0.7.9: `su` applies the drop-in
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true, VendorDir: "/usr/etc"},
			ProbePamUmask(system(t, libpamSLES16, libeconf079)))
	})

	t.Run("libeconf 0.7 without a vendor directory", func(t *testing.T) {
		// Synthetic: libeconf 0.7 reads the /etc drop-ins with a NULL vendor
		// directory; no measured release builds Linux-PAM that way
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true},
			ProbePamUmask(system(t, libpamRHEL10, libeconf079)))
	})

	t.Run("libeconf 0.6 with a vendor directory", func(t *testing.T) {
		// Synthetic: the vendor directory heads the list libeconf 0.6 walks,
		// so the drop-ins are read; libeconf is not probed
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true, VendorDir: "/usr/share"},
			ProbePamUmask(system(t, libpamRHEL9, libeconf062)))
	})

	t.Run("no libeconf.so.0 to probe", func(t *testing.T) {
		// Synthetic: drop-ins assumed read
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true},
			ProbePamUmask(system(t, libpamRHEL10, nil)))
	})

	t.Run("libeconf in another library directory", func(t *testing.T) {
		// Synthetic: libeconf.so.0 found in /lib64 when libpam is in /usr/lib64
		fs := system(t, libpamRHEL10, nil)
		require.NoError(t, afero.WriteFile(fs, "/lib64/libeconf.so.0", libeconf062, 0o755))
		assert.Equal(t, PamUmask{Found: true, Econf: true}, ProbePamUmask(fs))
	})

	t.Run("file system without random access, as over SSH --sudo", func(t *testing.T) {
		assert.Equal(t, PamUmask{Found: true, Econf: true},
			ProbePamUmask(&streamOnlyFs{system(t, libpamRHEL10, libeconf062)}))
	})

	t.Run("pam_umask links libeconf itself", func(t *testing.T) {
		// Synthetic: no libpam.so.0 needed to decide
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/lib/x86_64-linux-gnu/security/pam_umask.so", elftest.Build(t, "libpam.so.0", "libeconf.so.0"), 0o644))
		assert.Equal(t, PamUmask{Found: true, Econf: true, DropIns: true}, ProbePamUmask(fs))
	})

	t.Run("libpam of the same directory", func(t *testing.T) {
		// Synthetic: the libpam.so.0 next to the security/ directory decides,
		// not one elsewhere
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/lib64/security/pam_umask.so", pamUmask, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/lib64/libpam.so.0", libpamRHEL8, 0o755))
		require.NoError(t, afero.WriteFile(fs, "/usr/lib/libpam.so.0", libpamSLES16, 0o755))
		assert.Equal(t, PamUmask{Found: true}, ProbePamUmask(fs))
	})

	t.Run("no pam_umask", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/usr/lib64/libpam.so.0", libpamSLES16, 0o755))
		assert.Equal(t, PamUmask{}, ProbePamUmask(fs))
		assert.Equal(t, PamUmask{}, ProbePamUmask(nil))
	})
}

func TestPamVendorDir(t *testing.T) {
	// Measured: the */pam.d/%s formats in .rodata of libpam.so.0
	// (`strings libpam.so.0 | grep pam.d`), 2026-12-05
	libpam := func(rodata ...string) []byte {
		return elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Rodata: rodata})
	}
	probe := func(fs afero.Fs) [2]any {
		dir, found := PamVendorDir(fs)
		return [2]any{dir, found}
	}
	system := func(t *testing.T, p string, lib []byte) afero.Fs {
		t.Helper()
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, p, lib, 0o755))
		return fs
	}

	t.Run("Alpine 3.25, Linux-PAM 1.7.3 with vendor directory /usr/share/pam", func(t *testing.T) {
		fs := system(t, "/usr/lib/libpam.so.0", libpam("/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam/pam.d/%s"))
		assert.Equal(t, [2]any{"/usr/share/pam", true}, probe(fs))
		assert.Equal(t, [2]any{"/usr/share/pam", true}, probe(&streamOnlyFs{fs}), "over SSH --sudo")
	})

	t.Run("SLES 16.1 with vendor directory /usr/etc", func(t *testing.T) {
		fs := system(t, "/usr/lib64/libpam.so.0", libpam("/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/etc/pam.d/%s"))
		assert.Equal(t, [2]any{"/usr/etc", true}, probe(fs))
	})

	t.Run("Ubuntu 26.10 without a vendor directory", func(t *testing.T) {
		fs := system(t, "/usr/lib/x86_64-linux-gnu/libpam.so.0", libpam("/etc/pam.d/%s", "/usr/lib/pam.d/%s"))
		assert.Equal(t, [2]any{"", true}, probe(fs))
	})

	t.Run("no libpam", func(t *testing.T) {
		// Synthetic: a system without Linux-PAM
		assert.Equal(t, [2]any{"", false}, probe(afero.NewMemMapFs()))
		assert.Equal(t, [2]any{"", false}, probe(nil))
	})
}

// openCountingFs counts the opens of files whose name ends in suffix, and
// refuses to open the directories in unlistable.
type openCountingFs struct {
	afero.Fs
	suffix     string
	unlistable []string
	opens      int
}

func (c *openCountingFs) Open(name string) (afero.File, error) {
	if slices.Contains(c.unlistable, name) {
		return nil, os.ErrPermission
	}
	if strings.HasSuffix(name, c.suffix) {
		c.opens++
	}
	return c.Fs.Open(name)
}

func TestPamLibDirSearchSkipsMissingMultiarchDirs(t *testing.T) {
	// Synthetic: a system without Linux-PAM and without multiarch
	// directories, such as a musl image. Only the four base directories can
	// hold libpam, so only they are probed, not the 14 multiarch ones.
	base := afero.NewMemMapFs()
	require.NoError(t, base.MkdirAll("/usr/lib/apk", 0o755))
	require.NoError(t, base.MkdirAll("/lib/apk", 0o755))

	libpam := &openCountingFs{Fs: base, suffix: "/libpam.so.0"}
	dir, found := PamVendorDir(libpam)
	assert.Equal(t, [2]any{"", false}, [2]any{dir, found})
	assert.Equal(t, 4, libpam.opens)

	umask := &openCountingFs{Fs: base, suffix: "/security/pam_umask.so"}
	assert.Equal(t, PamUmask{}, ProbePamUmask(umask))
	assert.Equal(t, 4, umask.opens)
}

func TestPamLibDirSearchProbesUnderUnlistableRoot(t *testing.T) {
	// Synthetic: /usr/lib and /lib cannot be listed, so their multiarch
	// directories are probed one by one, and libpam in one of them is found.
	base := afero.NewMemMapFs()
	lib := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s"}})
	require.NoError(t, afero.WriteFile(base, "/usr/lib/aarch64-linux-gnu/libpam.so.0", lib, 0o755))

	fs := &openCountingFs{Fs: base, unlistable: []string{"/usr/lib", "/lib"}}
	dir, found := PamVendorDir(fs)
	assert.Equal(t, [2]any{"", true}, [2]any{dir, found})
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
