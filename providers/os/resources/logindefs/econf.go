// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs

import (
	"bytes"
	"debug/elf"
	"io"
	"strings"

	"github.com/spf13/afero"
)

// useraddPaths are the places shadow installs useradd: /usr/sbin on most
// distributions, /usr/bin on Fedora with merged bin and sbin, /sbin on
// releases without a merged /usr.
var useraddPaths = []string{"/usr/sbin/useradd", "/usr/bin/useradd", "/sbin/useradd"}

// ShadowLinksLibeconf reports whether the system's useradd is linked against
// libeconf, and whether there is a useradd at all. shadow built with libeconf
// applies /etc/login.defs.d/*.defs on top of login.defs; built without it,
// shadow reads login.defs alone, even when a login.defs.d directory exists.
// Measured with useradd: RHEL 10, CentOS Stream 10, AlmaLinux 10
// (shadow-utils 4.15), Fedora 44 (4.19), SLES 15 SP5 and SP6 (shadow 4.8.1)
// and SLES 16.0 (4.17.2) link it and apply the drop-ins; RHEL 7 to 9,
// Debian 9 to 13, Ubuntu 18.04 to 26.04 (up to shadow 4.17) and SLES 12 SP5
// (shadow 4.2.1) do not link it and ignore them.
func ShadowLinksLibeconf(fs afero.Fs) (links bool, found bool) {
	return BinaryLinksLibeconf(fs, useraddPaths)
}

// pamLibDirs are the library directories Linux-PAM installs libpam and its
// security/ modules in: /lib64 and /usr/lib64 on SUSE and RHEL, /lib and
// /usr/lib elsewhere, and the multiarch directories of Debian and Ubuntu.
// The triplets are listed by hand: a Debian architecture missing here (for
// example loongarch64-linux-gnu) is not probed and has to be added.
var pamLibDirs = func() []string {
	dirs := []string{"/usr/lib64", "/lib64", "/usr/lib", "/lib"}
	for _, triplet := range []string{
		"x86_64-linux-gnu", "aarch64-linux-gnu", "i386-linux-gnu", "arm-linux-gnueabihf",
		"powerpc64le-linux-gnu", "s390x-linux-gnu", "riscv64-linux-gnu",
	} {
		dirs = append(dirs, "/usr/lib/"+triplet, "/lib/"+triplet)
	}
	return dirs
}()

// PamUmaskLinksLibeconf reports whether pam_umask reads login.defs through
// libeconf, and whether pam_umask.so was found. pam_umask looks UMASK up with
// libpam's pam_modutil_search_key, so libeconf shows up as a dependency of
// libpam.so.0 (SLES 16.0, Linux-PAM 1.7.1), or of pam_umask.so itself in a
// build that reads login.defs on its own. With libeconf, pam_umask reads
// login.defs and its drop-ins; without it, /etc/login.defs alone. Measured:
// on SLES 16.0 a drop-in UMASK applies to `su`; on SLES 12 SP5 (1.1.8) and
// SLES 15 SP5 and SP6 (1.3.0), where neither links libeconf, it does not.
func PamUmaskLinksLibeconf(fs afero.Fs) (links bool, found bool) {
	if fs == nil {
		return false, false
	}
	for _, dir := range pamLibDirs {
		links, found := BinaryLinksLibeconf(fs, []string{dir + "/security/pam_umask.so"})
		if !found {
			continue
		}
		if links {
			return true, true
		}
		libpam, _ := BinaryLinksLibeconf(fs, []string{dir + "/libpam.so.0"})
		return libpam, true
	}
	return false, false
}

// BinaryLinksLibeconf reports whether the first of paths that exists is
// linked against libeconf. found is false when none of paths can be opened.
func BinaryLinksLibeconf(fs afero.Fs, paths []string) (links bool, found bool) {
	if fs == nil {
		return false, false
	}
	for _, p := range paths {
		f, err := fs.Open(p)
		if err != nil {
			continue
		}
		links := fileLinksLibeconf(f)
		f.Close()
		return links, true
	}
	return false, false
}

// maxShadowBinarySize bounds how much of a binary is read when the file
// system cannot serve random access. useradd is about 150 KB.
const maxShadowBinarySize = 16 << 20

// fileLinksLibeconf reads only the ELF headers and dynamic section when the
// file supports random access (local and SFTP). The cat file system used over
// SSH --sudo streams the whole file instead, up to maxShadowBinarySize.
func fileLinksLibeconf(f afero.File) bool {
	if ra, ok := f.(io.ReaderAt); ok {
		if ef, err := elf.NewFile(ra); err == nil {
			defer ef.Close()
			return importsLibeconf(ef)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxShadowBinarySize))
	if err != nil {
		return false
	}
	return LinksLibeconf(data)
}

// LinksLibeconf reports whether the ELF binary lists libeconf as a needed
// shared library.
func LinksLibeconf(binary []byte) bool {
	f, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil {
		return false
	}
	defer f.Close()
	return importsLibeconf(f)
}

func importsLibeconf(f *elf.File) bool {
	libs, err := f.ImportedLibraries()
	if err != nil {
		return false
	}
	for _, lib := range libs {
		if strings.HasPrefix(lib, "libeconf.so") {
			return true
		}
	}
	return false
}
