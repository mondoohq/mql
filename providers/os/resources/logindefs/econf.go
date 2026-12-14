// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs

import (
	"bufio"
	"bytes"
	"debug/elf"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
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

// pamLibDirFilter tells which pamLibDirs can exist on fs. Every probe of a
// file is a call to the target, a remote one on a container or SSH
// connection, so the multiarch directories are taken from one listing of
// /usr/lib or /lib, made the first time the search reaches them, instead of
// probed one by one. A directory under a root that cannot be listed is
// probed as before.
type pamLibDirFilter struct {
	fs     afero.Fs
	listed map[string]map[string]bool
}

func newPamLibDirFilter(fs afero.Fs) *pamLibDirFilter {
	return &pamLibDirFilter{fs: fs, listed: map[string]map[string]bool{}}
}

// mayExist reports whether dir is worth probing: false only when a listing of
// its parent shows it is not there.
func (f *pamLibDirFilter) mayExist(dir string) bool {
	parent, name := path.Split(dir)
	parent = strings.TrimSuffix(parent, "/")
	if parent != "/usr/lib" && parent != "/lib" {
		return true
	}
	names, ok := f.listed[parent]
	if !ok {
		if entries, err := afero.ReadDir(f.fs, parent); err == nil {
			names = make(map[string]bool, len(entries))
			for _, e := range entries {
				names[e.Name()] = true
			}
		}
		f.listed[parent] = names
	}
	return names == nil || names[name]
}

// PamUmask says which login.defs files pam_umask reads UMASK from.
type PamUmask struct {
	// Found is set when pam_umask.so was found.
	Found bool
	// Econf is set when pam_umask reads login.defs through libeconf, which
	// libpam links (SLES 16, RHEL 9 and 10). Without it pam_umask reads
	// /etc/login.defs alone (SLES 12 and 15, RHEL 7 and 8).
	Econf bool
	// DropIns is set when pam_umask also applies login.defs.d drop-ins.
	DropIns bool
	// VendorDir is the vendor directory libpam was built with
	// (--enable-vendordir), empty without one.
	VendorDir string
	// UsergroupsDefault is set when pam_umask was built with usergroups on
	// by default (--enable-usergroups, -Dusergroups=true): Debian and
	// Ubuntu from Linux-PAM 1.5.3. Upstream it is off.
	UsergroupsDefault bool
	// UsergroupsEnab is set when pam_umask reads USERGROUPS_ENAB of
	// login.defs, a patch Ubuntu carries: without a umask= argument and
	// with UMASK set in login.defs, USERGROUPS_ENAB decides usergroups,
	// over the usergroups and nousergroups arguments.
	UsergroupsEnab bool
}

// ProbePamUmask reads from the pam_umask.so, libpam.so.0 and libeconf.so.0
// binaries how pam_umask finds UMASK. It looks UMASK up with libpam's
// pam_modutil_search_key, which, in a Linux-PAM built with libeconf (1.4 and
// later), reads login.defs with
//
//	econf_readDirs(VENDORDIR, "/etc", "login", ".defs", ...)
//
// (Linux-PAM 1.7 calls econf_readConfigWithCallback with the same two
// directories). VENDORDIR is NULL without --enable-vendordir. Whether the
// drop-ins in login.defs.d are read depends on libeconf:
//
//   - up to 0.5.0, when /etc/login.defs exists, the drop-ins of /etc are read
//     after it. Measured: RHEL 9.6 and 9.8 (Linux-PAM 1.5.1, libeconf 0.4.1).
//   - 0.5.1 to 0.6.x walk the drop-in directories in a list that starts with
//     VENDORDIR and stops at the first NULL, so a libpam built without a
//     vendor directory reads /etc/login.defs alone. Measured: RHEL 10.0 and
//     10.2 (Linux-PAM 1.6.1, libeconf 0.6.2, no vendor directory); the same
//     libpam applies the drop-in when run with RHEL 9's libeconf 0.4.1.
//   - 0.7 and later read the drop-ins of both directories. Measured: SLES
//     16.0 (Linux-PAM 1.7.1, libeconf 0.7.9, vendor directory /usr/etc).
//
// libeconf 0.5.1 to 0.6.x are told apart by the functions they export:
// econf_readDirsWithCallback from 0.5.0, econf_newKeyFile_with_options from
// 0.7.0. 0.5.0 exports what 0.5.1 does and counts as 0.5.1. When no
// libeconf.so.0 can be read, the drop-ins are assumed to be read.
func ProbePamUmask(fs afero.Fs) PamUmask {
	if fs == nil {
		return PamUmask{}
	}
	dirs := newPamLibDirFilter(fs)
	for _, dir := range pamLibDirs {
		if !dirs.mayExist(dir) {
			continue
		}
		mod, found := openELF(fs, dir+"/security/pam_umask.so")
		if !found {
			continue
		}
		res := PamUmask{Found: true}
		if mod != nil {
			res.UsergroupsEnab = elfRodataHas(mod.File, "USERGROUPS_ENAB")
		}
		res.UsergroupsDefault = dpkgPamUsergroupsDefault(fs)
		// pam_umask finds UMASK through libpam, unless it links libeconf
		// itself
		econfUser := mod
		if mod == nil || !importsLibeconf(mod.File) {
			mod.Close()
			econfUser, _ = openELF(fs, dir+"/libpam.so.0")
		}
		if econfUser == nil {
			return res
		}
		if !importsLibeconf(econfUser.File) {
			econfUser.Close()
			return res
		}
		res.Econf = true
		res.VendorDir = elfVendorDir(econfUser.File)
		econfUser.Close()

		res.DropIns = true
		if res.VendorDir == "" {
			if lib := openLibeconf(fs, dir, dirs); lib != nil {
				res.DropIns = !libeconfSkipsDropInsWithoutVendorDir(lib.File)
				lib.Close()
			}
		}
		return res
	}
	return PamUmask{}
}

// openLibeconf opens the libeconf.so.0 next to libpam in dir, else the first
// one in the other library directories.
func openLibeconf(fs afero.Fs, dir string, dirs *pamLibDirFilter) *elfFile {
	if f, _ := openELF(fs, dir+"/libeconf.so.0"); f != nil {
		return f
	}
	for _, d := range pamLibDirs {
		if d == dir || !dirs.mayExist(d) {
			continue
		}
		if f, _ := openELF(fs, d+"/libeconf.so.0"); f != nil {
			return f
		}
	}
	return nil
}

// libeconfSkipsDropInsWithoutVendorDir reports whether libeconf is 0.5.x or
// 0.6.x, whose econf_readDirs reads no drop-in directory when the vendor
// directory is NULL.
func libeconfSkipsDropInsWithoutVendorDir(f *elf.File) bool {
	syms, err := f.DynamicSymbols()
	if err != nil {
		return false
	}
	var v05, v07 bool
	for _, s := range syms {
		if s.Section == elf.SHN_UNDEF {
			continue
		}
		switch s.Name {
		case "econf_readDirsWithCallback":
			v05 = true
		case "econf_newKeyFile_with_options":
			v07 = true
		}
	}
	return v05 && !v07
}

// elfVendorDir returns the vendor directory libpam was built with. libpam
// then holds the format VENDORDIR "/pam.d/%s" next to "/etc/pam.d/%s" and
// "/usr/lib/pam.d/%s", which every build has. Measured: /usr/share on RHEL 9,
// /usr/etc on SLES 16, none on RHEL 8 and 10.
func elfVendorDir(f *elf.File) string {
	sec := f.Section(".rodata")
	if sec == nil {
		return ""
	}
	data, err := sec.Data()
	if err != nil {
		return ""
	}
	for _, s := range bytes.Split(data, []byte{0}) {
		dir, ok := strings.CutSuffix(string(s), "/pam.d/%s")
		if !ok || !strings.HasPrefix(dir, "/") || dir == "/etc" || dir == "/usr/lib" {
			continue
		}
		return dir
	}
	return ""
}

// elfRodataHas reports whether s is one of the NUL-terminated strings of the
// .rodata section of f.
func elfRodataHas(f *elf.File, s string) bool {
	sec := f.Section(".rodata")
	if sec == nil {
		return false
	}
	data, err := sec.Data()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(bytes.Split(data, []byte{0}), func(b []byte) bool { return string(b) == s })
}

// dpkgStatusFile is dpkg's database of installed packages.
const dpkgStatusFile = "/var/lib/dpkg/status"

// dpkgPamUsergroupsDefault reports whether the installed libpam-modules
// package builds pam_umask with usergroups on by default. The binary does not
// tell: DEFAULT_USERGROUPS_SETTING is a constant in its code.
func dpkgPamUsergroupsDefault(fs afero.Fs) bool {
	f, err := fs.Open(dpkgStatusFile)
	if err != nil {
		return false
	}
	defer f.Close()
	return debianPamBuildsUsergroups(dpkgPackageVersion(f, "libpam-modules"))
}

// dpkgPackageVersion returns the Version of the first stanza of package name
// in a dpkg status file, empty when it has none.
func dpkgPackageVersion(r io.Reader, name string) string {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), math.MaxInt)
	inPkg := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			inPkg = false
			continue
		}
		if v, ok := strings.CutPrefix(line, "Package:"); ok {
			inPkg = strings.TrimSpace(v) == name
			continue
		}
		if !inPkg {
			continue
		}
		if v, ok := strings.CutPrefix(line, "Version:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// debianPamBuildsUsergroups reports whether the Debian or Ubuntu Linux-PAM
// package of version builds pam_umask with usergroups on by default. Debian
// configures it with --enable-usergroups from 1.5.3-1 (-Dusergroups=true
// since the switch to meson), Ubuntu from its 1.5.3 merge (24.04).
func debianPamBuildsUsergroups(version string) bool {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		version = version[:i]
	}
	want := []int{1, 5, 3}
	parts := strings.FieldsFunc(version, func(r rune) bool { return r < '0' || r > '9' })
	if len(parts) == 0 {
		return false
	}
	for i, w := range want {
		n := 0
		if i < len(parts) {
			var err error
			if n, err = strconv.Atoi(parts[i]); err != nil {
				return false
			}
		}
		if n != w {
			return n > w
		}
	}
	return true
}

// PamVendorDir returns the vendor directory the system's libpam was built
// with (--enable-vendordir), empty when it has none. found is false when no
// libpam.so.0 can be read. Linux-PAM reads a service from
// VENDORDIR/pam.d after /etc/pam.d and /usr/lib/pam.d, and modules such as
// pam_limits read their vendor configuration from VENDORDIR/security.
// Measured: /usr/etc on SLES 16.1, /usr/share/pam on Alpine 3.25, none on
// Ubuntu 26.10.
func PamVendorDir(fs afero.Fs) (dir string, found bool) {
	if fs == nil {
		return "", false
	}
	dirs := newPamLibDirFilter(fs)
	for _, d := range pamLibDirs {
		if !dirs.mayExist(d) {
			continue
		}
		f, ok := openELF(fs, d+"/libpam.so.0")
		if !ok || f == nil {
			continue
		}
		dir = elfVendorDir(f.File)
		f.Close()
		return dir, true
	}
	return "", false
}

// BinaryLinksLibeconf reports whether the first of paths that exists is
// linked against libeconf. found is false when none of paths can be opened.
func BinaryLinksLibeconf(fs afero.Fs, paths []string) (links bool, found bool) {
	if fs == nil {
		return false, false
	}
	for _, p := range paths {
		f, found := openELF(fs, p)
		if !found {
			continue
		}
		defer f.Close()
		return f != nil && importsLibeconf(f.File), true
	}
	return false, false
}

// maxShadowBinarySize bounds how much of a binary is read when the file
// system cannot serve random access. useradd is about 150 KB, libpam about
// 70 KB.
const maxShadowBinarySize = 16 << 20

// elfFile is an ELF file and the file it is read from.
type elfFile struct {
	*elf.File
	src afero.File
}

// Close closes the ELF file and its source. It accepts nil.
func (f *elfFile) Close() {
	if f == nil {
		return
	}
	f.File.Close()
	if f.src != nil {
		f.src.Close()
	}
}

// openELF opens p as an ELF file. found is false when p cannot be opened; the
// file is nil when p is not an ELF file. Only the headers and the sections
// that are read come off the file system when it supports random access
// (local and SFTP); the cat file system used over SSH --sudo streams the
// whole file instead, up to maxShadowBinarySize.
func openELF(fs afero.Fs, p string) (f *elfFile, found bool) {
	src, err := fs.Open(p)
	if err != nil {
		return nil, false
	}
	if ra, ok := src.(io.ReaderAt); ok {
		if ef, err := elf.NewFile(ra); err == nil {
			return &elfFile{File: ef, src: src}, true
		}
	}
	defer src.Close()
	data, err := io.ReadAll(io.LimitReader(src, maxShadowBinarySize))
	if err != nil {
		return nil, true
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, true
	}
	return &elfFile{File: ef}, true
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
