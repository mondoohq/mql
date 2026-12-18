// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/logindefs"
)

// vendorConfigRoot is the vendor configuration tree that ships distribution
// defaults outside of /etc. openSUSE Leap 16 and SUSE Linux Enterprise 16 moved
// their packaged defaults there: /etc holds only what an administrator changed,
// while the shipped file lives at the same relative path under /usr/etc. A host
// that never customized sshd_config therefore has no /etc/ssh/sshd_config at
// all, only /usr/etc/ssh/sshd_config.
//
// The precedence is the one systemd documents for its split configuration
// trees: /etc wins when it has the file, /usr/etc supplies it otherwise.
const vendorConfigRoot = "/usr/etc"

// vendorConfigCandidates expands an /etc path into the locations it may be
// readable at, most specific first. Paths outside /etc are returned unchanged,
// so callers can pass any configured path without special-casing.
func vendorConfigCandidates(p string) []string {
	return vendorCandidatesIn(p, []string{vendorConfigRoot})
}

// vendorCandidatesIn is vendorConfigCandidates for the vendor trees roots, in
// that order after /etc.
func vendorCandidatesIn(p string, roots []string) []string {
	if p != "/etc" && !strings.HasPrefix(p, "/etc/") {
		return []string{p}
	}
	res := []string{p}
	for _, root := range roots {
		res = append(res, root+strings.TrimPrefix(p, "/etc"))
	}
	return res
}

// resolveVendorConfigPath returns the first candidate for p that exists on fs.
// When none exists it returns p unchanged, so a "file not found" error still
// names the canonical location rather than the fallback.
func resolveVendorConfigPath(fs afero.Fs, p string) string {
	return resolveVendorPathIn(fs, p, []string{vendorConfigRoot})
}

// resolveVendorPathIn is resolveVendorConfigPath for the vendor trees roots.
func resolveVendorPathIn(fs afero.Fs, p string, roots []string) string {
	if fs == nil {
		return p
	}
	for _, candidate := range vendorCandidatesIn(p, roots) {
		if _, err := fs.Stat(candidate); err == nil {
			return candidate
		}
	}
	return p
}

// vendorConfigDirs returns every candidate for dir that exists on fs and is a
// directory, /etc first. Drop-in directories merge across the two trees rather
// than shadowing each other wholesale, which is why this returns a list where
// resolveVendorConfigPath returns one path.
func vendorConfigDirs(fs afero.Fs, dir string) []string {
	return vendorDirsIn(fs, dir, []string{vendorConfigRoot})
}

// vendorDirsIn is vendorConfigDirs for the vendor trees roots.
func vendorDirsIn(fs afero.Fs, dir string, roots []string) []string {
	if fs == nil {
		return nil
	}
	var dirs []string
	for _, candidate := range vendorCandidatesIn(dir, roots) {
		fi, err := fs.Stat(candidate)
		if err != nil || !fi.IsDir() {
			continue
		}
		dirs = append(dirs, candidate)
	}
	return dirs
}

// vendorConfigShadowed reports whether a drop-in read from a /usr/etc directory
// is overridden by a file of the same name in the matching /etc directory. Only
// the file name matters: sshd, sudo and logrotate all resolve a drop-in by its
// basename, so /etc/ssh/sshd_config.d/50-foo.conf replaces the /usr/etc copy
// instead of being read in addition to it.
func vendorConfigShadowed(fs afero.Fs, filePath string) bool {
	return vendorShadowedIn(fs, filePath, []string{vendorConfigRoot})
}

// vendorShadowedIn is vendorConfigShadowed for a drop-in read from one of the
// vendor trees roots.
func vendorShadowedIn(fs afero.Fs, filePath string, roots []string) bool {
	if fs == nil {
		return false
	}
	for _, root := range roots {
		rel, ok := strings.CutPrefix(filePath, root+"/")
		if !ok {
			continue
		}
		etcPath := "/etc/" + rel
		if path.Clean(etcPath) != etcPath {
			return false
		}
		_, err := fs.Stat(etcPath)
		return err == nil
	}
	return false
}

// pamKnownVendorDirs are the vendor directories distributions build
// Linux-PAM with (--enable-vendordir): /usr/etc on SUSE (SLES 16, Leap 16),
// /usr/share/pam on Alpine 3.25, /usr/share on RHEL 9.
var pamKnownVendorDirs = []string{vendorConfigRoot, "/usr/share/pam", "/usr/share"}

// pamVendorDirs returns the vendor directories PAM reads on fs: the one libpam
// was built with, none when it was built without one, and every known one
// when libpam cannot be read. A vendor file is used only where /etc has none
// of the same name: libpam opens /etc/pam.d/<service>, then
// /usr/lib/pam.d/<service>, then VENDORDIR/pam.d/<service>
// (_pam_open_config_file in libpam/pam_handlers.c); pam_limits reads
// VENDORDIR/security/limits.conf only when /etc/security/limits.conf does not
// exist, and the limits.d drop-ins of both directories, skipping a vendor
// drop-in that /etc has a file of the same name for (read_limits_dir in
// modules/pam_limits/pam_limits.c).
func pamVendorDirs(fs afero.Fs) []string {
	dir, found := logindefs.PamVendorDir(fs)
	if !found {
		return pamKnownVendorDirs
	}
	if dir == "" {
		return nil
	}
	return []string{dir}
}
