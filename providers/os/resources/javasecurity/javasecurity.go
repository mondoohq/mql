// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package javasecurity reads the security properties a Java runtime loads
// from its java.security file.
package javasecurity

import (
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/javaprops"
)

// SystemPropertiesFile is the crypto-policies back end that the Red Hat
// builds of OpenJDK add to the security properties when
// security.useSystemPropertiesFile is true.
const SystemPropertiesFile = "/etc/crypto-policies/back-ends/java.config"

// maxIncludeDepth bounds nested include properties.
const maxIncludeDepth = 16

// maxFileSize bounds the bytes read from an included file or the system
// properties file; a java.security file is a few tens of kilobytes.
const maxFileSize = 1 << 20

// Config is the security properties of one runtime.
type Config struct {
	// Properties after includes and the system properties file are applied,
	// a later definition replacing an earlier one.
	Properties map[string]string
	// Files read: the java.security file, the files it includes, and the
	// system properties file when it was applied.
	Files []string
}

// JavaHome returns the java.home of the runtime that reads the java.security
// file at p: three levels up, from conf/security/java.security (Java 9 and
// later) as from lib/security/java.security (Java 8, where java.home is the
// jre directory of a JDK).
func JavaHome(p string) string {
	return dir(dir(dir(p)))
}

// Load reads the java.security file at p, as the Java runtime installed at
// javaHome reads it. It returns the error of reading p itself; an included
// file that cannot be read is skipped.
//
// An `include` property (Java 24 and later) inlines the file it names, a
// relative path resolving against the directory of the file that includes
// it. ${java.home} in the path expands to javaHome and any other
// ${property} to the empty string, since no other system property is known
// to a scan. When security.useSystemPropertiesFile is true, as the Red Hat
// builds of OpenJDK ship it, the properties of SystemPropertiesFile are
// applied on top.
//
// The scan may read files the owner of a java.security file cannot, so an
// include is followed only to a regular file of the same owner as the file
// including it, and never from a file that other users may write. The owner
// is checked on the path before it is opened and again on the open handle.
// Where the file system reports no owner (Windows), includes are not
// followed.
func Load(fsys afero.Fs, p string, javaHome string) (*Config, error) {
	data, fi, err := readFile(fsys, p, anyFile)
	if err != nil {
		return nil, err
	}
	l := &loader{
		fsys:     fsys,
		javaHome: javaHome,
		cfg:      &Config{Properties: map[string]string{}},
		seen:     map[string]bool{p: true},
	}
	l.cfg.Files = append(l.cfg.Files, p)
	l.apply(p, fi, string(data), 0)

	if strings.EqualFold(strings.TrimSpace(l.cfg.Properties["security.useSystemPropertiesFile"]), "true") {
		if data, fi, err := readFile(fsys, SystemPropertiesFile, anyFile); err == nil {
			l.cfg.Files = append(l.cfg.Files, SystemPropertiesFile)
			l.seen[SystemPropertiesFile] = true
			l.apply(SystemPropertiesFile, fi, string(data), 0)
		}
	}
	return l.cfg, nil
}

type loader struct {
	fsys     afero.Fs
	javaHome string
	cfg      *Config
	seen     map[string]bool
}

// includable reports whether the file including, described by parent, may
// pull the target described by fi into the properties (see Load).
func includable(parent, fi fs.FileInfo) bool {
	if !regular(fi) || fi.Size() > maxFileSize {
		return false
	}
	pOwner, pKnown := fileOwner(parent)
	owner, known := fileOwner(fi)
	if !pKnown || !known || parent.Mode().Perm()&0o022 != 0 {
		return false
	}
	return owner == pOwner
}

// regular reports whether fi, which a file system's Stat returned, describes
// a regular file. Stat follows symlinks; where it runs stat on the asset (a
// running container, SSH with sudo) it reports a link to a regular file with
// the target's type and fs.ModeSymlink beside it.
func regular(fi fs.FileInfo) bool {
	return fi.Mode().Type()&^fs.ModeSymlink == 0
}

// readFile opens p and reads at most maxFileSize bytes of it. allow vets the
// path's FileInfo before the open (opening a FIFO blocks until a writer
// appears, and reading some /proc files consumes them) and the handle's
// after it, which must also be the same kind of file with the same owner. It
// returns the handle's FileInfo.
//
// Some handles know the owner only once the content is read: an open file of
// a running container is described by the Docker archive API, which has no
// owner, until the copied archive's header names it. Such a handle is
// stat'ed again after the read, and the content is kept only if it then
// names the owner the path reported and passes allow; a handle that never
// names an owner where the path did is refused.
func readFile(fsys afero.Fs, p string, allow func(fs.FileInfo) bool) ([]byte, fs.FileInfo, error) {
	pre, err := fsys.Stat(p)
	if err != nil {
		return nil, nil, err
	}
	if !regular(pre) || pre.Size() > maxFileSize {
		return nil, nil, fs.ErrInvalid
	}
	if !allow(pre) {
		return nil, nil, fs.ErrPermission
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	preOwner, preKnown := fileOwner(pre)
	_, known := fileOwner(fi)
	ownerAfterRead := preKnown && !known
	if !sameFile(fi, preOwner, preKnown, allow, ownerAfterRead) {
		return nil, nil, fs.ErrPermission
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxFileSize {
		return nil, nil, fs.ErrInvalid
	}
	if ownerAfterRead {
		if fi, err = f.Stat(); err != nil {
			return nil, nil, err
		}
		if !sameFile(fi, preOwner, preKnown, allow, false) {
			return nil, nil, fs.ErrPermission
		}
	}
	return data, fi, nil
}

// sameFile reports whether the handle described by fi is a regular file that
// allow accepts, with the owner the path reported. With ownerLater, the
// handle does not know its owner yet, and only its kind and size are vetted.
func sameFile(fi fs.FileInfo, preOwner int64, preKnown bool, allow func(fs.FileInfo) bool, ownerLater bool) bool {
	if !regular(fi) || fi.Size() > maxFileSize {
		return false
	}
	if ownerLater {
		return true
	}
	owner, known := fileOwner(fi)
	return allow(fi) && preKnown == known && preOwner == owner
}

func anyFile(fs.FileInfo) bool { return true }

func (l *loader) set(key, value string) {
	l.cfg.Properties[key] = value
}

func (l *loader) apply(file string, fi fs.FileInfo, content string, depth int) {
	for _, prop := range javaprops.Parse(content) {
		if prop.Key != "include" {
			l.set(prop.Key, prop.Value)
			continue
		}
		if l.fsys == nil || depth >= maxIncludeDepth {
			continue
		}
		target := l.expand(strings.TrimSpace(prop.Value))
		if target == "" {
			continue
		}
		if !isAbs(target) {
			target = join(dir(file), target)
		}
		if l.seen[target] {
			continue
		}
		data, tfi, err := readFile(l.fsys, target, func(t fs.FileInfo) bool { return includable(fi, t) })
		if err != nil {
			continue
		}
		l.seen[target] = true
		l.cfg.Files = append(l.cfg.Files, target)
		l.apply(target, tfi, string(data), depth+1)
	}
}

var rePropertyRef = regexp.MustCompile(`\$\{([^}]*)\}`)

func (l *loader) expand(s string) string {
	return rePropertyRef.ReplaceAllStringFunc(s, func(m string) string {
		if m[2:len(m)-1] == "java.home" {
			return l.javaHome
		}
		return ""
	})
}

// isWindows reports whether p is a Windows path, which the asset's file
// system names with backslashes.
func isWindows(p string) bool {
	return strings.Contains(p, `\`) && !strings.HasPrefix(p, "/")
}

func isAbs(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func dir(p string) string {
	if isWindows(p) {
		i := strings.LastIndex(p, `\`)
		if i <= 0 {
			return p
		}
		if i == 2 && p[1] == ':' {
			return p[:3]
		}
		return p[:i]
	}
	return path.Dir(p)
}

func join(base, rel string) string {
	if isWindows(base) {
		return strings.TrimRight(base, `\`) + `\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return path.Join(base, rel)
}

// SplitAlgorithms splits a comma-separated algorithm list, such as
// jdk.tls.disabledAlgorithms, into its entries as written, each with its
// constraints (`RSA keySize < 1024`, `include jdk.disabled.namedCurves`).
func SplitAlgorithms(v string) []string {
	res := []string{}
	for item := range strings.SplitSeq(v, ",") {
		item = strings.Join(strings.Fields(item), " ")
		if item != "" {
			res = append(res, item)
		}
	}
	return res
}

// Providers returns the security providers, the values of the
// security.provider.N properties ordered by N, which is the order the
// runtime asks them for an algorithm. A provider is named by its name or
// class, followed by its configuration argument when it takes one.
func Providers(props map[string]string) []string {
	type entry struct {
		n     int
		value string
	}
	var entries []entry
	for k, v := range props {
		rest, ok := strings.CutPrefix(k, "security.provider.")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(rest)
		if err != nil || n < 1 {
			continue
		}
		entries = append(entries, entry{n, strings.TrimSpace(v)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].n < entries[j].n })
	res := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.value != "" {
			res = append(res, e.value)
		}
	}
	return res
}
