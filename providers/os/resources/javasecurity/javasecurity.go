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
// including it, and never from a file that other users may write. Where the
// file system reports no owner (Windows), it is followed only to a file
// inside javaHome reached without a link or junction. Each file is checked
// on the handle it is read from.
func Load(fsys afero.Fs, p string, javaHome string) (*Config, error) {
	data, fi, err := readFile(fsys, p)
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
		if data, fi, err := readFile(fsys, SystemPropertiesFile); err == nil {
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
func (l *loader) includable(target string, parent, fi fs.FileInfo) bool {
	if !fi.Mode().IsRegular() {
		return false
	}
	pOwner, pKnown := fileOwner(parent)
	owner, known := fileOwner(fi)
	if !pKnown || !known || isWindows(target) {
		return l.javaHome != "" && within(l.javaHome, target) && l.noLinks(target)
	}
	if parent.Mode().Perm()&0o022 != 0 {
		return false
	}
	return owner == pOwner
}

// noLinks reports whether every path component below javaHome down to p is a
// plain directory or file, so a link or junction a user made inside the
// runtime cannot lead out of it. A file system that cannot say fails.
func (l *loader) noLinks(p string) bool {
	ls, ok := l.fsys.(afero.Lstater)
	if !ok {
		return false
	}
	for cur := p; within(l.javaHome, cur); cur = dir(cur) {
		fi, lstatCalled, err := ls.LstatIfPossible(cur)
		if err != nil || !lstatCalled || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return false
		}
		if next := dir(cur); next == cur {
			break
		}
	}
	return true
}

// within reports whether p lies inside the directory base, after cleaning
// both, so that ".." cannot step out of it.
func within(base, p string) bool {
	if isWindows(base) || isWindows(p) {
		b := strings.ToLower(strings.TrimRight(strings.ReplaceAll(base, "/", `\`), `\`)) + `\`
		q := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
		return !strings.Contains(q+`\`, `\..\`) && strings.HasPrefix(q, b)
	}
	b := path.Clean(base)
	return strings.HasPrefix(path.Clean(p), strings.TrimSuffix(b, "/")+"/")
}

// readFile opens p and reads at most maxFileSize bytes of it, when the open
// handle is a regular file. It returns the handle's FileInfo, so checks made
// on it describe the bytes read.
func readFile(fsys afero.Fs, p string) ([]byte, fs.FileInfo, error) {
	// Opening a FIFO blocks until a writer appears, so turn away anything
	// but a regular file before the open, and check the handle again after.
	if fi, err := fsys.Stat(p); err != nil {
		return nil, nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, nil, fs.ErrInvalid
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
	if !fi.Mode().IsRegular() || fi.Size() > maxFileSize {
		return nil, nil, fs.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxFileSize {
		return nil, nil, fs.ErrInvalid
	}
	return data, fi, nil
}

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
		data, tfi, err := readFile(l.fsys, target)
		if err != nil || !l.includable(target, fi, tfi) {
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
