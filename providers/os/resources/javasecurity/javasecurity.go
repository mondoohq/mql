// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package javasecurity reads the security properties a Java runtime loads
// from its java.security file.
package javasecurity

import (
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
func Load(fsys afero.Fs, p string, javaHome string) (*Config, error) {
	data, err := afero.ReadFile(fsys, p)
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
	l.apply(p, string(data), 0)

	if strings.EqualFold(strings.TrimSpace(l.cfg.Properties["security.useSystemPropertiesFile"]), "true") {
		if data, err := afero.ReadFile(fsys, SystemPropertiesFile); err == nil {
			l.cfg.Files = append(l.cfg.Files, SystemPropertiesFile)
			l.seen[SystemPropertiesFile] = true
			l.apply(SystemPropertiesFile, string(data), 0)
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

func (l *loader) set(key, value string) {
	l.cfg.Properties[key] = value
}

func (l *loader) apply(file string, content string, depth int) {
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
		data, err := afero.ReadFile(l.fsys, target)
		if err != nil {
			continue
		}
		l.seen[target] = true
		l.cfg.Files = append(l.cfg.Files, target)
		l.apply(target, string(data), depth+1)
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
