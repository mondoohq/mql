// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package manifestmf

import (
	"bufio"
	"io"
	"path"
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/java"
)

var (
	_ languages.Extractor = (*Extractor)(nil)
	_ languages.Bom       = (*manifest)(nil)
)

// Extractor parses META-INF/MANIFEST.MF files to extract package metadata.
type Extractor struct{}

func (e *Extractor) Name() string {
	return "manifestmf"
}

func (e *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	m, err := parseManifest(r)
	if err != nil {
		return nil, err
	}

	if filename != "" {
		m.evidence = append(m.evidence, filename)
	}

	return m, nil
}

// parseManifest reads a MANIFEST.MF file, handling continuation lines
// (lines starting with a single space are appended to the previous header value).
func parseManifest(r io.Reader) (*manifest, error) {
	m := &manifest{
		Headers: make(map[string]string),
	}

	scanner := bufio.NewScanner(r)
	var lastKey string

	for scanner.Scan() {
		line := scanner.Text()

		// Empty line separates main section from individual sections.
		// We only care about the main section.
		if line == "" {
			break
		}

		// Continuation line: starts with a single space
		if strings.HasPrefix(line, " ") && lastKey != "" {
			m.Headers[lastKey] += strings.TrimPrefix(line, " ")
			continue
		}

		// Header line: "Name: Value"
		if key, value, ok := strings.Cut(line, ": "); ok {
			m.Headers[key] = value
			lastKey = key
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return m, nil
}

// name returns the best package name from the manifest headers.
// Prefers Bundle-SymbolicName (OSGi), falls back to Implementation-Title.
func (m *manifest) name() string {
	if name := m.Headers[headerBundleSymbolicName]; name != "" {
		return name
	}
	return m.Headers[headerImplementationTitle]
}

// symbolicName is Bundle-SymbolicName without its directives
// ("org.foo.bar;singleton:=true" is "org.foo.bar").
func (m *manifest) symbolicName() string {
	bsn, _, _ := strings.Cut(m.Headers[headerBundleSymbolicName], ";")
	return strings.TrimSpace(bsn)
}

// coordinates derives a Maven groupId and artifactId from the manifest. The
// group comes from a dotted Bundle-SymbolicName with at least two segments,
// then Implementation-Vendor-Id, then Automatic-Module-Name without its last
// segment. The artifact is the symbolic name's last segment, or else the JAR's
// file name without version and extension. Implementation-Title is never
// used: it is a display title ("Gradle Wrapper"), not an identifier.
// Either result may be "", and then there is no purl.
func (m *manifest) coordinates() (group, artifact string) {
	if bsn := m.symbolicName(); strings.Count(bsn, ".") >= 1 {
		i := strings.LastIndexByte(bsn, '.')
		if i > 0 && i < len(bsn)-1 {
			return bsn[:i], bsn[i+1:]
		}
	}
	group = strings.TrimSpace(m.Headers[headerImplementationVendorID])
	if group == "" {
		if amn := strings.TrimSpace(m.Headers[headerAutomaticModuleName]); amn != "" {
			if i := strings.LastIndexByte(amn, '.'); i > 0 {
				group = amn[:i]
			}
		}
	}
	return group, m.artifactFromFileName()
}

// jarVersionSuffix is a "-<version>" suffix on a JAR file name.
var jarVersionSuffix = regexp.MustCompile(`-\d[\w.+-]*$`)

// artifactFromFileName is the artifactId a JAR's file name states:
// "gradle-wrapper.jar" is "gradle-wrapper", "commons-lang3-3.12.0.jar" is
// "commons-lang3". An evidence path joins archive levels with "!", and may end
// at the manifest inside the innermost one
// ("gradle/wrapper/gradle-wrapper.jar!META-INF/MANIFEST.MF"), so the innermost
// archive in the chain names the JAR.
func (m *manifest) artifactFromFileName() string {
	if len(m.evidence) == 0 {
		return ""
	}
	levels := strings.Split(m.evidence[0], "!")
	for i := len(levels) - 1; i >= 0; i-- {
		base := path.Base(strings.ReplaceAll(levels[i], "\\", "/"))
		ext := path.Ext(base)
		switch strings.ToLower(ext) {
		case ".jar", ".war", ".ear", ".hpi", ".jpi":
			return jarVersionSuffix.ReplaceAllString(strings.TrimSuffix(base, ext), "")
		}
	}
	return ""
}

// version returns the best version from the manifest headers.
// Prefers Bundle-Version, falls back to Implementation-Version.
func (m *manifest) version() string {
	if ver := m.Headers[headerBundleVersion]; ver != "" {
		return ver
	}
	return m.Headers[headerImplementationVersion]
}

// vendor returns the vendor from the manifest headers.
func (m *manifest) vendor() string {
	if v := m.Headers[headerBundleVendor]; v != "" {
		return v
	}
	return m.Headers[headerImplementationVendor]
}

// Root returns the package described by this manifest.
func (m *manifest) Root() *languages.Package {
	name := m.name()
	version := m.version()

	if name == "" {
		return nil
	}

	// A manifest is the fallback when a JAR carries no pom.properties. It
	// yields a Maven purl only when it names a group; a maven purl without
	// one is invalid, and consumers refuse the document that holds it.
	purl := ""
	if group, artifact := m.coordinates(); group != "" && artifact != "" {
		purl = java.NewPackageUrl(group, artifact, version)
	}
	pkg := &languages.Package{
		Name:         name,
		Version:      version,
		Purl:         purl,
		Cpes:         java.NewCpes("", name, version),
		EvidenceList: java.NewEvidenceList(m.evidence),
	}

	if v := m.vendor(); v != "" {
		pkg.Vendor = v
	}

	if l := m.license(); l != "" {
		pkg.License = l
	}

	return pkg
}

// Direct returns nil — MANIFEST.MF describes a single package.
func (m *manifest) Direct() languages.Packages {
	return nil
}

// Transitive returns the single package.
func (m *manifest) Transitive() languages.Packages {
	root := m.Root()
	if root == nil {
		return nil
	}
	return languages.Packages{root}
}
