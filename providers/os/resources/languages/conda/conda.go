// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package conda

import (
	"encoding/json"
	"io"
	"path"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/sbom"
	"gopkg.in/yaml.v3"
)

// condaMetaPackage represents a single JSON file in conda-meta/.
type condaMetaPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Channel string `json:"channel"`
	Build   string `json:"build_string"`
}

// Extractor parses conda-meta directory or environment.yml files.
type Extractor struct{}

func (e *Extractor) Name() string {
	return "Conda Extractor"
}

// Parse handles environment.yml files (the lockfile-like format).
func (e *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	pkgs, err := ParseEnvironmentYml(r, filename)
	if err != nil {
		return nil, err
	}
	return &condaBom{transitive: pkgs}, nil
}

// ParseCondaMeta scans a conda-meta directory and parses all JSON metadata files.
// Path: <env>/conda-meta/*.json
func ParseCondaMeta(afs *afero.Afero, condaMetaDir string) (languages.Packages, []string) {
	entries, err := afs.ReadDir(condaMetaDir)
	if err != nil {
		return nil, nil
	}

	var pkgs languages.Packages
	var filePaths []string

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		// path.Join (not filepath.Join) — always Linux paths
		filePath := path.Join(condaMetaDir, entry.Name())
		f, err := afs.Open(filePath)
		if err != nil {
			continue
		}

		var meta condaMetaPackage
		err = json.NewDecoder(f).Decode(&meta)
		f.Close()
		if err != nil {
			log.Debug().Err(err).Str("path", filePath).Msg("mql[conda]> could not parse metadata")
			continue
		}

		if meta.Name == "" || meta.Version == "" {
			continue
		}

		pkgs = append(pkgs, &languages.Package{
			Name:    meta.Name,
			Version: meta.Version,
			Purl:    NewPackageUrl(meta.Name, meta.Version, meta.Channel),
			EvidenceList: []*sbom.Evidence{
				{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: filePath},
			},
		})
		filePaths = append(filePaths, filePath)
	}

	if len(pkgs) > 0 {
		log.Debug().Int("count", len(pkgs)).Str("dir", condaMetaDir).Msg("mql[conda]> found conda packages")
	}

	return pkgs, filePaths
}

// condaEnvironment represents a conda environment.yml file.
type condaEnvironment struct {
	Name         string `yaml:"name"`
	Dependencies []any  `yaml:"dependencies"`
}

// ParseEnvironmentYml parses a conda environment.yml file.
// It extracts conda package names and versions from the dependencies list.
// Nested sub-sections (e.g., pip dependencies) are skipped.
func ParseEnvironmentYml(r io.Reader, filename string) (languages.Packages, error) {
	var env condaEnvironment
	if err := yaml.NewDecoder(r).Decode(&env); err != nil {
		return nil, err
	}

	var pkgs languages.Packages
	for _, dep := range env.Dependencies {
		// String entries are conda packages (e.g., "numpy=1.26.4")
		// Map entries are nested sub-sections (e.g., pip: [...]) — skip them
		depStr, ok := dep.(string)
		if !ok {
			continue
		}

		name, version := parseCondaDep(depStr)
		if name == "" {
			continue
		}

		pkgs = append(pkgs, &languages.Package{
			Name:    name,
			Version: version,
			Purl:    NewPackageUrl(name, version, ""),
			EvidenceList: []*sbom.Evidence{
				{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: filename},
			},
		})
	}

	return pkgs, nil
}

// parseCondaDep parses a conda match spec from environment.yml into a package
// name and the version it pins. The version is empty unless the spec pins one
// version, because a range or a release series doesn't say which version gets
// installed.
//
//	numpy                          name only
//	conda-forge::numpy             channel prefix (also channel/subdir::numpy)
//	numpy==1.26                    exact version
//	numpy=1.26.4                   pinned release (version has 3+ segments)
//	numpy=1.26.4=py311h_0          pinned release plus build string
//	numpy 1.26.4 py311h_0          space form: a bare version is exact
//	numpy=1.26, numpy 1.26.*       release series: no version
//	numpy>=1.8,<2, numpy 1.2|1.3   ranges and alternatives: no version
//	numpy[version='1.26.4']        bracket spec, its version key read like the space form
func parseCondaDep(dep string) (string, string) {
	spec := strings.TrimSpace(dep)
	if i := strings.LastIndex(spec, "::"); i >= 0 {
		spec = spec[i+2:]
	}

	n := 0
	for n < len(spec) && isCondaNameChar(spec[n]) {
		n++
	}
	name := spec[:n]
	if name == "" {
		return "", ""
	}
	rest := spec[n:]

	var bracketVersion string
	if open := strings.IndexByte(rest, '['); open >= 0 {
		end := strings.LastIndexByte(rest, ']')
		if end < open {
			// unterminated bracket: nothing after the name can be trusted
			return name, ""
		}
		bracketVersion = condaBracketKey(rest[open+1:end], "version")
		rest = rest[:open] + rest[end+1:]
	}

	if version := condaExactVersion(rest); version != "" {
		return name, version
	}
	if bracketVersion != "" {
		return name, condaExactVersion(" " + bracketVersion)
	}
	return name, ""
}

// isCondaNameChar reports whether c may appear in a conda package name.
func isCondaNameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.'
}

// condaExactVersion reads the version constraint that follows a package name
// and returns it only when it pins one version.
func condaExactVersion(rest string) string {
	trimmed := strings.TrimLeft(rest, " \t")
	spaceForm := len(trimmed) < len(rest)
	if trimmed == "" {
		return ""
	}

	switch {
	case strings.HasPrefix(trimmed, "=="):
		return condaVersionToken(trimmed[2:])
	case trimmed[0] == '=':
		// A single = matches a release series: =1.26 means 1.26.*, so it pins
		// nothing. Only a full major.minor.patch (or longer) names a release.
		version := condaVersionToken(trimmed[1:])
		if strings.Count(version, ".") < 2 {
			return ""
		}
		return version
	case spaceForm:
		// "numpy 1.26.4 [build]": a bare version is an exact match.
		return condaVersionToken(trimmed)
	default:
		// >, <, !=, ~= or anything else directly after the name
		return ""
	}
}

// condaVersionToken returns the version at the start of s, up to the build
// string, or empty when it isn't a single version.
func condaVersionToken(s string) string {
	if end := strings.IndexAny(s, "= \t"); end >= 0 {
		s = s[:end]
	}
	if s == "" || strings.ContainsAny(s, "<>!~|,*[]") {
		return ""
	}
	return s
}

// condaBracketKey returns the value of key in a bracket spec such as
// version='>=1.7', build=py311h_0. Quotes around the value are removed.
func condaBracketKey(bracket, key string) string {
	for {
		bracket = strings.TrimLeft(bracket, " ,")
		eq := strings.IndexByte(bracket, '=')
		if eq < 0 {
			return ""
		}
		k := strings.TrimSpace(bracket[:eq])
		bracket = strings.TrimLeft(bracket[eq+1:], " ")

		var v string
		if bracket != "" && (bracket[0] == '\'' || bracket[0] == '"') {
			closeIdx := strings.IndexByte(bracket[1:], bracket[0])
			if closeIdx < 0 {
				return ""
			}
			v = bracket[1 : closeIdx+1]
			bracket = bracket[closeIdx+2:]
		} else {
			comma := strings.IndexByte(bracket, ',')
			if comma < 0 {
				comma = len(bracket)
			}
			v = strings.TrimSpace(bracket[:comma])
			bracket = bracket[comma:]
		}
		if k == key {
			return v
		}
	}
}

// NewPackageUrl creates a Conda package URL.
// Format: pkg:conda/channel/name@version
func NewPackageUrl(name, version, channel string) string {
	if name == "" {
		return ""
	}
	// Normalize channel: extract just the channel name from URL
	ns := normalizeChannel(channel)
	return packageurl.NewPackageURL(
		"conda",
		ns,
		name,
		version,
		nil,
		"",
	).String()
}

// normalizeChannel extracts a short channel name from a conda channel URL.
// Example: "https://repo.anaconda.com/pkgs/main" → "pkgs/main"
func normalizeChannel(channel string) string {
	if channel == "" {
		return ""
	}
	// Strip common prefixes
	for _, prefix := range []string{
		"https://repo.anaconda.com/",
		"https://conda.anaconda.org/",
		"http://repo.anaconda.com/",
	} {
		if after, ok := strings.CutPrefix(channel, prefix); ok {
			return after
		}
	}
	return channel
}

type condaBom struct {
	transitive languages.Packages
}

func (b *condaBom) Root() *languages.Package       { return nil }
func (b *condaBom) Direct() languages.Packages     { return nil }
func (b *condaBom) Transitive() languages.Packages { return b.transitive }
