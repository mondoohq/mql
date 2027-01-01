// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"sort"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/javascript/packagejson"
)

// npmInstalledBom describes a project without a lockfile from what is installed
// in its node_modules. Its package.json only has the ranges it accepts.
type npmInstalledBom struct {
	root   *languages.Package
	direct languages.Packages
	all    languages.Packages
}

func (b *npmInstalledBom) Root() *languages.Package       { return b.root }
func (b *npmInstalledBom) Direct() languages.Packages     { return b.direct }
func (b *npmInstalledBom) Transitive() languages.Packages { return b.all }

// collectInstalledNpmPackages builds the bom of the package.json at
// manifestPath from the node_modules directory beside it. It returns nil when
// there is none.
func collectInstalledNpmPackages(fs afero.Fs, manifestPath string) (languages.Bom, error) {
	dir := filepath.Dir(manifestPath)
	nodeModules := filepath.Join(dir, "node_modules")
	if fi, err := fs.Stat(nodeModules); err != nil || !fi.IsDir() {
		return nil, nil
	}
	manifest, err := afero.ReadFile(fs, manifestPath)
	if err != nil {
		return nil, err
	}
	project, err := (&packagejson.Extractor{}).Parse(bytes.NewReader(manifest), manifestPath)
	if err != nil {
		return nil, err
	}

	bom := &npmInstalledBom{root: project.Root()}
	// A path may name an installed package, such as the npm that Node.js ships.
	// It is installed itself. The dependencies a project pins are not taken
	// from its manifest.
	for _, pkg := range project.Transitive() {
		if pkg.Purl == bom.root.Purl {
			bom.all = append(bom.all, pkg)
		}
	}

	byPath := map[string]languages.Packages{}
	add := func(pkg nodeModuleRootPackage) {
		if _, ok := byPath[pkg.manifestPath]; ok {
			return
		}
		installed, err := (&packagejson.Extractor{Installed: true}).Parse(bytes.NewReader(pkg.manifest), pkg.manifestPath)
		if err != nil {
			log.Debug().Err(err).Str("path", pkg.manifestPath).Msg("could not parse package.json")
			return
		}
		byPath[pkg.manifestPath] = installed.Transitive()
		bom.all = append(bom.all, installed.Transitive()...)
	}
	for _, pkg := range nestedNodeModulePackages(fs, dir) {
		add(pkg)
	}
	for _, name := range npmManifestDependencyNames(manifest) {
		path := filepath.Join(nodeModules, filepath.FromSlash(name), "package.json")
		// the walk does not follow links, which is how pnpm installs a dependency
		if _, ok := byPath[path]; !ok {
			if data, err := afero.ReadFile(fs, path); err == nil {
				add(nodeModuleRootPackage{manifestPath: path, manifest: data})
			}
		}
		bom.direct = append(bom.direct, byPath[path]...)
	}
	return bom, nil
}

// npmManifestDependencyNames returns the names in a package.json's
// `dependencies`, sorted. devDependencies are left out on purpose: direct
// dependencies are the production ones, as for a lockfile, where they come
// from the root entry's `dependencies`. Installed dev packages are still in
// the full list.
func npmManifestDependencyNames(manifest []byte) []string {
	var m struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil
	}
	names := make([]string, 0, len(m.Dependencies))
	for name := range m.Dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
