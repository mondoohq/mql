// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/conda"
	"go.mondoo.com/mql/types"
)

// condaHomes are the directories whose users get the per-user install
// locations below.
var condaHomes = []string{"/root", "/home/*"}

// condaUserPrefixes are the install locations of the conda distributions under
// a user's home directory: the Miniconda, Anaconda, Miniforge and Mambaforge
// installers' defaults, and micromamba's two default root prefixes.
// micromamba 1.x used ~/micromamba; 2.x keeps using it when it exists and
// otherwise uses $XDG_DATA_HOME/mamba, which is ~/.local/share/mamba by default
// (libmamba/src/api/configuration.cpp, default_root_prefix_v1 and
// default_root_prefix_v2; libmamba/src/util/environment.cpp, user_data_dir).
var condaUserPrefixes = []string{
	"miniconda3",
	"anaconda3",
	"miniforge3",
	"mambaforge",
	"micromamba",
	".local/share/mamba",
}

// condaSystemPrefixes are system-wide install locations, plus the working
// directories container images commonly put an environment in.
var condaSystemPrefixes = []string{
	"/opt/conda",
	"/opt/miniconda3",
	"/opt/anaconda3",
	"/opt/miniforge3",
	"/opt/mambaforge",
	"/app",
	"/usr/src/app",
}

// defaultCondaPaths are the glob patterns of the prefixes searched when
// conda.packages has no path. Each prefix's named environments (envs/*) are
// searched as well.
var defaultCondaPaths = func() []string {
	res := slices.Clone(condaSystemPrefixes)
	for _, home := range condaHomes {
		for _, p := range condaUserPrefixes {
			res = append(res, path.Join(home, p))
		}
	}
	return res
}()

// condaEnvironmentsTxt is where conda and micromamba record the prefix of
// every environment they create, one absolute path per line. conda reads it
// back to list the known environments (conda/core/envs_manager.py,
// get_user_environments_txt_file and list_all_known_prefixes).
var condaEnvironmentsTxt = []string{
	"/root/.conda/environments.txt",
	"/home/*/.conda/environments.txt",
}

// condaSearchPrefixes returns the existing environment prefixes to search when
// conda.packages has no path: every default prefix, each prefix's envs/*
// directories (one level, no deeper walk), and the prefixes listed in each
// user's environments.txt. Duplicates are dropped; the first occurrence keeps
// its place.
func condaSearchPrefixes(afs *afero.Afero) []string {
	var res []string
	seen := map[string]struct{}{}
	add := func(p string) {
		p = path.Clean(p)
		if _, ok := seen[p]; ok {
			return
		}
		if isDir, err := afs.IsDir(p); err != nil || !isDir {
			return
		}
		seen[p] = struct{}{}
		res = append(res, p)
	}

	for _, pattern := range defaultCondaPaths {
		matches, err := afero.Glob(afs.Fs, pattern)
		if err != nil {
			continue
		}
		for _, prefix := range matches {
			add(prefix)
			envs, err := afs.ReadDir(path.Join(prefix, "envs"))
			if err != nil {
				continue
			}
			for _, env := range envs {
				// add stats the entry, so a symlinked environment is followed.
				add(path.Join(prefix, "envs", env.Name()))
			}
		}
	}

	for _, pattern := range condaEnvironmentsTxt {
		matches, err := afero.Glob(afs.Fs, pattern)
		if err != nil {
			continue
		}
		for _, file := range matches {
			data, err := afs.ReadFile(file)
			if err != nil {
				log.Debug().Err(err).Str("path", file).Msg("mql[conda]> could not read environments.txt")
				continue
			}
			for _, p := range parseCondaEnvironmentsTxt(string(data)) {
				add(p)
			}
		}
	}
	return res
}

// parseCondaEnvironmentsTxt returns the environment prefixes listed in an
// environments.txt file. Like conda's yield_lines, it skips blank lines and
// comments; it also skips anything that is not an absolute path, which a
// Linux prefix always is.
func parseCondaEnvironmentsTxt(content string) []string {
	var res []string
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "/") {
			continue
		}
		res = append(res, line)
	}
	return res
}

// dedupeCondaPrefixes drops a prefix that resolves to the same directory as an
// earlier one, so an environment reached through a symlink is reported once.
// A prefix missing from real could not be resolved and keeps its own name.
func dedupeCondaPrefixes(prefixes []string, real map[string]string) []string {
	var res []string
	seen := map[string]struct{}{}
	for _, p := range prefixes {
		key := p
		if r, ok := real[p]; ok {
			key = r
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		res = append(res, p)
	}
	return res
}

func initCondaPackages(_ *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		_, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in conda.packages initialization, it must be a string")
		}
	} else {
		args["path"] = llx.StringData("")
	}
	return args, nil, nil
}

func (r *mqlCondaPackages) id() (string, error) {
	if r.Path.Data != "" {
		return "conda.packages/" + r.Path.Data, nil
	}
	return "conda.packages", nil
}

type mqlCondaPackagesInternal struct {
	mutex   sync.Mutex
	fetched bool
}

func (r *mqlCondaPackages) gatherData() error {
	if r.fetched {
		return nil
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.fetched {
		return nil
	}

	conn := r.MqlRuntime.Connection.(shared.Connection)
	fs := conn.FileSystem()
	afs := &afero.Afero{Fs: fs}

	searchPath := r.Path.Data

	var transitiveDeps []*languages.Package
	var filePaths []string

	if searchPath != "" {
		t, f := collectCondaPackages(afs, searchPath)
		transitiveDeps = append(transitiveDeps, t...)
		filePaths = append(filePaths, f...)
	} else {
		prefixes := condaSearchPrefixes(afs)
		prefixes = dedupeCondaPrefixes(prefixes, resolveTruststorePaths(conn, prefixes))
		for _, prefix := range prefixes {
			t, f := collectCondaPackages(afs, prefix)
			transitiveDeps = append(transitiveDeps, t...)
			filePaths = append(filePaths, f...)
		}
	}

	slices.SortFunc(transitiveDeps, languages.SortFn)

	allResources, err := newCondaPackageList(r.MqlRuntime, transitiveDeps)
	if err != nil {
		return err
	}
	r.List = plugin.TValue[[]any]{Data: allResources, State: plugin.StateIsSet}

	mqlFiles := []any{}
	for _, p := range filePaths {
		lf, err := CreateResource(r.MqlRuntime, "pkgFileInfo", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return err
		}
		mqlFiles = append(mqlFiles, lf)
	}
	r.Files = plugin.TValue[[]any]{Data: mqlFiles, State: plugin.StateIsSet}

	r.fetched = true
	return nil
}

func collectCondaPackages(afs *afero.Afero, path string) ([]*languages.Package, []string) {
	isDir, err := afs.IsDir(path)
	if err != nil {
		return nil, nil
	}

	if isDir {
		// Check for conda-meta directory
		condaMetaPath := filepath.Join(path, "conda-meta")
		pkgs, fps := conda.ParseCondaMeta(afs, condaMetaPath)
		if len(pkgs) > 0 {
			return pkgs, fps
		}

		// Check for environment.yml
		envPath := filepath.Join(path, "environment.yml")
		if exists, _ := afs.Exists(envPath); exists {
			return collectCondaFromFile(afs, envPath)
		}
		return nil, nil
	}

	if strings.HasSuffix(path, "environment.yml") {
		return collectCondaFromFile(afs, path)
	}

	return nil, nil
}

func collectCondaFromFile(afs *afero.Afero, path string) ([]*languages.Package, []string) {
	f, err := afs.Open(path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("could not open Conda file")
		return nil, nil
	}
	defer f.Close()

	extractor := &conda.Extractor{}
	bom, err := extractor.Parse(f, path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("could not parse Conda file")
		return nil, nil
	}

	return bom.Transitive(), []string{path}
}

func (r *mqlCondaPackages) list() ([]any, error) {
	return nil, r.gatherData()
}

func (r *mqlCondaPackages) files() ([]any, error) {
	return nil, r.gatherData()
}

func newCondaPackageList(runtime *plugin.Runtime, packages []*languages.Package) ([]any, error) {
	resources := []any{}
	for i := range packages {
		pkg, err := newCondaPackage(runtime, packages[i])
		if err != nil {
			return nil, err
		}
		resources = append(resources, pkg)
	}
	return resources, nil
}

func newCondaPackage(runtime *plugin.Runtime, pkg *languages.Package) (*mqlCondaPackage, error) {
	mqlFiles := []any{}
	for i := range pkg.EvidenceList {
		evidence := pkg.EvidenceList[i]
		lf, err := CreateResource(runtime, "pkgFileInfo", map[string]*llx.RawData{
			"path": llx.StringData(evidence.Value),
		})
		if err != nil {
			return nil, err
		}
		mqlFiles = append(mqlFiles, lf)
	}

	path := ""
	if len(mqlFiles) > 0 {
		if fi, ok := mqlFiles[0].(*mqlPkgFileInfo); ok {
			path = fi.Path.Data
		}
	}

	mqlPkg, err := CreateResource(runtime, "conda.package", map[string]*llx.RawData{
		"id":      llx.StringData(pkg.Name + "@" + pkg.Version + ":" + path),
		"name":    llx.StringData(pkg.Name),
		"version": llx.StringData(pkg.Version),
		"purl":    llx.StringData(pkg.Purl),
		"files":   llx.ArrayData(mqlFiles, types.Resource("pkgFileInfo")),
		"scope":   llx.StringData(pkg.Scope),
		// nil when the manifest does not say, which reads as null
		"direct": llx.BoolDataPtr(pkg.Direct),
	})
	if err != nil {
		return nil, err
	}
	return mqlPkg.(*mqlCondaPackage), nil
}

func (k *mqlCondaPackage) id() (string, error) {
	return k.Id.Data, nil
}

func (r *mqlCondaPackage) name() (string, error) {
	return "", r.populateData()
}

func (r *mqlCondaPackage) version() (string, error) {
	return "", r.populateData()
}

func (r *mqlCondaPackage) purl() (string, error) {
	return "", r.populateData()
}

func (r *mqlCondaPackage) scope() (string, error) {
	return "", r.populateData()
}

func (r *mqlCondaPackage) direct() (bool, error) {
	return false, r.populateData()
}

func (r *mqlCondaPackage) files() ([]any, error) {
	return nil, r.populateData()
}

func (r *mqlCondaPackage) populateData() error {
	return errors.New("conda.package can only be created via conda.packages")
}
