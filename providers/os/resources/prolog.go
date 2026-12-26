// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/prolog/packpl"
	"go.mondoo.com/mql/types"
)

func initPrologPackages(_ *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		if _, ok := x.Value.(string); !ok {
			return nil, nil, errors.New("wrong type for 'path' in prolog.packages initialization, it must be a string")
		}
	} else {
		args["path"] = llx.StringData("")
	}
	return args, nil, nil
}

func (r *mqlPrologPackages) id() (string, error) {
	if r.Path.Data != "" {
		return "prolog.packages/" + r.Path.Data, nil
	}
	return "prolog.packages", nil
}

// defaultPrologPackDirs are the directories SWI-Prolog installs packs into
// for every user: /usr/lib/swi-prolog/pack, and the pack directory under each
// common_app_data directory ($XDG_DATA_DIRS, /usr/local/share and /usr/share
// by default), which is where pack_install puts a pack when root runs it.
var defaultPrologPackDirs = []string{
	"/usr/lib/swi-prolog/pack",
	"/usr/local/share/swi-prolog/pack",
	"/usr/share/swi-prolog/pack",
}

// The pack directories of each user, relative to the user's home.
// SWI-Prolog finds packs through the `pack` search path,
// `file_search_path(pack, app_data(pack))` (boot/packs.pl), and app_data
// lists user_app_data before common_app_data (boot/init.pl). With no option,
// pack_install/2 installs into the first of them that is writable
// (pack_install_dir/2 in library/prolog_pack.pl): the user's own directory.
//
// Since 8.1.15, user_app_data is `$XDG_DATA_HOME/swi-prolog`, by default
// `~/.local/share/swi-prolog`, on macOS too, and on Windows
// `%LOCALAPPDATA%\swi-prolog`. $XDG_DATA_HOME is set per login and cannot be
// read for other users, so its default is used. Before 8.1.15, app_data was
// `~/lib/swipl` on Unix and `%APPDATA%\SWI-Prolog` on Windows
// (boot/toplevel.pl).
var (
	prologUserPackDirs = []string{
		".local/share/swi-prolog/pack",
		"lib/swipl/pack",
	}
	prologWindowsUserPackDirs = []string{
		`AppData\Local\swi-prolog\pack`,
		`AppData\Roaming\SWI-Prolog\pack`,
	}
)

// prologPackDirs returns the system pack directories followed by the pack
// directories of every home, each directory once.
func prologPackDirs(homes []string, windows bool) []string {
	rel := prologUserPackDirs
	if windows {
		rel = prologWindowsUserPackDirs
	}
	dirs := make([]string, 0, len(defaultPrologPackDirs)+len(homes)*len(rel))
	seen := map[string]struct{}{}
	add := func(dir string) {
		if _, ok := seen[dir]; ok {
			return
		}
		seen[dir] = struct{}{}
		dirs = append(dirs, dir)
	}
	for _, dir := range defaultPrologPackDirs {
		add(dir)
	}
	for _, home := range homes {
		for _, r := range rel {
			if windows {
				// A profile path from the registry uses backslashes.
				add(strings.TrimRight(home, `\/`) + `\` + r)
				continue
			}
			add(path.Join(home, r))
		}
	}
	return dirs
}

// scanPrologPackDirs reads the packs in each directory and returns them with
// the directories that held at least one pack.
func scanPrologPackDirs(afs *afero.Afero, dirs []string) ([]packpl.PrologPack, []string) {
	var packs []packpl.PrologPack
	var found []string
	for _, dir := range dirs {
		// ScanPackDir does not fail, an unreadable directory has no packs
		dirPacks, _ := packpl.ScanPackDir(afs, dir)
		if len(dirPacks) == 0 {
			continue
		}
		packs = append(packs, dirPacks...)
		found = append(found, dir)
	}
	return packs, found
}

type mqlPrologPackagesInternal struct {
	mutex   sync.Mutex
	fetched bool
}

func (r *mqlPrologPackages) gatherData() error {
	if r.fetched {
		return nil
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.fetched {
		return nil
	}

	conn := r.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	var packs []packpl.PrologPack
	var packDirs []string
	if r.Path.Data == "" {
		windows := conn.Asset() != nil && conn.Asset().Platform != nil && conn.Asset().Platform.IsFamily("windows")
		packs, packDirs = scanPrologPackDirs(afs, prologPackDirs(r.userHomes(), windows))
	} else {
		var err error
		packs, err = packpl.ScanPackDir(afs, r.Path.Data)
		if err != nil {
			return err
		}
		if len(packs) > 0 {
			packDirs = []string{r.Path.Data}
		}
	}
	pkgs := packpl.ToPackages(packs)
	slices.SortFunc(pkgs, languages.SortFn)

	allResources, err := newPrologPackageList(r.MqlRuntime, pkgs)
	if err != nil {
		return err
	}
	r.List = plugin.TValue[[]any]{Data: allResources, State: plugin.StateIsSet}

	mqlFiles := []any{}
	for _, dir := range packDirs {
		lf, err := CreateResource(r.MqlRuntime, "pkgFileInfo", map[string]*llx.RawData{
			"path": llx.StringData(dir),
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

// userHomes returns the home of every user on the target. The system packs
// do not depend on the users, so a target whose users cannot be listed still
// reports those.
func (r *mqlPrologPackages) userHomes() []string {
	users, err := targetUserHomes(r.MqlRuntime)
	if err != nil {
		log.Debug().Err(err).Msg("mql[prolog]> could not list user homes, reading the system pack directories only")
		return nil
	}
	homes := make([]string, 0, len(users))
	for _, u := range users {
		homes = append(homes, u.home)
	}
	return homes
}

func (r *mqlPrologPackages) list() ([]any, error) {
	return nil, r.gatherData()
}

func (r *mqlPrologPackages) files() ([]any, error) {
	return nil, r.gatherData()
}

func newPrologPackageList(runtime *plugin.Runtime, packages []*languages.Package) ([]any, error) {
	resources := []any{}
	for i := range packages {
		pkg, err := newPrologPackage(runtime, packages[i])
		if err != nil {
			return nil, err
		}
		resources = append(resources, pkg)
	}
	return resources, nil
}

func newPrologPackage(runtime *plugin.Runtime, pkg *languages.Package) (*mqlPrologPackage, error) {
	mqlFiles := []any{}
	for i := range pkg.EvidenceList {
		lf, err := CreateResource(runtime, "pkgFileInfo", map[string]*llx.RawData{
			"path": llx.StringData(pkg.EvidenceList[i].Value),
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

	mqlPkg, err := CreateResource(runtime, "prolog.package", map[string]*llx.RawData{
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
	return mqlPkg.(*mqlPrologPackage), nil
}

func (k *mqlPrologPackage) id() (string, error) {
	return k.Id.Data, nil
}

func (r *mqlPrologPackage) name() (string, error)    { return "", r.populateData() }
func (r *mqlPrologPackage) version() (string, error) { return "", r.populateData() }
func (r *mqlPrologPackage) purl() (string, error)    { return "", r.populateData() }
func (r *mqlPrologPackage) scope() (string, error)   { return "", r.populateData() }
func (r *mqlPrologPackage) direct() (bool, error)    { return false, r.populateData() }
func (r *mqlPrologPackage) files() ([]any, error)    { return nil, r.populateData() }
func (r *mqlPrologPackage) populateData() error {
	return errors.New("prolog.package can only be created via prolog.packages")
}
