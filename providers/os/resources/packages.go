// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/runningbinaries"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/multierr"
)

// packageID computes mqlPackage's cache/identity key: format://name/version/arch,
// with "/user/<sid>" appended when installScope is "user". Two users can
// install the identical app version into their own profile; without the SID,
// the id would be the same for both, and the runtime resource cache
// (CreateResource keys on __id) would silently return the FIRST user's
// resource for the SECOND user's declaration. Machine-scope and non-Windows
// ids are unaffected, since the suffix is only appended for installScope ==
// "user".
//
// macOS application bundles also carry their bundle path, with "/path" and the
// path appended. A macOS package is a bundle on disk rather than a record in a
// package database, so two bundles can share a name and version: Siri.app and
// Siri AI.app both report "Siri" 1.0, and a game copied to the Desktop repeats
// the one in ~/Applications. Keyed on name and version alone, the second
// bundle got the first one's cached resource, so it listed as a duplicate row
// pointing at the first bundle's path and its own path was never reported.
//
// Shared by fillPackageArgs (list.go), which precomputes this and passes it
// as args["__id"] because it has the SID as a plain string; by the time this
// package's mqlPackage.id() method below could see it, that SID is reachable
// only through the lazy installUser() accessor and its private
// installUserSid backing field (see mqlPackageInternal), which is not
// populated until AFTER CreateResource returns -- too late to influence the
// id CreateResource caches under.
func packageID(format, name, version, arch, installScope, installUser string, files []packages.FileRecord) string {
	id := format + "://" + name + "/" + version + "/" + arch
	if installScope == "user" {
		id += "/user/" + installUser
	}
	if path := macosBundlePath(format, files); path != "" {
		id += "/path" + path
	}
	return id
}

// macosBundlePath returns the bundle path of a macOS application package: its
// one file record is the bundle itself. Empty for every other format, and for
// a macOS package that came without its file record.
func macosBundlePath(format string, files []packages.FileRecord) string {
	if format != packages.MacosPkgFormat || len(files) != 1 {
		return ""
	}
	return files[0].Path
}

// A system package cannot be installed twice but there are edge cases:
// - the same package name could be installed for multiple archs
// - linux-kernel package get extra treatment and can co-exist in multiple versions
// We use identifiers similar to grafeas artifact identifier for packages
// - deb://name/version/arch
// - rpm://name/version/arch
//
// Only reached when a caller creates a "package" resource without going
// through list()/fillPackageArgs (which always precomputes args["__id"] via
// packageID above and so skips this method entirely -- see createPackage's
// generated `if res.__id == ""` guard). Kept correct anyway for such callers
// (e.g. tool_package.go), though none of them produce a user-scope package
// today.
func (x *mqlPackage) id() (string, error) {
	return packageID(x.Format.Data, x.Name.Data, x.Version.Data, x.Arch.Data, x.InstallScope.Data, x.installUserSid, x.filesOnDisks), nil
}

type mqlPackageInternal struct {
	filesState   packages.PkgFilesAvailable
	filesOnDisks []packages.FileRecord

	// installUserSid is the raw SID installUser() resolves against the users
	// collection. Kept off the .lr schema deliberately (see os.lr:
	// installUser() user) -- a SID identifies the `user` resource, so it gets
	// a typed accessor rather than a raw string field; this is that
	// accessor's backing value, populated by list() from
	// packages.Package.InstallUser (which stays the source of truth for the
	// raw SID, see packages/packages.go). For a macOS application it holds
	// the account name instead, see installUser().
	installUserSid string

	// macosApp backs the macos() accessor. Nil for every package that is not
	// a macOS application bundle.
	macosApp *packages.MacOSApp

	// windowsIdentity backs the windows() accessor. Nil for every package that
	// is not a Windows application with a known install identity.
	windowsIdentity *packages.WindowsInstallIdentity

	// updates backs available() and outdated(): the pending updates of the
	// package manager that listed this package, shared by all its packages.
	// Nil for a package that list() did not build.
	updates *pkgUpdates

	// sources backs osProvided() and source(): where the packages of the
	// manager that listed this package came from, resolved once for all of
	// them. sourceIdx is this package's position in that manager's list. Nil
	// for a package that list() did not build.
	sources   *pkgSources
	sourceIdx int

	// pm is the package manager that listed this package, which files() asks
	// for the package's files. Nil for a package that list() did not build.
	pm packages.OperatingSystemPkgManager
}

// initPackageMacos keeps `package.macos` from resolving on its own. The
// details belong to one package, so the dotted form has nothing to delegate
// to; without this it would report null for every field, which reads like an
// application that is neither signed nor from the App Store.
func initPackageMacos(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	return nil, nil, errors.New("package.macos belongs to a package and cannot be queried on its own, read the macos field of a package instead")
}

// macos returns the macOS application details of a macOS application bundle,
// and null for every other package.
func (x *mqlPackage) macos() (*mqlPackageMacos, error) {
	app := x.macosApp
	if app == nil {
		x.Macos.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(x.MqlRuntime, ResourcePackageMacos, map[string]*llx.RawData{
		"__id":     llx.StringData(x.__id + "/macos"),
		"bundleId": llx.StringData(app.BundleID),
		"signer":   llx.StringData(app.Signer),
		"teamId":   llx.StringData(app.TeamID),
		"appStore": llx.BoolData(app.AppStore),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPackageMacos), nil
}

// initPackageWindows keeps `package.windows` from resolving on its own, for
// the same reason as initPackageMacos.
func initPackageWindows(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	return nil, nil, errors.New("package.windows belongs to a package and cannot be queried on its own, read the windows field of a package instead")
}

// windows returns the install identity of a Windows application, and null for
// every other package.
func (x *mqlPackage) windows() (*mqlPackageWindows, error) {
	id := x.windowsIdentity
	if id == nil {
		x.Windows.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(x.MqlRuntime, ResourcePackageWindows, map[string]*llx.RawData{
		"__id":              llx.StringData(x.__id + "/windows"),
		"productCode":       llx.StringData(id.ProductCode),
		"upgradeCode":       llx.StringData(id.UpgradeCode),
		"bundleUpgradeCode": llx.StringData(id.BundleUpgradeCode),
		"appId":             llx.StringData(id.AppID),
		"installer":         llx.StringData(id.Installer),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPackageWindows), nil
}

// processes returns the running processes started from the package's
// executables: those of every runningBinaries entry this package owns. The
// owners of all binaries are resolved at once, so asking every package costs
// one package-manager query.
//
// A process still running a file that was since deleted or replaced at its
// path is left out: the installed package owns the file that is there now,
// not the one the process runs.
//
// A binary has one owner, found by package name. Where two packages of one
// name are installed for different architectures, the processes go to the
// one the package inventory prefers for that name, the native one.
func (x *mqlPackage) processes() ([]any, error) {
	rb, err := sharedRunningBinaries(x.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := rb.GetList()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, b := range list.Data {
		bin, ok := b.(*mqlBinary)
		if !ok {
			continue
		}
		owner := bin.GetPackage()
		if owner.Error != nil {
			return nil, owner.Error
		}
		if owner.Data == nil || owner.Data.MqlID() != x.MqlID() {
			continue
		}
		procs := bin.GetProcesses()
		if procs.Error != nil {
			return nil, procs.Error
		}
		for _, p := range procs.Data {
			proc, ok := p.(*mqlProcess)
			if !ok {
				continue
			}
			state, err := rb.processState(proc.Pid.Data)
			if err != nil {
				return nil, err
			}
			if state == runningbinaries.StateReplaced {
				continue
			}
			res = append(res, p)
		}
	}
	return res, nil
}

// installUser resolves the SID that reported this package (installScope ==
// "user") to a local user account, or on macOS the account name whose home
// directory holds the application bundle. Matched on SID only -- the same
// precedent as windows.logonSession.user (windows_logonsession.go): an
// account name is not unique across a machine and the domains it trusts.
// Null when installUserSid is empty (machine-scope, or a backend with no
// per-user concept) or when no current user matches it (a deleted profile).
//
// Resolution goes through the cached users collection rather than a lookup
// per package, since `user` declares no init and a per-package lookup would
// turn one enumeration into one per package.
func (x *mqlPackage) installUser() (*mqlUser, error) {
	sid := x.installUserSid
	if sid == "" {
		x.InstallUser.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	obj, err := CreateResource(x.MqlRuntime, "users", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	users := obj.(*mqlUsers)

	list := users.GetList()
	if list.Error != nil {
		return nil, list.Error
	}

	// A macOS bundle is attributed to the home directory it is in, so its
	// backing value is an account name rather than a SID; macOS accounts
	// carry no SID to match on.
	byName := x.Format.Data == packages.MacosPkgFormat
	for _, entry := range list.Data {
		usr, ok := entry.(*mqlUser)
		if !ok {
			continue
		}
		if byName && usr.Name.Data == sid {
			return usr, nil
		}
		if !byName && usr.Sid.Data == sid {
			return usr, nil
		}
	}

	// No current user has this SID -- most commonly a deleted profile. The
	// state has to be set explicitly, or the runtime does not know the field
	// resolved and may re-fetch it.
	x.InstallUser.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// TODO: this is not accurate enough, we need to tie it to the package
func (x *mqlPkgFileInfo) id() (string, error) {
	return x.Path.Data, nil
}

func initPackage(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// we only look up the package, if we have been supplied by its name and nothing else
	raw, ok := args["name"]
	if !ok || len(args) != 1 {
		return args, nil, nil
	}
	name := raw.Value.(string)

	pkgs, err := CreateResource(runtime, "packages", nil)
	if err != nil {
		return nil, nil, multierr.Wrap(err, "cannot get list of packages")
	}
	packages := pkgs.(*mqlPackages)

	if err = packages.refreshCache(nil); err != nil {
		return nil, nil, err
	}

	if res, ok := packages.packagesByName[name]; ok {
		return nil, res, nil
	}

	res := &mqlPackage{}
	res.MqlRuntime = runtime
	res.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	res.Installed = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Outdated = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	// A package that is not installed is not held at a version either. Like
	// installed and outdated above, this is a concrete false rather than null:
	// there is nothing unknown about it.
	res.Pinned = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Version.State = plugin.StateIsSet | plugin.StateIsNull
	res.Epoch.State = plugin.StateIsSet | plugin.StateIsNull
	res.Available.State = plugin.StateIsSet | plugin.StateIsNull
	res.Description.State = plugin.StateIsSet | plugin.StateIsNull
	res.Purl.State = plugin.StateIsSet | plugin.StateIsNull
	res.Cpes.State = plugin.StateIsSet | plugin.StateIsNull
	res.Arch.State = plugin.StateIsSet | plugin.StateIsNull
	res.Format.State = plugin.StateIsSet | plugin.StateIsNull
	res.Origin.State = plugin.StateIsSet | plugin.StateIsNull
	res.Status.State = plugin.StateIsSet | plugin.StateIsNull
	res.Files.State = plugin.StateIsSet | plugin.StateIsNull
	res.License.State = plugin.StateIsSet | plugin.StateIsNull
	res.InstallDate.State = plugin.StateIsSet | plugin.StateIsNull
	res.Macos.State = plugin.StateIsSet | plugin.StateIsNull
	res.Windows.State = plugin.StateIsSet | plugin.StateIsNull
	// Nothing came from anywhere when nothing is installed.
	res.OsProvided.State = plugin.StateIsSet | plugin.StateIsNull
	res.Source.State = plugin.StateIsSet | plugin.StateIsNull
	res.__id, _ = res.id()
	return nil, res, nil
}

func (p *mqlPackage) status() (string, error) {
	return "", nil
}

// available asks the package manager that listed the package for a newer
// version, "" when it offers none.
func (p *mqlPackage) available() (string, error) {
	if p.updates == nil {
		return "", nil
	}
	if p.updates.unknown() {
		p.Available.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return p.updates.lookup(p.Name.Data, p.Arch.Data)
}

func (p *mqlPackage) outdated() (bool, error) {
	available := p.GetAvailable()
	if available.Error != nil {
		return false, available.Error
	}
	// no newer version is known either way, so neither is whether there is one
	if available.State&plugin.StateIsNull != 0 {
		p.Outdated.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return available.Data != "", nil
}

func (p *mqlPackage) origin() (string, error) {
	return "", nil
}

// initPackageSource keeps `package.source` from resolving on its own, for the
// same reason as initPackageMacos: it describes one package.
func initPackageSource(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	return nil, nil, errors.New("package.source belongs to a package and cannot be queried on its own, read the source field of a package instead")
}

// resolvedSource is where this package came from, or nil for a package that
// list() did not build.
func (p *mqlPackage) resolvedSource() *packages.Source {
	if p.sources == nil {
		return nil
	}
	return p.sources.lookup(p.sourceIdx)
}

// osProvided reports whether the operating system vendor provides this
// package. Null when nothing on the system answers (see os.lr).
func (p *mqlPackage) osProvided() (bool, error) {
	src := p.resolvedSource()
	if src == nil || src.OSProvided == nil {
		p.OsProvided.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *src.OSProvided, nil
}

// source returns where this package came from. A package list() did not build
// has no source to report.
func (p *mqlPackage) source() (*mqlPackageSource, error) {
	src := p.resolvedSource()
	if src == nil {
		p.Source.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if src.Err != nil {
		return nil, src.Err
	}
	res, err := CreateResource(p.MqlRuntime, ResourcePackageSource, map[string]*llx.RawData{
		"__id":    llx.StringData(p.__id + "/source"),
		"channel": llx.StringData(src.Channel),
		"name":    llx.StringData(src.Name),
		"url":     llx.StringData(src.URL),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPackageSource), nil
}

// license is the lazy fallback for package managers that don't surface
// license inline. Used today for dpkg, which keeps license metadata in
// the per-package copyright file rather than in /var/lib/dpkg/status.
// Other managers populate License eagerly during list() and never reach
// this method (see plugin.GetOrCompute wrapper in the generated code).
func (p *mqlPackage) license() (string, error) {
	if p.Format.Data != packages.DpkgPkgFormat || p.Name.Data == "" {
		return "", nil
	}
	conn, ok := p.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return "", nil
	}
	return packages.ParseDpkgCopyrightLicense(conn.FileSystem(), p.Name.Data), nil
}

func (p *mqlPackage) files() ([]any, error) {
	if p.filesState == packages.PkgFilesNotAvailable {
		return nil, nil
	}

	var filesOnDisk []packages.FileRecord

	if p.filesState == packages.PkgFilesIncluded {
		// we already have the data
		filesOnDisk = p.filesOnDisks
	} else {
		// we need to retrieve the data on-demand, from the manager that listed
		// the package: another manager on the same host knows nothing about
		// it, and asking all of them per package is what made this costly
		pms := []packages.OperatingSystemPkgManager{p.pm}
		if p.pm == nil {
			var err error
			pms, err = systemPkgManagers(p.MqlRuntime)
			if len(pms) == 0 || err != nil {
				return nil, errors.New("could not detect suitable package manager for platform")
			}
		}
		filesOnDisk = []packages.FileRecord{}
		for _, pm := range pms {
			filesOD, err := pm.Files(p.Name.Data, p.Version.Data, p.Arch.Data)
			if err != nil {
				return nil, err
			}
			filesOnDisk = append(filesOnDisk, filesOD...)
		}
	}

	var pkgFiles []any
	for _, file := range filesOnDisk {
		pkgFile, err := CreateResource(p.MqlRuntime, "pkgFileInfo", map[string]*llx.RawData{
			"path": llx.StringData(file.Path),
		})
		if err != nil {
			return nil, err
		}
		pkgFiles = append(pkgFiles, pkgFile)
	}
	return pkgFiles, nil
}

// pkgSources holds where one package manager's packages came from. The manager
// is only asked the first time a package reads osProvided or source, and only
// once per scan however many packages ask: answering can mean reading the apt
// indexes, the dnf history or the macOS installer receipts, which a plain
// inventory never needs.
type pkgSources struct {
	pm   packages.OperatingSystemPkgManager
	pkgs []packages.Package

	once    sync.Once
	sources []packages.Source
}

func (s *pkgSources) load() {
	var resolved []packages.Source
	if r, ok := s.pm.(packages.SourceResolver); ok {
		var err error
		resolved, err = r.Sources(s.pkgs)
		if err != nil {
			// A resolver that fails answers nothing it was not sure of; the
			// format still decides what it can (see DefaultSource).
			log.Debug().Err(err).Str("manager", s.pm.Name()).Msg("mql[packages]> could not resolve package sources")
			resolved = nil
		}
		if resolved != nil && len(resolved) != len(s.pkgs) {
			log.Debug().Str("manager", s.pm.Name()).Int("packages", len(s.pkgs)).Int("sources", len(resolved)).Msg("mql[packages]> package source count does not match the package list")
			resolved = nil
		}
	}
	s.sources = make([]packages.Source, len(s.pkgs))
	for i := range s.pkgs {
		if resolved != nil {
			s.sources[i] = resolved[i]
		} else {
			s.sources[i] = packages.DefaultSource(s.pkgs[i])
		}
	}
	// the package list is only needed to resolve; drop it once that is done
	s.pkgs = nil
}

func (s *pkgSources) lookup(i int) *packages.Source {
	s.once.Do(s.load)
	if i < 0 || i >= len(s.sources) {
		return nil
	}
	return &s.sources[i]
}

type mqlPackagesInternal struct {
	lock           sync.Mutex
	packagesByName map[string]*mqlPackage

	// pms are the asset's package managers, resolved once per runtime, see
	// managers.
	pmsOnce sync.Once
	pms     []packages.OperatingSystemPkgManager
	pmsErr  error

	// pyOwners holds the per-manager inputs of the Python ownership index,
	// set by list(). pyOwnership is the merged index, built the first time a
	// python.package reads osOwned or osPackage.
	pyOwners        []*pkgPythonOwners
	pyOwnershipOnce sync.Once
	pyOwnership     *packages.PythonOwnership

	// pyLookupFs is the filesystem the index resolves directory links on,
	// see packages.PythonLookupFs. Set once, the first time it is needed.
	pyLookupFsOnce sync.Once
	pyLookupFs     afero.Fs
}

// pkgPythonOwners is one package manager's Python ownership lookup, kept
// until it is asked. Like pkgSources it is only resolved when a query reads a
// field that needs it, and once per scan.
type pkgPythonOwners struct {
	pm   packages.OperatingSystemPkgManager
	pkgs []packages.Package
}

// pythonOwnership returns the index of Python metadata paths to the operating
// system packages that own them, merged over the asset's package managers and
// built once. Managers without a resolver are not part of it, so a library
// from one of them (Homebrew or nix on Linux) reads as not owned by the system
// package manager when that one has a complete index. A manager that fails
// contributes an unavailable index, which makes the merged answer
// undetermined. When no manager can resolve, the answer is unavailable
// without listing packages or running anything.
func (x *mqlPackages) pythonOwnership() *packages.PythonOwnership {
	x.pyOwnershipOnce.Do(func() {
		pms, err := x.managers()
		hasResolver := false
		for _, pm := range pms {
			if _, ok := pm.(packages.PythonOwnerResolver); ok {
				hasResolver = true
			}
		}
		if err != nil || !hasResolver {
			x.pyOwnership = packages.UnavailablePythonOwnership()
			return
		}
		// the manager inputs are filled in by list()
		_ = x.GetList()
		var parts []*packages.PythonOwnership
		for _, o := range x.pyOwners {
			r, ok := o.pm.(packages.PythonOwnerResolver)
			if !ok {
				continue
			}
			idx, err := r.PythonMetadataOwners(o.pkgs)
			if err != nil {
				log.Debug().Err(err).Str("manager", o.pm.Name()).Msg("mql[packages]> could not resolve python metadata owners")
				idx = nil
			}
			parts = append(parts, idx)
			o.pkgs = nil
		}
		x.pyOwnership = packages.MergePythonOwnerships(parts...)
	})
	return x.pyOwnership
}

// pythonLookupFs returns the filesystem Python metadata paths are resolved on
// before they are looked up in the ownership index, built once.
func (x *mqlPackages) pythonLookupFs() afero.Fs {
	x.pyLookupFsOnce.Do(func() {
		if conn, ok := x.MqlRuntime.Connection.(shared.Connection); ok {
			x.pyLookupFs = packages.PythonLookupFs(conn.FileSystem(), conn)
		}
	})
	return x.pyLookupFs
}

// managers returns the asset's package managers, resolved once per runtime.
//
// Resolving is not free: besides the platform it probes the filesystem for
// nix, flatpak and Oracle homes, and over docker exec or SSH every probe is a
// remote command. It used to run again for every package that read its files.
// Sharing the instances also shares what they cache for all packages: rpm's
// database path and dpkg's file lists.
func (x *mqlPackages) managers() ([]packages.OperatingSystemPkgManager, error) {
	x.pmsOnce.Do(func() {
		conn := x.MqlRuntime.Connection.(shared.Connection)
		x.pms, x.pmsErr = packages.ResolveSystemPkgManagers(conn)
	})
	return x.pms, x.pmsErr
}

// systemPkgManagers returns the package managers of the runtime's asset,
// resolved once per runtime, see mqlPackages.managers.
func systemPkgManagers(runtime *plugin.Runtime) ([]packages.OperatingSystemPkgManager, error) {
	obj, err := CreateResource(runtime, ResourcePackages, nil)
	if err != nil {
		return nil, err
	}
	return obj.(*mqlPackages).managers()
}

// pkgOrigin is what list() knows about where one package came from: the
// manager that listed it, and that manager's update and source lookups,
// which all of its packages share. sourceIdx is the package's position in
// that manager's list.
type pkgOrigin struct {
	pm        packages.OperatingSystemPkgManager
	updates   *pkgUpdates
	sources   *pkgSources
	sourceIdx int
}

// pkgUpdates holds one package manager's pending updates. The manager is only
// asked the first time a package reads available or outdated, and only once
// per scan however many packages ask.
//
// Asking is the expensive part of the inventory. On rpm hosts it is
// `dnf check-update`, which refreshes expired repository metadata first and
// can take a large share of a small host's memory; on deb hosts it is
// `apt-get update`.
// Listing packages for an SBOM or a name lookup never needs it.
type pkgUpdates struct {
	pm packages.OperatingSystemPkgManager

	once sync.Once
	// byNameArch maps "<name>/<arch>" to the available version.
	byNameArch map[string]string
	// noarchByName maps a package name to the version of its noarch update,
	// and byName to the version of its only update when every update of that
	// name has one architecture. Both serve packages that move between an
	// architecture and noarch, see lookup.
	noarchByName map[string]string
	byName       map[string]string
	// err is why the manager could not report all of its updates. The maps
	// hold the ones it did report.
	err error
	// noCommands is set for a connection that cannot run commands, a
	// container image or a disk snapshot, where no manager can be asked.
	noCommands bool
}

func (u *pkgUpdates) load() {
	// No manager can be asked there. Each answered "no newer version" in its
	// own way, which a policy reads as "everything is patched", and apk
	// warned about a check that never ran on every image scan.
	if u.noCommands {
		if plugin.StructuredErrors() {
			u.err = llx.NotApplicable(errors.New("available package updates need a running system, and this connection cannot run commands"))
		}
		return
	}
	available, err := u.pm.Available()
	if err != nil {
		// A manager that has no update check (pacman, macOS, COS) reports no
		// newer version, as it always has.
		if !errors.Is(err, packages.ErrUpdateCheckFailed) {
			log.Debug().Err(err).Str("manager", u.pm.Name()).Msg("mql[packages]> could not retrieve available updates")
			return
		}
		// A check that ran and failed knows nothing about the updates it did
		// not report. v13 reported no newer version for those packages, which
		// a policy reads as "everything is patched".
		if !plugin.StructuredErrors() {
			log.Warn().Err(err).Str("manager", u.pm.Name()).Msg("mql[packages]> could not retrieve available updates, packages report no newer version")
		} else {
			u.err = err
		}
		// zypper prints the updates of the repositories it could read
		// before it fails on another one. Those are real, so they are kept.
		if available == nil {
			return
		}
	}
	u.byNameArch = make(map[string]string, len(available))
	u.noarchByName = map[string]string{}
	u.byName = map[string]string{}
	ambiguous := map[string]bool{}
	for _, a := range available {
		u.byNameArch[a.Name+"/"+a.Arch] = a.Available
		if a.Arch == "noarch" {
			u.noarchByName[a.Name] = a.Available
		}
		if _, ok := u.byName[a.Name]; ok {
			ambiguous[a.Name] = true
		}
		u.byName[a.Name] = a.Available
	}
	for name := range ambiguous {
		delete(u.byName, name)
	}
}

// unknown reports whether the manager can say nothing about newer versions
// (packages.UpdatesUnknown).
func (u *pkgUpdates) unknown() bool {
	m, ok := u.pm.(packages.UpdatesUnknown)
	return ok && m.UpdatesUnknown()
}

// lookup returns the newer version the package manager offers for a package,
// "" when there is none.
//
// An update usually has the installed package's architecture. The exception
// is a package that moves between an architecture and noarch: dnf offers
// g03-archchg.noarch 2.0 as the update of g03-archchg.x86_64 1.0, and the
// reverse move the same way. A multilib pair is not such a case, an i686
// package is never updated by an x86_64 one, so for an arch-specific package
// only a noarch update stands in for a missing same-arch one, and a noarch
// package takes an arch-specific update only when it is the only one. An
// update the manager reports without an architecture matches on the name.
func (u *pkgUpdates) lookup(name, arch string) (string, error) {
	u.once.Do(u.load)
	if v, ok := u.byNameArch[name+"/"+arch]; ok {
		return v, nil
	}
	// apk prints no architecture with an update; it installs one package
	// per name, so the name is the match.
	if v, ok := u.byNameArch[name+"/"]; ok {
		return v, nil
	}
	var v string
	if arch == "noarch" {
		v = u.byName[name]
	} else {
		v = u.noarchByName[name]
	}
	// a failed check that still found this package's update knows it is
	// outdated; it does not know that any other package is not
	if v == "" && u.err != nil {
		return "", u.err
	}
	return v, nil
}

// fillPackageArgs resets args and fills in the resource arguments for one
// package. It clears the map itself rather than expecting a fresh one, so
// list() can reuse a single map for the whole package list: CreateResource
// copies every value out via SetAllData and keeps no reference to it.
//
// The clear is load bearing. license is only set when the backend reported
// one, so a leftover key would hand one package's license to the next.
func fillPackageArgs(args map[string]*llx.RawData, osPkg *packages.Package, cpes []any) {
	clear(args)

	args["name"] = llx.StringData(osPkg.Name)
	args["version"] = llx.StringData(osPkg.Version)
	// available is left unset so available() runs on demand; see pkgUpdates.
	args["arch"] = llx.StringData(osPkg.Arch)
	args["status"] = llx.StringData(osPkg.Status)
	args["pinned"] = llx.BoolData(osPkg.Pinned)
	if osPkg.PinnedErr != nil {
		args["pinned"] = &llx.RawData{Type: types.Bool, Error: osPkg.PinnedErr}
	}
	args["description"] = llx.StringData(osPkg.Description)
	args["format"] = llx.StringData(osPkg.Format)
	args["installed"] = llx.BoolData(true)
	args["origin"] = llx.StringData(osPkg.Origin)
	args["epoch"] = llx.StringData(osPkg.Epoch)
	args["purl"] = llx.StringData(osPkg.PUrl)
	args["cpes"] = llx.ArrayData(cpes, types.Resource("cpe"))
	args["vendor"] = llx.StringData(osPkg.Vendor)
	args["installScope"] = llx.StringData(osPkg.InstallScope)
	// installUser is a lazy user accessor (os.lr), not a settable raw field --
	// there is no args["installUser"] to fill. The raw SID a backend reported
	// (osPkg.InstallUser) is threaded through separately, as __id (below, so
	// two users' identical app version get distinct resources -- see
	// packageID) and as mqlPackageInternal.installUserSid (set by list() on
	// the resource this call builds, since that field cannot be reached via
	// args at all).
	args["__id"] = llx.StringData(packageID(osPkg.Format, osPkg.Name, osPkg.Version, osPkg.Arch, osPkg.InstallScope, osPkg.InstallUser, osPkg.Files))

	// Only eagerly set license when the backend populated it (rpm, apk,
	// pacman). dpkg leaves it empty here so the lazy `license()` method on
	// mqlPackage can fire and read /usr/share/doc/<pkg>/copyright on demand.
	// Setting "" here would short-circuit the GetOrCompute wrapper and the
	// lazy fallback would never run.
	if osPkg.License != "" {
		args["license"] = llx.StringData(osPkg.License)
	}

	// Install date: explicit null via llx.NilData when the backend didn't
	// report one (dpkg / apk / pacman / macOS / rpm gpg-pubkey). The generated
	// dispatcher routes Nil through RawToTValue[time.Time] which yields
	// State=StateIsSet|StateIsNull — MQL surfaces that as a real null. Leaving
	// the key absent would leave the field in an entirely unset state and MQL
	// fails with "no type information." Passing TimeData(zero) would surface
	// the Go zero time (0001-01-01) as if it were a real install date.
	if osPkg.InstallDate.IsZero() {
		args["installDate"] = llx.NilData
	} else {
		args["installDate"] = llx.TimeData(osPkg.InstallDate)
	}
}

func (x *mqlPackages) list() ([]any, error) {
	x.lock.Lock()
	defer x.lock.Unlock()

	conn := x.MqlRuntime.Connection.(shared.Connection)
	pms, err := x.managers()
	if len(pms) == 0 || err != nil {
		return nil, errors.New("could not detect suitable package manager for platform")
	}

	for _, pm := range pms {
		if winPm, ok := pm.(*packages.WinPkgManager); ok {
			injectWindowsHotfixes(x.MqlRuntime, winPm)
		}
	}

	osPkgs := []packages.Package{}
	// origins[i] is where osPkgs[i] came from. Nothing asks its manager for
	// pending updates until a package reads available or outdated, nor for
	// sources until one reads osProvided or source, nor for files until one
	// reads files.
	origins := []pkgOrigin{}
	var pyOwners []*pkgPythonOwners
	for _, pm := range pms {
		// retrieve all system packages
		pkgs, err := pm.List()
		if err != nil {
			return nil, multierr.Wrap(err, "could not retrieve package list for platform")
		}
		osPkgs = append(osPkgs, pkgs...)

		updates := &pkgUpdates{pm: pm, noCommands: !conn.Capabilities().Has(shared.Capability_RunCommand)}
		sources := &pkgSources{pm: pm, pkgs: pkgs}
		pyOwners = append(pyOwners, &pkgPythonOwners{pm: pm, pkgs: pkgs})
		for j := range pkgs {
			origins = append(origins, pkgOrigin{pm: pm, updates: updates, sources: sources, sourceIdx: j})
		}
	}

	// googet registers each package it installs in Add/Remove Programs as well,
	// so the Windows registry reader lists it a second time. Its origins are
	// dropped with it, so every later package keeps its own.
	osPkgs, origins = packages.DropGooGetRegistryDuplicates(osPkgs, origins)

	// A Yocto image can use any package backend -- opkg, rpm or deb -- and each
	// emits its own purl type (pkg:opkg, pkg:rpm, pkg:deb), none of which match
	// the Yocto vulnerability advisories. On a Yocto platform a package IS a
	// Yocto recipe output regardless of the backend that installed it, so it is
	// identified by its pkg:yocto purl. Rewrite every listed package's purl here,
	// once, so all backends are unified. SetYoctoPurl is a no-op on any other
	// platform, so nothing else is affected.
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.Name == "yocto" {
		for i := range osPkgs {
			packages.SetYoctoPurl(asset.Platform, &osPkgs[i])
		}
	}

	// create MQL package os for each package
	pkgs := make([]any, len(osPkgs))

	// CreateResource copies every value out of this map (SetAllData) and keeps
	// no reference to it, so one map serves the whole loop. clear() empties it
	// while keeping the buckets, which matters because a package-heavy host
	// would otherwise build and discard thousands of 15-entry maps.
	pkgArgs := make(map[string]*llx.RawData, 15)

	for i, osPkg := range osPkgs {
		cpes := []any{}
		for _, osPkgCpe := range osPkg.CPEs {
			cpe, err := x.MqlRuntime.CreateSharedResource("cpe", map[string]*llx.RawData{
				"uri": llx.StringData(osPkgCpe),
			})
			if err != nil {
				return nil, err
			}
			cpes = append(cpes, cpe)
		}

		fillPackageArgs(pkgArgs, &osPkg, cpes)

		pkg, err := CreateResource(x.MqlRuntime, "package", pkgArgs)
		if err != nil {
			return nil, err
		}

		s := pkg.(*mqlPackage)
		s.filesState = osPkg.FilesAvailable
		s.filesOnDisks = osPkg.Files
		// installUser() (the lazy user accessor) resolves against this SID.
		// Not reachable via args (see fillPackageArgs), so it is set directly
		// here, same as filesState/filesOnDisks above.
		s.installUserSid = osPkg.InstallUser
		s.macosApp = osPkg.MacOS
		s.windowsIdentity = osPkg.Windows
		s.updates = origins[i].updates
		s.sources = origins[i].sources
		s.sourceIdx = origins[i].sourceIdx
		s.pm = origins[i].pm
		pkgs[i] = s
	}

	x.pyOwners = pyOwners
	return pkgs, x.refreshCache(pkgs)
}

// injectWindowsHotfixes shares Get-HotFix's outcome between packages.list and
// windows.hotfixes through MQL's own per-runtime resource/field cache
// (NewResource's runtime.Resources lookup plus GetHotfixes' plugin.GetOrCompute
// memoization) instead of a bespoke connection-scoped cache: resolving both
// in one scan runs Get-HotFix once instead of twice.
//
// Leaves pm to run its own query (WinPkgManager.List's lenient direct path)
// in either case where there is nothing safe to inject:
//   - GetHotfixes() errored. windows.hotfixes treats a non-zero Get-HotFix
//     exit as an error; packages.list must not inherit that and fail the
//     whole package inventory over a single broken QFE entry.
//   - The raw slice was never populated by THIS runtime (rawHotfixes's
//     second return is false). GetHotfixes()'s field can be answered from a
//     recording without hotfixes() ever running (see createWindows), and an
//     unpopulated slice must not be mistaken for "this host has zero
//     hotfixes".
func injectWindowsHotfixes(runtime *plugin.Runtime, pm *packages.WinPkgManager) {
	obj, err := NewResource(runtime, "windows", nil)
	if err != nil {
		return
	}
	winResource, ok := obj.(*mqlWindows)
	if !ok {
		return
	}

	if hotfixes := winResource.GetHotfixes(); hotfixes.Error != nil {
		return
	}

	raw, ok := winResource.rawHotfixes()
	if !ok {
		return
	}
	pm.SetHotfixes(raw)
}

func (x *mqlPackages) refreshCache(all []any) error {
	if all == nil {
		raw := x.GetList()
		if raw.Error != nil {
			return raw.Error
		}
		all = raw.Data
	}

	x.packagesByName = map[string]*mqlPackage{}

	list := make([]*mqlPackage, len(all))
	for i := range all {
		list[i] = all[i].(*mqlPackage)
	}
	native := dominantArchByFormat(list)

	for _, u := range list {
		existing, ok := x.packagesByName[u.Name.Data]
		if !ok || preferForName(existing, u, native) {
			x.packagesByName[u.Name.Data] = u
		}
	}

	return nil
}

// dominantArchByFormat returns the architecture most packages of each format
// are built for. That is the system's native architecture: foreign-arch
// packages (i386 on amd64, multilib i686 on x86_64) are a small minority.
// Architecture-independent packages ("all", "noarch") are not counted.
func dominantArchByFormat(list []*mqlPackage) map[string]string {
	counts := map[string]map[string]int{}
	for _, p := range list {
		if isArchIndependent(p.Arch.Data) {
			continue
		}
		c, ok := counts[p.Format.Data]
		if !ok {
			c = map[string]int{}
			counts[p.Format.Data] = c
		}
		c[p.Arch.Data]++
	}
	res := make(map[string]string, len(counts))
	for format, c := range counts {
		best, bestN := "", 0
		for arch, n := range c {
			if n > bestN || (n == bestN && arch < best) {
				best, bestN = arch, n
			}
		}
		res[format] = best
	}
	return res
}

func isArchIndependent(arch string) bool {
	return arch == "" || arch == "all" || arch == "noarch"
}

// preferForName decides whether candidate replaces existing as the package
// package("<name>") resolves to when two installed packages share a name.
//
// A package from the system package manager is preferred over a snap or
// flatpak of the same name: the deb snapd over the snapd snap. Within one
// format a native or architecture-independent build is preferred over a
// foreign-architecture one, so the answer does not depend on the order of the
// status file. Anything else keeps the previous behavior, the later entry wins.
func preferForName(existing, candidate *mqlPackage, native map[string]string) bool {
	existingStore := isAppStoreFormat(existing.Format.Data)
	candidateStore := isAppStoreFormat(candidate.Format.Data)
	if existingStore != candidateStore {
		return existingStore
	}
	if existing.Format.Data != candidate.Format.Data {
		return true
	}
	isNative := func(p *mqlPackage) bool {
		return isArchIndependent(p.Arch.Data) || p.Arch.Data == native[p.Format.Data]
	}
	return !isNative(existing) || isNative(candidate)
}

// isAppStoreFormat reports formats installed beside the system package
// manager rather than by it.
func isAppStoreFormat(format string) bool {
	return format == packages.SnapPkgFormat || format == packages.FlatpakPkgFormat
}
