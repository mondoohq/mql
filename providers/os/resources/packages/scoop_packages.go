// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/purl"
)

// ScoopPkgFormat is the format of apps installed by Scoop. Scoop extracts an
// app into a directory of its own and writes neither an Uninstall entry nor an
// AppX registration, so the Windows package reader does not see it.
const ScoopPkgFormat = "scoop"

// A user's Scoop lives in %USERPROFILE%\scoop, the global one in
// %ProgramData%\scoop. Each app has one directory per installed version under
// apps\<app>\, and "current" is a junction to the active one. The version
// directory holds the manifest the app was installed from and Scoop's install
// record: scoop-manifest.json and scoop-install.json since Scoop 0.6.0,
// manifest.json and install.json before.
const (
	scoopGlobalRoot = `C:\ProgramData\scoop`
	scoopUsersDir   = `C:\Users`
	scoopCurrentDir = "current"

	scoopMaxApps      = 4096
	scoopMaxJSONBytes = 1 << 20
)

var (
	scoopManifestFiles = []string{"scoop-manifest.json", "manifest.json"}
	scoopInstallFiles  = []string{"scoop-install.json", "install.json"}
)

// ScoopPkgManager lists the apps Scoop installed, globally and in every
// profile under C:\Users.
type ScoopPkgManager struct {
	conn     shared.Connection
	platform *inventory.Platform
}

func (s *ScoopPkgManager) Name() string {
	return "Scoop Package Manager"
}

func (s *ScoopPkgManager) Format() string {
	return ScoopPkgFormat
}

// List returns the installed Scoop apps. Nothing here fails the package list:
// an app whose records cannot be read is left out.
func (s *ScoopPkgManager) List() ([]Package, error) {
	if !s.conn.Capabilities().Has(shared.Capability_File) {
		return []Package{}, nil
	}
	toFsPath := nativeWindowsPath
	if t := s.conn.Type(); t == shared.Type_FileSystem || t == shared.Type_Device {
		toFsPath = mountedSystemDrivePath
	}
	fs := s.conn.FileSystem()
	return scoopPackages(fs, toFsPath, s.roots(fs, toFsPath), s.platform), nil
}

// roots finds the Scoop installs. Over WinRM every file operation is a
// command on the target, so one PowerShell run finds them. Elsewhere the
// directories are read directly, and the ProfileList only when a profile has
// a Scoop: from the mounted volume's hive, the native registry, or PowerShell.
func (s *ScoopPkgManager) roots(fs afero.Fs, toFsPath func(string) (string, bool)) []scoopRoot {
	t := s.conn.Type()
	canRun := s.conn.Capabilities().Has(shared.Capability_RunCommand)
	switch {
	case t == shared.Type_FileSystem || t == shared.Type_Device:
		return scoopRoots(fs, toFsPath, func() map[string]string { return profileSIDs(s.offlineProfiles()) })
	case shared.WindowsNative(s.conn):
		return scoopRoots(fs, toFsPath, func() map[string]string {
			return profileSIDs(listWindowsProfiles(defaultNativeRegistryReader{}))
		})
	case t == shared.Type_Winrm && canRun:
		roots, err := s.remoteRoots()
		if err == nil {
			return roots
		}
		log.Debug().Err(err).Msg("mql[packages]> could not find Scoop installs with PowerShell, reading the file system")
	case canRun:
		return scoopRoots(fs, toFsPath, func() map[string]string {
			roots, err := s.remoteRoots()
			if err != nil {
				log.Debug().Err(err).Msg("mql[packages]> could not read the profile SIDs of the target")
			}
			return rootSIDs(roots)
		})
	}
	return scoopRoots(fs, toFsPath, func() map[string]string { return nil })
}

// rootSIDs maps the profile directory of each user's Scoop, lower-cased, to
// its SID.
func rootSIDs(roots []scoopRoot) map[string]string {
	out := map[string]string{}
	for _, r := range roots {
		if r.scope == installScopeUser && r.user != "" {
			out[strings.ToLower(strings.TrimSuffix(r.dir, `\scoop`))] = r.user
		}
	}
	return out
}

func (s *ScoopPkgManager) Available() (map[string]PackageUpdate, error) {
	return map[string]PackageUpdate{}, nil
}

func (s *ScoopPkgManager) Files(name string, version string, arch string) ([]FileRecord, error) {
	return nil, nil
}

// UpdatesUnknown: Scoop's install records say nothing about newer versions.
func (s *ScoopPkgManager) UpdatesUnknown() bool { return true }

// scoopRoot is one Scoop install, as a Windows path, with the scope its apps
// are installed in.
type scoopRoot struct {
	dir   string
	scope string
	user  string
}

// scoopRoots finds the global Scoop and each profile's. sids maps a profile
// directory, lower-cased, to the profile's SID; it is only called when a
// profile has a Scoop, because it costs a registry read.
func scoopRoots(fs afero.Fs, toFsPath func(string) (string, bool), sids func() map[string]string) []scoopRoot {
	hasApps := func(root string) bool {
		fp, ok := toFsPath(root + `\apps`)
		if !ok {
			return false
		}
		fi, err := fs.Stat(fp)
		return err == nil && fi.IsDir()
	}

	var roots []scoopRoot
	if hasApps(scoopGlobalRoot) {
		roots = append(roots, scoopRoot{dir: scoopGlobalRoot, scope: installScopeMachine})
	}
	var profiles []string
	for _, name := range listFsDirs(fs, toFsPath, scoopUsersDir) {
		profile := scoopUsersDir + `\` + name
		if hasApps(profile + `\scoop`) {
			profiles = append(profiles, profile)
		}
	}
	if len(profiles) == 0 {
		return roots
	}
	bySID := sids()
	for _, profile := range profiles {
		sid := bySID[strings.ToLower(profile)]
		if sid == "" {
			log.Debug().Str("profile", profile).Msg("mql[packages]> no SID for the profile of a Scoop install")
		}
		roots = append(roots, scoopRoot{dir: profile + `\scoop`, scope: installScopeUser, user: sid})
	}
	return roots
}

// listFsDirs returns the names of the directories in dir, a Windows path.
func listFsDirs(fs afero.Fs, toFsPath func(string) (string, bool), dir string) []string {
	fp, ok := toFsPath(dir)
	if !ok {
		return nil
	}
	infos, err := afero.ReadDir(fs, fp)
	if err != nil {
		return nil
	}
	var names []string
	for _, fi := range infos {
		if fi.IsDir() {
			names = append(names, fi.Name())
		}
	}
	return names
}

func scoopPackages(fs afero.Fs, toFsPath func(string) (string, bool), roots []scoopRoot, platform *inventory.Platform) []Package {
	pkgs := []Package{}
	for _, root := range roots {
		apps := listFsDirs(fs, toFsPath, root.dir+`\apps`)
		for i, app := range apps {
			if i >= scoopMaxApps {
				log.Debug().Str("path", root.dir).Msg("mql[packages]> too many Scoop apps, ignoring the rest")
				break
			}
			if pkg, ok := readScoopApp(fs, toFsPath, root, app, platform); ok {
				pkgs = append(pkgs, pkg)
			}
		}
	}
	return pkgs
}

type scoopManifest struct {
	Version     string          `json:"version"`
	Description string          `json:"description"`
	License     json.RawMessage `json:"license"`
}

type scoopInstallInfo struct {
	Bucket       string `json:"bucket"`
	Architecture string `json:"architecture"`
	Hold         bool   `json:"hold"`
}

// readScoopApp reads one app the way `scoop list` does: the version from the
// manifest behind the "current" junction, else the version directory whose
// install record was written last; then that directory's install record and
// manifest. An app without an install record is a failed install and is left
// out, like one whose manifest does not parse.
func readScoopApp(fs afero.Fs, toFsPath func(string) (string, bool), root scoopRoot, app string, platform *inventory.Platform) (Package, bool) {
	appDir := root.dir + `\apps\` + app

	var version string
	var m scoopManifest
	if readScoopJSON(fs, toFsPath, appDir+`\`+scoopCurrentDir, scoopManifestFiles, &m) {
		version = m.Version
	}
	// A nightly manifest says "nightly"; the directory has the date. Scoop
	// reads it from the junction's target, which a mounted volume may not
	// resolve, so take the directory the same way as without a junction.
	if version == "" || version == "nightly" || !scoopVersionDirName(version) {
		version = latestScoopVersionDir(fs, toFsPath, appDir)
	}
	if version == "" {
		log.Debug().Str("app", appDir).Msg("mql[packages]> Scoop app has no installed version")
		return Package{}, false
	}

	versionDir := appDir + `\` + version
	var info scoopInstallInfo
	if !readScoopJSON(fs, toFsPath, versionDir, scoopInstallFiles, &info) {
		log.Debug().Str("app", versionDir).Msg("mql[packages]> Scoop app has no readable install record")
		return Package{}, false
	}
	m = scoopManifest{}
	if !readScoopJSON(fs, toFsPath, versionDir, scoopManifestFiles, &m) {
		log.Debug().Str("app", versionDir).Msg("mql[packages]> Scoop app has no readable manifest")
		return Package{}, false
	}

	bucket := sanitizePackageField(info.Bucket)
	arch := scoopArch(info.Architecture, platform)
	pkg := Package{
		Name:           app,
		Version:        version,
		Arch:           arch,
		Format:         ScoopPkgFormat,
		Description:    sanitizePackageField(m.Description),
		License:        scoopLicense(m.License),
		Pinned:         info.Hold,
		PUrl:           newScoopPurl(bucket, app, version, arch),
		InstallScope:   root.scope,
		InstallUser:    root.user,
		Files:          []FileRecord{{Path: versionDir}},
		FilesAvailable: PkgFilesIncluded,
		source:         &Source{OSProvided: osProvided(false), Channel: ChannelScoop, Name: bucket},
	}
	if fp, ok := scoopRecordPath(fs, toFsPath, versionDir, scoopInstallFiles); ok {
		if fi, err := fs.Stat(fp); err == nil {
			pkg.InstallDate = fi.ModTime().UTC()
		}
	}
	return pkg, true
}

// scoopVersionDirName rejects a manifest version that cannot be a directory
// name below the app, so it never walks out of the app's directory.
func scoopVersionDirName(v string) bool {
	return v != "." && v != ".." && !strings.ContainsAny(v, `\/:`)
}

// latestScoopVersionDir returns the version directory whose install record was
// written last, as Scoop's Get-InstalledVersion orders them. "current" and the
// "_<version>.old" directories a failed update leaves are not versions.
func latestScoopVersionDir(fs afero.Fs, toFsPath func(string) (string, bool), appDir string) string {
	best := ""
	var bestTime int64
	for _, name := range listFsDirs(fs, toFsPath, appDir) {
		if strings.EqualFold(name, scoopCurrentDir) || (strings.HasPrefix(name, "_") && strings.Contains(name, ".old")) {
			continue
		}
		fp, ok := scoopRecordPath(fs, toFsPath, appDir+`\`+name, scoopInstallFiles)
		if !ok {
			continue
		}
		fi, err := fs.Stat(fp)
		if err != nil {
			continue
		}
		if t := fi.ModTime().UnixNano(); best == "" || t > bestTime {
			best, bestTime = name, t
		}
	}
	return best
}

// scoopRecordPath returns the path on fs of the first of names that exists in
// dir.
func scoopRecordPath(fs afero.Fs, toFsPath func(string) (string, bool), dir string, names []string) (string, bool) {
	for _, n := range names {
		fp, ok := toFsPath(dir + `\` + n)
		if !ok {
			continue
		}
		if fi, err := fs.Stat(fp); err == nil && !fi.IsDir() {
			return fp, true
		}
	}
	return "", false
}

// readScoopJSON decodes the first of names that exists in dir into v. Scoop
// reads only the first one too, so a broken scoop-install.json is not made up
// for by an older install.json.
func readScoopJSON(fs afero.Fs, toFsPath func(string) (string, bool), dir string, names []string, v any) bool {
	fp, ok := scoopRecordPath(fs, toFsPath, dir, names)
	if !ok {
		return false
	}
	fi, err := fs.Stat(fp)
	if err != nil {
		return false
	}
	data, err := readBounded(fs, fp, fi.Size(), scoopMaxJSONBytes)
	if err != nil {
		log.Debug().Err(err).Str("path", fp).Msg("mql[packages]> could not read Scoop record")
		return false
	}
	if err := json.Unmarshal(bytes.TrimPrefix(data, utf8BOM), v); err != nil {
		log.Debug().Err(err).Str("path", fp).Msg("mql[packages]> could not parse Scoop record")
		return false
	}
	return true
}

// scoopLicense returns a manifest's license: a string, or an object with the
// SPDX identifier and a URL.
func scoopLicense(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return sanitizePackageField(s)
	}
	var o struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(raw, &o); err == nil {
		return sanitizePackageField(o.Identifier)
	}
	return ""
}

// scoopArch maps the architecture Scoop installed (32bit, 64bit, arm64) onto
// the spelling Windows packages use: the host's own for its native
// architecture.
func scoopArch(arch string, platform *inventory.Platform) string {
	host := ""
	if platform != nil {
		host = platform.Arch
	}
	switch strings.ToLower(arch) {
	case "32bit":
		return "x86"
	case "64bit":
		if windowsArchFamily(host) == "x64" {
			return host
		}
		return "x64"
	case "arm64":
		if windowsArchFamily(host) == "arm64" {
			return host
		}
		return "arm64"
	}
	return ""
}

// newScoopPurl returns pkg:scoop/<bucket>/<app>@<version>?arch=<arch>. The
// bucket is the namespace: an app name only means one piece of software within
// a bucket.
func newScoopPurl(bucket, app, version, arch string) string {
	var qualifiers packageurl.Qualifiers
	if arch != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: purl.QualifierArch, Value: arch})
	}
	return packageurl.NewPackageURL(string(purl.TypeScoop), bucket, app, version, qualifiers, "").String()
}

// profileSIDs maps each profile directory, lower-cased, to its SID.
func profileSIDs(profiles []windowsProfile) map[string]string {
	out := make(map[string]string, len(profiles))
	for _, p := range profiles {
		out[strings.ToLower(strings.TrimRight(p.Path, `\`))] = p.SID
	}
	return out
}

// offlineProfiles reads the ProfileList of a mounted volume's SOFTWARE hive.
func (s *ScoopPkgManager) offlineProfiles() []windowsProfile {
	fi, err := s.conn.FileInfo(registry.SoftwareRegPath)
	if err != nil {
		log.Debug().Err(err).Msg("mql[packages]> could not find the SOFTWARE hive")
		return nil
	}
	rh := registry.NewRegistryHandler()
	defer func() {
		if err := rh.UnloadSubkeys(); err != nil {
			log.Debug().Err(err).Msg("could not unload registry subkeys")
		}
	}()
	if err := rh.LoadSubkey(registry.Software, fi.Path); err != nil {
		log.Debug().Err(err).Msg("mql[packages]> could not load the SOFTWARE hive")
		return nil
	}
	return offlineProfileList(rh)
}

// scoopRootsScript prints the roots scoopRoots finds, with the SID of each
// profile from the ProfileList.
const scoopRootsScript = `
$ErrorActionPreference = 'SilentlyContinue'
$sids = @{}
foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList') {
    $dir = [string]$k.GetValue('ProfileImagePath')
    if ($dir) { $sids[$dir.TrimEnd('\').ToLowerInvariant()] = $k.PSChildName }
}
$roots = @()
if (Test-Path -LiteralPath 'C:\ProgramData\scoop\apps' -PathType Container) {
    $roots += [pscustomobject]@{ Dir = 'C:\ProgramData\scoop'; Global = $true; Sid = '' }
}
foreach ($p in Get-ChildItem -LiteralPath 'C:\Users' -Directory) {
    if (Test-Path -LiteralPath (Join-Path $p.FullName 'scoop\apps') -PathType Container) {
        $roots += [pscustomobject]@{ Dir = $p.FullName + '\scoop'; Global = $false; Sid = [string]$sids[$p.FullName.ToLowerInvariant()] }
    }
}
ConvertTo-Json -Compress -InputObject $roots
`

// remoteRoots finds the Scoop installs with one PowerShell run.
func (s *ScoopPkgManager) remoteRoots() ([]scoopRoot, error) {
	cmd, err := s.conn.RunCommand(powershell.Encode(scoopRootsScript))
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("PowerShell exited with status %d", cmd.ExitStatus)
	}
	return parseScoopRoots(cmd.Stdout)
}

func parseScoopRoots(r io.Reader) ([]scoopRoot, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	rows, err := powershell.UnmarshalList[struct {
		Dir    string
		Global bool
		Sid    string
	}](data)
	if err != nil {
		return nil, err
	}
	roots := []scoopRoot{}
	for _, row := range rows {
		if row.Dir == "" {
			continue
		}
		if row.Global {
			roots = append(roots, scoopRoot{dir: row.Dir, scope: installScopeMachine})
			continue
		}
		sid := row.Sid
		if isWellKnownSystemSID(sid) || !isValidSID(sid) {
			sid = ""
		}
		roots = append(roots, scoopRoot{dir: row.Dir, scope: installScopeUser, user: sid})
	}
	return roots, nil
}
