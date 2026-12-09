// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/registry/regf"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// unloadedProfilesScript lists the profiles whose hive is not loaded under
// HKEY_USERS, with their profile directory. installedAppsScript reads every
// loaded hive.
const unloadedProfilesScript = `
$skip = @{ 'S-1-5-18' = $true; 'S-1-5-19' = $true; 'S-1-5-20' = $true }
@(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
    $sid = $_.PSChildName
    if ($skip.ContainsKey($sid) -or $sid -notmatch '^S-1-\d+(-\d+)+$') { return }
    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") { return }
    $path = [string]$_.GetValue('ProfileImagePath')
    if ($path) { [pscustomobject]@{ Sid = $sid; Path = $path } }
}) | ConvertTo-Json -Compress
`

// maxRemoteUserHiveBytes bounds the NTUSER.DAT (and each transaction log)
// copied from a remote host. A larger hive is skipped.
const maxRemoteUserHiveBytes = 128 << 20

// getUnloadedProfileInstalledApps reads the Uninstall keys of every profile
// whose hive is not loaded on the remote host, by copying its NTUSER.DAT
// through the connection's file system and parsing it here. Nothing on the
// host is loaded or changed. A profile already reported from its live hive in
// pkgs is skipped, and so is a profile whose hive cannot be read.
func (w *WinPkgManager) getUnloadedProfileInstalledApps(pkgs []Package) []Package {
	fs := w.conn.FileSystem()
	if fs == nil {
		return nil
	}
	cmd, err := w.conn.RunCommand(powershell.Encode(unloadedProfilesScript))
	if err != nil {
		log.Debug().Err(err).Msg("could not list Windows profiles whose hive is not loaded")
		return nil
	}
	if cmd.ExitStatus != 0 {
		log.Debug().Int("exit_status", cmd.ExitStatus).Msg("could not list Windows profiles whose hive is not loaded")
		return nil
	}
	data, err := io.ReadAll(cmd.Stdout)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	type profileEntry struct {
		Sid  string `json:"Sid"`
		Path string `json:"Path"`
	}
	profiles, err := powershell.UnmarshalList[profileEntry](data)
	if err != nil {
		log.Debug().Err(err).Msg("could not parse Windows profiles whose hive is not loaded")
		return nil
	}

	live := map[string]struct{}{}
	for _, p := range pkgs {
		if p.InstallUser != "" {
			live[p.InstallUser] = struct{}{}
		}
	}

	var out []Package
	for _, p := range profiles {
		if !isValidSID(p.Sid) || isWellKnownSystemSID(p.Sid) || p.Path == "" {
			continue
		}
		if _, ok := live[p.Sid]; ok {
			continue
		}
		profilePkgs, err := w.getProfileInstalledApps(windowsProfile{SID: p.Sid, Path: p.Path}, noLiveHives{},
			func() userHiveHandler { return &remoteUserHive{fs: fs} })
		if err != nil {
			log.Debug().Err(err).Str("sid", p.Sid).Msg("could not read installed apps from user profile")
			continue
		}
		out = append(out, profilePkgs...)
	}
	return out
}

// noLiveHives is the nativeRegistryReader of a profile known not to be
// loaded, so getProfileInstalledApps reads it through its userHiveHandler.
type noLiveHives struct{}

var errNoLiveHive = errors.New("user hive is not loaded")

func (noLiveHives) Children(string) ([]registry.RegistryKeyChild, error) { return nil, errNoLiveHive }
func (noLiveHives) Items(string) ([]registry.RegistryKeyItem, error)     { return nil, errNoLiveHive }
func (noLiveHives) IsUserHiveLoaded(string) bool                         { return false }

// remoteUserHive is a userHiveHandler that copies a hive file from the
// connection's file system and parses it with the registry package, the way
// an offline disk's hives are read.
type remoteUserHive struct {
	fs   afero.Fs
	sid  string
	hive *registry.HiveReader
}

func (r *remoteUserHive) LoadUserHive(sid, filepath string) error {
	data, err := readRemoteHiveFile(r.fs, filepath)
	if err != nil {
		return err
	}
	var logs []regf.Log
	for _, ext := range []string{".LOG1", ".LOG2"} {
		if fi, err := r.fs.Stat(filepath + ext); err != nil || fi.Size() == 0 {
			continue
		}
		if l, err := readRemoteHiveFile(r.fs, filepath+ext); err == nil {
			logs = append(logs, regf.Log{Name: filepath + ext, R: bytes.NewReader(l), Size: int64(len(l))})
		}
	}
	hive, err := registry.OpenHiveReader(bytes.NewReader(data), int64(len(data)), logs...)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath, err)
	}
	r.sid = sid
	r.hive = hive
	return nil
}

func (r *remoteUserHive) GetUserHiveKeyChildren(sid, path string) ([]registry.RegistryKeyChild, error) {
	if r.hive == nil || sid != r.sid {
		return nil, errNoLiveHive
	}
	names, err := r.hive.Children(path)
	if err != nil {
		return nil, err
	}
	children := make([]registry.RegistryKeyChild, len(names))
	for i, n := range names {
		children[i] = registry.RegistryKeyChild{Name: n, Path: `HKEY_USERS\` + sid + `\` + path}
	}
	return children, nil
}

func (r *remoteUserHive) GetUserHiveKeyItems(sid, path string) ([]registry.RegistryKeyItem, error) {
	if r.hive == nil || sid != r.sid {
		return nil, errNoLiveHive
	}
	return r.hive.Items(path)
}

func (r *remoteUserHive) UnloadSubkeys() error {
	r.hive = nil
	return nil
}

// readRemoteHiveFile copies a whole hive file into memory. Parsing reads many
// small ranges, which over a remote file system would be one round trip each.
func readRemoteHiveFile(fs afero.Fs, path string) ([]byte, error) {
	f, err := fs.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRemoteUserHiveBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRemoteUserHiveBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxRemoteUserHiveBytes)
	}
	return data, nil
}
