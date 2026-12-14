// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: no Windows host with Scoop was measured. The records follow
// Scoop's own writers at ScoopInstaller/Scoop fdd8f6a (v0.6.0 and later):
// lib/manifest.ps1 save_install_info writes scoop-install.json with the
// architecture and bucket (url only for an app installed from a manifest
// address, null values dropped), save_installed_manifest copies the bucket's
// manifest to scoop-manifest.json. Before 0.6.0 the two were install.json and
// manifest.json.
const (
	scoopAliceSID = "S-1-5-21-1004336348-1177238915-682003330-1001"
	scoopBobSID   = "S-1-5-21-1004336348-1177238915-682003330-1002"

	scoopGitManifest = `{
    "version": "2.47.1",
    "description": "Distributed version control system",
    "homepage": "https://gitforwindows.org",
    "license": "GPL-2.0-only",
    "architecture": {"64bit": {"url": "https://example.invalid/PortableGit-64-bit.7z.exe", "hash": "00"}},
    "bin": ["cmd\\git.exe"]
}`
	scoopGitInstall = `{
    "architecture": "64bit",
    "bucket": "main"
}`
)

func writeScoopFile(t *testing.T, fs afero.Fs, p, data string, at time.Time) {
	t.Helper()
	writeWingetFile(t, fs, p, []byte(data))
	require.NoError(t, fs.Chtimes(p, at, at))
}

// scoopFixtureFS is an offline Windows volume with a global Scoop and the
// Scoop of two profiles.
func scoopFixtureFS(t *testing.T) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	t1 := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

	// Global git, with the junction followed: a mounted volume that resolves
	// it shows the version directory's files under "current" too.
	g := "ProgramData/scoop/apps/git/"
	writeScoopFile(t, fs, g+"2.47.1/scoop-manifest.json", scoopGitManifest, t2)
	writeScoopFile(t, fs, g+"2.47.1/scoop-install.json", scoopGitInstall, t2)
	writeScoopFile(t, fs, g+"current/scoop-manifest.json", scoopGitManifest, t2)
	writeScoopFile(t, fs, g+"current/scoop-install.json", scoopGitInstall, t2)
	// Scoop itself is a git checkout without install records; shims and
	// persisted data are not apps.
	writeScoopFile(t, fs, "ProgramData/scoop/apps/scoop/current/bin/scoop.ps1", "", t1)
	writeScoopFile(t, fs, "ProgramData/scoop/shims/git.shim", `path = "C:\ProgramData\scoop\apps\git\current\cmd\git.exe"`, t2)
	writeScoopFile(t, fs, "ProgramData/scoop/persist/git/.gitconfig", "", t2)

	// alice has the same git in her own Scoop.
	a := "Users/alice/scoop/apps/"
	writeScoopFile(t, fs, a+"git/2.47.1/scoop-manifest.json", scoopGitManifest, t2)
	writeScoopFile(t, fs, a+"git/2.47.1/scoop-install.json", scoopGitInstall, t2)
	writeScoopFile(t, fs, a+"git/current/scoop-manifest.json", scoopGitManifest, t2)
	// vscode from extras, installed before 0.6.0 and held, with no "current":
	// the junction is missing or the volume does not resolve it. 1.96.2's
	// record is the newest; the update that renamed 1.94.0 aside is not a
	// version.
	writeScoopFile(t, fs, a+"vscode/1.95.0/manifest.json", `{"version":"1.95.0","license":{"identifier":"Freeware","url":"https://code.visualstudio.com/license"}}`, t1)
	writeScoopFile(t, fs, a+"vscode/1.95.0/install.json", `{"architecture":"64bit","bucket":"extras"}`, t1)
	writeScoopFile(t, fs, a+"vscode/1.96.2/manifest.json", "\xef\xbb\xbf"+`{"version":"1.96.2","description":"Code editor\r\n","license":{"identifier":"Freeware","url":"https://code.visualstudio.com/license"}}`, t2)
	writeScoopFile(t, fs, a+"vscode/1.96.2/install.json", `{"architecture":"64bit","bucket":"extras","hold":true}`, t2)
	writeScoopFile(t, fs, a+"vscode/_1.94.0.old/install.json", `{"architecture":"64bit","bucket":"extras"}`, t3)

	b := "Users/bob/scoop/apps/"
	// A manifest that does not parse.
	writeScoopFile(t, fs, b+"jq/1.7.1/scoop-manifest.json", `{"version": "1.7.1", "license": `, t2)
	writeScoopFile(t, fs, b+"jq/1.7.1/scoop-install.json", `{"architecture":"64bit","bucket":"main"}`, t2)
	// A failed install: extracted, never recorded.
	writeScoopFile(t, fs, b+"7zip/24.09/7z.exe", "MZ", t2)
	// An app installed from a manifest address that carries credentials.
	writeScoopFile(t, fs, b+"tool/1.0.0/scoop-manifest.json", `{"version":"1.0.0","license":"MIT"}`, t2)
	writeScoopFile(t, fs, b+"tool/1.0.0/scoop-install.json", `{"architecture":"32bit","url":"https://deploy:s3cr3t@manifests.example.com/tool.json?token=s3cr3t"}`, t2)

	// A profile without Scoop.
	require.NoError(t, fs.MkdirAll("Users/Public/Documents", 0o755))
	return fs
}

func scoopFixtureSIDs() map[string]string {
	return map[string]string{
		`c:\users\alice`: scoopAliceSID,
		`c:\users\bob`:   scoopBobSID,
	}
}

func TestScoopPackages(t *testing.T) {
	fs := scoopFixtureFS(t)
	platform := &inventory.Platform{Name: "windows", Arch: "AMD64"}
	roots := scoopRoots(fs, mountedSystemDrivePath, scoopFixtureSIDs)
	got := scoopPackages(fs, mountedSystemDrivePath, roots, platform)

	t2 := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	src := func(bucket string) *Source {
		return &Source{OSProvided: osProvided(false), Channel: ChannelScoop, Name: bucket}
	}
	git := func(root, scope, user string) Package {
		return Package{
			Name: "git", Version: "2.47.1", Arch: "AMD64", Format: ScoopPkgFormat,
			Description: "Distributed version control system", License: "GPL-2.0-only",
			PUrl:         "pkg:scoop/main/git@2.47.1?arch=AMD64",
			InstallScope: scope, InstallUser: user, InstallDate: t2,
			Files:          []FileRecord{{Path: root + `\apps\git\2.47.1`}},
			FilesAvailable: PkgFilesIncluded,
			source:         src("main"),
		}
	}
	want := []Package{
		git(`C:\ProgramData\scoop`, installScopeMachine, ""),
		git(`C:\Users\alice\scoop`, installScopeUser, scoopAliceSID),
		{
			Name: "vscode", Version: "1.96.2", Arch: "AMD64", Format: ScoopPkgFormat,
			Description: "Code editor", License: "Freeware", Pinned: true,
			PUrl:         "pkg:scoop/extras/vscode@1.96.2?arch=AMD64",
			InstallScope: installScopeUser, InstallUser: scoopAliceSID, InstallDate: t2,
			Files:          []FileRecord{{Path: `C:\Users\alice\scoop\apps\vscode\1.96.2`}},
			FilesAvailable: PkgFilesIncluded,
			source:         src("extras"),
		},
		{
			Name: "tool", Version: "1.0.0", Arch: "x86", Format: ScoopPkgFormat,
			License:      "MIT",
			PUrl:         "pkg:scoop/tool@1.0.0?arch=x86",
			InstallScope: installScopeUser, InstallUser: scoopBobSID, InstallDate: t2,
			Files:          []FileRecord{{Path: `C:\Users\bob\scoop\apps\tool\1.0.0`}},
			FilesAvailable: PkgFilesIncluded,
			source:         src(""),
		},
	}
	assert.Equal(t, want, got)

	// The address the app was installed from is never reported.
	out, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "s3cr3t")
	assert.NotContains(t, string(out), "manifests.example.com")
}

func TestScoopRootsSkipsProfileLookupWithoutUserScoop(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeScoopFile(t, fs, "ProgramData/scoop/apps/git/2.47.1/scoop-install.json", scoopGitInstall, time.Now())
	require.NoError(t, fs.MkdirAll("Users/alice/Documents", 0o755))
	roots := scoopRoots(fs, mountedSystemDrivePath, func() map[string]string {
		t.Fatal("profile SIDs read for a host without a user's Scoop")
		return nil
	})
	assert.Equal(t, []scoopRoot{{dir: scoopGlobalRoot, scope: installScopeMachine}}, roots)

	assert.Empty(t, scoopRoots(afero.NewMemMapFs(), mountedSystemDrivePath, nil))
}

// unresolvedJunctionFs fails every read below a "current" directory, as a
// volume mounted on another system does when "current" is a junction to a
// C:\ path it cannot resolve.
type unresolvedJunctionFs struct{ afero.Fs }

func (f unresolvedJunctionFs) blocked(name string) error {
	if strings.Contains(filepath.ToSlash(name), "/current/") {
		return &os.PathError{Op: "stat", Path: name, Err: errors.New("unresolved reparse point")}
	}
	return nil
}

func (f unresolvedJunctionFs) Stat(name string) (os.FileInfo, error) {
	if err := f.blocked(name); err != nil {
		return nil, err
	}
	return f.Fs.Stat(name)
}

func (f unresolvedJunctionFs) Open(name string) (afero.File, error) {
	if err := f.blocked(name); err != nil {
		return nil, err
	}
	return f.Fs.Open(name)
}

func TestScoopUnresolvedCurrentJunction(t *testing.T) {
	mem := afero.NewMemMapFs()
	now := time.Now()
	// Readable, "current" would name a version with no directory of its own.
	writeScoopFile(t, mem, "ProgramData/scoop/apps/nodejs/current/scoop-manifest.json", `{"version":"20.0.0"}`, now)
	writeScoopFile(t, mem, "ProgramData/scoop/apps/nodejs/18.20.4/scoop-manifest.json", `{"version":"18.20.4"}`, now)
	writeScoopFile(t, mem, "ProgramData/scoop/apps/nodejs/18.20.4/scoop-install.json", `{"architecture":"arm64","bucket":"versions"}`, now)
	fs := unresolvedJunctionFs{mem}

	pkgs := scoopPackages(fs, mountedSystemDrivePath, scoopRoots(fs, mountedSystemDrivePath, nil), &inventory.Platform{Arch: "ARM64"})
	require.Len(t, pkgs, 1)
	assert.Equal(t, "18.20.4", pkgs[0].Version)
	assert.Equal(t, "pkg:scoop/versions/nodejs@18.20.4?arch=ARM64", pkgs[0].PUrl)
}

func TestScoopVersionFromCurrent(t *testing.T) {
	fs := afero.NewMemMapFs()
	now := time.Now()
	// "current" names 2.0.0 although 1.0.0's record is newer: a reset to an
	// older version moves the junction, not the records.
	writeScoopFile(t, fs, "ProgramData/scoop/apps/app/current/scoop-manifest.json", `{"version":"2.0.0"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/app/2.0.0/scoop-manifest.json", `{"version":"2.0.0"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/app/2.0.0/scoop-install.json", `{"bucket":"main"}`, now.Add(-time.Hour))
	writeScoopFile(t, fs, "ProgramData/scoop/apps/app/1.0.0/scoop-manifest.json", `{"version":"1.0.0"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/app/1.0.0/scoop-install.json", `{"bucket":"main"}`, now)
	// A manifest version naming another directory is not followed.
	writeScoopFile(t, fs, "ProgramData/scoop/apps/other/current/scoop-manifest.json", `{"version":"..\\app\\2.0.0"}`, now)
	// A nightly manifest says "nightly"; the version is the directory's name.
	writeScoopFile(t, fs, "ProgramData/scoop/apps/tip/current/scoop-manifest.json", `{"version":"nightly"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/tip/nightly-20261201/scoop-manifest.json", `{"version":"nightly"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/tip/nightly-20261201/scoop-install.json", `{"bucket":"versions"}`, now)

	pkgs := scoopPackages(fs, mountedSystemDrivePath, scoopRoots(fs, mountedSystemDrivePath, nil), nil)
	require.Len(t, pkgs, 2)
	assert.Equal(t, "app", pkgs[0].Name)
	assert.Equal(t, "2.0.0", pkgs[0].Version)
	assert.Equal(t, "tip", pkgs[1].Name)
	assert.Equal(t, "nightly-20261201", pkgs[1].Version)
}

func TestScoopReadsOnlyTheFirstRecord(t *testing.T) {
	fs := afero.NewMemMapFs()
	now := time.Now()
	// A broken scoop-install.json is not made up for by install.json, and an
	// app's own manifest.json does not stand in for scoop-manifest.json.
	writeScoopFile(t, fs, "ProgramData/scoop/apps/a/1.0/scoop-install.json", `{`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/a/1.0/install.json", `{"bucket":"main"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/a/1.0/scoop-manifest.json", `{"version":"1.0"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/b/1.0/scoop-install.json", `{"bucket":"main"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/b/1.0/scoop-manifest.json", `{"version":"1.0","license":"MIT"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/b/1.0/manifest.json", `{"name":"b-own-file","license":"Proprietary"}`, now)

	pkgs := scoopPackages(fs, mountedSystemDrivePath, scoopRoots(fs, mountedSystemDrivePath, nil), nil)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "b", pkgs[0].Name)
	assert.Equal(t, "MIT", pkgs[0].License)
}

func TestScoopOversizedRecordIsSkipped(t *testing.T) {
	fs := afero.NewMemMapFs()
	now := time.Now()
	big := `{"version":"1.0","description":"` + strings.Repeat("a", scoopMaxJSONBytes) + `"}`
	writeScoopFile(t, fs, "ProgramData/scoop/apps/a/1.0/scoop-install.json", `{"bucket":"main"}`, now)
	writeScoopFile(t, fs, "ProgramData/scoop/apps/a/1.0/scoop-manifest.json", big, now)

	assert.Empty(t, scoopPackages(fs, mountedSystemDrivePath, scoopRoots(fs, mountedSystemDrivePath, nil), nil))
}

func TestScoopLicense(t *testing.T) {
	for raw, want := range map[string]string{
		`"MIT"`:                  "MIT",
		`"Freeware|Proprietary"`: "Freeware|Proprietary",
		`{"identifier":"Freeware","url":"https://example.com/eula"}`: "Freeware",
		`{"url":"https://example.com/eula"}`:                         "",
		`["MIT"]`:                                                    "",
		`null`:                                                       "",
	} {
		assert.Equal(t, want, scoopLicense(json.RawMessage(raw)), raw)
	}
	assert.Equal(t, "", scoopLicense(nil))
}

func TestScoopArch(t *testing.T) {
	amd64 := &inventory.Platform{Arch: "AMD64"}
	arm64 := &inventory.Platform{Arch: "ARM64"}
	assert.Equal(t, "AMD64", scoopArch("64bit", amd64))
	assert.Equal(t, "x86", scoopArch("32bit", amd64))
	assert.Equal(t, "arm64", scoopArch("arm64", amd64))
	assert.Equal(t, "ARM64", scoopArch("arm64", arm64))
	assert.Equal(t, "x64", scoopArch("64bit", arm64))
	assert.Equal(t, "x64", scoopArch("64bit", nil))
	assert.Equal(t, "", scoopArch("", amd64))
}

func TestParseScoopRoots(t *testing.T) {
	// Synthetic: the shape scoopRootsScript prints; no target showed this.
	got, err := parseScoopRoots(strings.NewReader(`[` +
		`{"Dir":"C:\\ProgramData\\scoop","Global":true,"Sid":""},` +
		`{"Dir":"C:\\Users\\alice\\scoop","Global":false,"Sid":"` + scoopAliceSID + `"},` +
		`{"Dir":"C:\\Users\\old\\scoop","Global":false,"Sid":""},` +
		`{"Dir":"C:\\Users\\svc\\scoop","Global":false,"Sid":"S-1-5-18"},` +
		`{"Dir":"","Global":false,"Sid":"` + scoopBobSID + `"}]`))
	require.NoError(t, err)
	assert.Equal(t, []scoopRoot{
		{dir: `C:\ProgramData\scoop`, scope: installScopeMachine},
		{dir: `C:\Users\alice\scoop`, scope: installScopeUser, user: scoopAliceSID},
		{dir: `C:\Users\old\scoop`, scope: installScopeUser},
		{dir: `C:\Users\svc\scoop`, scope: installScopeUser},
	}, got)
	// The same run gives the SIDs when the file system finds the roots.
	assert.Equal(t, map[string]string{`c:\users\alice`: scoopAliceSID}, rootSIDs(got))

	// No Scoop on the target.
	got, err = parseScoopRoots(strings.NewReader(`[]`))
	require.NoError(t, err)
	assert.Empty(t, got)

	// No output means the script failed, not that there is no Scoop.
	_, err = parseScoopRoots(strings.NewReader(""))
	assert.Error(t, err)
}

func TestProfileSIDs(t *testing.T) {
	assert.Equal(t, map[string]string{`c:\users\alice`: scoopAliceSID}, profileSIDs([]windowsProfile{{SID: scoopAliceSID, Path: `C:\Users\Alice\`}}))
}
