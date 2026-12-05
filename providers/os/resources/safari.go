// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/plist"
	"go.mondoo.com/mql/types"
)

// Safari extension types to enumerate
var safariExtensionTypes = []string{
	"com.apple.Safari.web-extension",
	"com.apple.Safari.extension",
	"com.apple.Safari.content-blocker",
}

// Regex to extract extension path from pluginkit output
// Example line: "    Path = /Applications/Example.app/Contents/PlugIns/Extension.appex"
var pluginkitPathRegex = regexp.MustCompile(`^\s*Path\s*=\s*(.+)$`)

func (s *mqlSafari) extensions() ([]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)

	// Check if running on macOS
	pf := conn.Asset().Platform
	if pf == nil || pf.Family == nil || !slices.Contains(pf.Family, "darwin") {
		return nil, nil
	}

	// Check if pluginkit command exists
	afs := conn.FileSystem()
	if _, err := afs.Stat("/usr/bin/pluginkit"); err != nil {
		log.Warn().Msg("pluginkit command not found at /usr/bin/pluginkit, cannot enumerate Safari extensions")
		return []any{}, nil
	}

	// pluginkit lists the extensions of the user it runs as, so the enabled
	// state is read from that user's Safari.
	uid, home := s.scanningUser(conn)
	var enabledStates map[string]bool
	var statesErr error
	if home != "" {
		enabledStates, statesErr = readSafariExtensionStates(&afero.Afero{Fs: afs}, home)
	}

	seen := make(map[string]bool)
	var extensions []any

	for _, extType := range safariExtensionTypes {
		// Run pluginkit to list extensions of this type
		cmd, err := conn.RunCommand("pluginkit -mAvvv -p " + extType)
		if err != nil {
			return nil, err
		}

		if cmd.ExitStatus != 0 {
			stderr, _ := io.ReadAll(cmd.Stderr)
			return nil, fmt.Errorf("pluginkit failed for %s: %s", extType, string(stderr))
		}

		scanner := bufio.NewScanner(cmd.Stdout)
		for scanner.Scan() {
			line := scanner.Text()
			matches := pluginkitPathRegex.FindStringSubmatch(line)
			if len(matches) < 2 {
				continue
			}

			path := strings.TrimSpace(matches[1])
			if path == "" || seen[path] {
				continue
			}
			seen[path] = true

			// Skip system extensions
			if strings.HasPrefix(path, "/System/") {
				continue
			}

			ext, err := newSafariExtension(s.MqlRuntime, conn, path, extType, enabledStates, statesErr, uid)
			if err != nil {
				// Skip extensions we can't parse
				continue
			}
			extensions = append(extensions, ext)
		}
	}

	return extensions, nil
}

// scanningUser returns the uid and home directory of the user the scan runs
// as, or -1 and "" if they cannot be determined.
func (s *mqlSafari) scanningUser(conn shared.Connection) (int64, string) {
	cmd, err := conn.RunCommand("id -u")
	if err != nil || cmd.ExitStatus != 0 {
		log.Debug().Err(err).Msg("could not determine the scanning user for Safari extensions")
		return -1, ""
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return -1, ""
	}
	uid, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return -1, ""
	}

	usersResource, err := CreateResource(s.MqlRuntime, "users", map[string]*llx.RawData{})
	if err != nil {
		log.Debug().Err(err).Msg("could not get users list")
		return uid, ""
	}
	userList := usersResource.(*mqlUsers).GetList()
	if userList.Error != nil {
		return uid, ""
	}
	for _, u := range userList.Data {
		user := u.(*mqlUser)
		if uidVal := user.GetUid(); uidVal.Error != nil || uidVal.Data != uid {
			continue
		}
		home := user.GetHome()
		if home.Error != nil {
			return uid, ""
		}
		return uid, home.Data
	}
	return uid, ""
}

// safariExtensionStateFiles are where Safari keeps the per-user state of each
// extension, relative to the home directory: web extensions and app
// extensions in separate files, inside Safari's sandbox container.
var safariExtensionStateFiles = []string{
	"Library/Containers/com.apple.Safari/Data/Library/Safari/WebExtensions/Extensions.plist",
	"Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions/Extensions.plist",
}

// safariExtensionKeyRegex splits a state file key, "<bundle id> (<team id>)",
// into the bundle id.
var safariExtensionKeyRegex = regexp.MustCompile(`^(.+?) \([A-Za-z0-9]+\)$`)

// readSafariExtensionStates returns whether each extension the user's Safari
// knows of is enabled, keyed by bundle identifier. Safari records an
// extension when it first sees it and sets Enabled when the user turns it on,
// so an entry without Enabled is an extension that is off. A missing file
// means Safari knows of no extension of that kind. Safari's container is
// privacy-protected: a refused read is returned as an error.
func readSafariExtensionStates(afs *afero.Afero, homeDir string) (map[string]bool, error) {
	states := make(map[string]bool)
	for _, rel := range safariExtensionStateFiles {
		plistPath := filepath.Join(homeDir, rel)
		f, err := afs.Open(plistPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		data, err := plist.Decode(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("could not decode %s: %w", plistPath, err)
		}

		for key, val := range data {
			extData, ok := val.(map[string]any)
			if !ok {
				continue
			}
			id := key
			if m := safariExtensionKeyRegex.FindStringSubmatch(key); m != nil {
				id = m[1]
			}
			if _, ok := states[id]; ok {
				continue
			}
			enabled, _ := extData["Enabled"].(bool)
			states[id] = enabled
		}
	}
	return states, nil
}

// safariExtensionEnabled is the enabled field of one extension. An extension
// Safari has no state for is null, never a guessed true.
func safariExtensionEnabled(states map[string]bool, statesErr error, identifier string) *llx.RawData {
	if statesErr != nil {
		if errors.Is(statesErr, os.ErrPermission) {
			if !plugin.StructuredErrors() {
				return &llx.RawData{Type: types.Bool}
			}
			return &llx.RawData{Type: types.Bool, Error: llx.Forbidden(statesErr)}
		}
		return &llx.RawData{Type: types.Bool, Error: statesErr}
	}
	if v, ok := states[identifier]; ok {
		return llx.BoolData(v)
	}
	return &llx.RawData{Type: types.Bool}
}

func newSafariExtension(runtime *plugin.Runtime, conn shared.Connection, path string, extType string, enabledStates map[string]bool, statesErr error, uid int64) (*mqlSafariExtension, error) {
	afs := conn.FileSystem()

	// Parse Info.plist from the extension bundle
	infoPlistPath := filepath.Join(path, "Contents", "Info.plist")
	f, err := afs.Open(infoPlistPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := plist.Decode(f)
	if err != nil {
		return nil, err
	}

	// Extract extension metadata
	identifier, _ := data.GetString("CFBundleIdentifier")
	name, _ := data.GetString("CFBundleName")
	if name == "" {
		name, _ = data.GetString("CFBundleDisplayName")
	}
	version, _ := data.GetString("CFBundleShortVersionString")
	if version == "" {
		version, _ = data.GetString("CFBundleVersion")
	}
	description, _ := data.GetString("NSHumanReadableCopyright")

	// Determine container app path and name
	containerAppPath := ""
	containerAppName := ""
	if idx := strings.Index(path, ".app/"); idx != -1 {
		containerAppPath = path[:idx+4] // Include ".app"
		containerAppName = filepath.Base(containerAppPath)
		containerAppName = strings.TrimSuffix(containerAppName, ".app")
	}

	// Derive extension type name from the pluginkit type
	extensionTypeName := strings.TrimPrefix(extType, "com.apple.Safari.")

	// Create the resource with a unique ID
	ext, err := CreateResource(runtime, "safari.extension", map[string]*llx.RawData{
		"__id":             llx.StringData(identifier + "|" + path),
		"identifier":       llx.StringData(identifier),
		"name":             llx.StringData(name),
		"version":          llx.StringData(version),
		"description":      llx.StringData(description),
		"extensionType":    llx.StringData(extensionTypeName),
		"path":             llx.StringData(path),
		"containerAppPath": llx.StringData(containerAppPath),
		"containerAppName": llx.StringData(containerAppName),
		"enabled":          safariExtensionEnabled(enabledStates, statesErr, identifier),
		"uid":              llx.IntData(uid),
	})
	if err != nil {
		return nil, err
	}

	return ext.(*mqlSafariExtension), nil
}
