// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/plist"
)

const (
	MacosUpdateFormat = "macos"
)

type MacosUpdateManager struct {
	conn shared.Connection
}

func (um *MacosUpdateManager) Name() string {
	return "macOS Update Manager"
}

func (um *MacosUpdateManager) Format() string {
	return MacosUpdateFormat
}

func (um *MacosUpdateManager) List() ([]OperatingSystemUpdate, error) {
	f, err := um.conn.FileSystem().Open("/Library/Preferences/com.apple.SoftwareUpdate.plist")
	if err != nil {
		return nil, fmt.Errorf("could not read package list")
	}
	defer f.Close()
	return ParseSoftwarePlistUpdates(f)
}

// parse macos system version property list
func ParseSoftwarePlistUpdates(input io.Reader) ([]OperatingSystemUpdate, error) {
	var r io.ReadSeeker
	r, ok := input.(io.ReadSeeker)

	// if the read seeker is not implemented lets cache stdout in-memory
	if !ok {
		packageList, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		r = strings.NewReader(string(packageList))
	}

	type recommendedUpdate struct {
		Identifier           string `plist:"Identifier"`
		DisplayName          string `plist:"Display Name"`
		Version              string `plist:"Display Version"`
		MobileSoftwareUpdate bool   `plist:"MobileSoftwareUpdate"`
		ProductKey           string `plist:"Product Key"`
	}

	type softwareUpdate struct {
		RecommendedUpdates []recommendedUpdate `plist:"RecommendedUpdates"`
	}

	var data softwareUpdate
	decoder, err := plist.NewDecoder(r)
	if err != nil {
		return nil, err
	}
	err = decoder.Decode(&data)
	if err != nil {
		return nil, err
	}

	updates := make([]OperatingSystemUpdate, len(data.RecommendedUpdates))
	for i, entry := range data.RecommendedUpdates {
		updates[i].ID = entry.ProductKey
		updates[i].Name = entry.Identifier
		updates[i].Description = entry.DisplayName
		updates[i].Version = entry.Version

		updates[i].Format = MacosUpdateFormat

		// The plist has no restart flag. MobileSoftwareUpdate marks an update
		// of macOS itself, which always installs on restart (`softwareupdate
		// -l` prints "Action: restart" for it). For anything else (Safari,
		// background security data) the plist does not say, so restart is
		// null rather than a confident false.
		if entry.MobileSoftwareUpdate {
			updates[i].Restart = true
			updates[i].Category = macosUpdateCategory(entry.Identifier)
		} else {
			updates[i].RestartUnknown = true
		}
	}

	return updates, nil
}

// macosUpdateCategory tells an upgrade to the next major macOS release from an
// update within the installed one. Apple names macOS updates
// MSU_UPDATE_<build>_patch_<version>_<major|minor>; a Mac on macOS 26 lists
// the macOS 27 upgrade as ..._major next to its 26.x update ..._minor. Older
// identifiers carry no suffix, and those stay uncategorized.
func macosUpdateCategory(identifier string) string {
	switch {
	case strings.HasSuffix(identifier, "_major"):
		return "major"
	case strings.HasSuffix(identifier, "_minor"):
		return "minor"
	}
	return ""
}
