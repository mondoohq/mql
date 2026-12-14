// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// fwupd error codes (libfwupd/fwupd-error.h).
const (
	FwupdErrorNothingToDo      = 9
	FwupdErrorPermissionDenied = 13
)

// FwupdError is the error object fwupdmgr prints in place of the device list.
type FwupdError struct {
	Domain  string `json:"Domain"`
	Code    int    `json:"Code"`
	Message string `json:"Message"`
}

func (e *FwupdError) Error() string {
	return fmt.Sprintf("fwupdmgr: %s (%s %d)", e.Message, e.Domain, e.Code)
}

// fwupdOutput represents the top-level JSON output of `fwupdmgr get-devices --json`.
type fwupdOutput struct {
	Devices []fwupdDevice `json:"Devices"`
	Error   *FwupdError   `json:"Error"`
}

// fwupd 2.x writes the protocols and vendor IDs only as the arrays Protocols
// and VendorIds. fwupd 1.x also writes the first of each as Protocol and
// VendorId.
type fwupdDevice struct {
	Name          string         `json:"Name"`
	DeviceId      string         `json:"DeviceId"`
	Version       string         `json:"Version"`
	Vendor        string         `json:"Vendor"`
	VendorIds     []string       `json:"VendorIds"`
	VendorId      string         `json:"VendorId"`
	Summary       string         `json:"Summary"`
	Guid          []string       `json:"Guid"`
	Plugin        string         `json:"Plugin"`
	Protocols     []string       `json:"Protocols"`
	Protocol      string         `json:"Protocol"`
	Flags         []string       `json:"Flags"`
	VersionFormat string         `json:"VersionFormat"`
	Releases      []fwupdRelease `json:"Releases"`
}

// fwupd writes Releases only when it has metadata for the device. Each
// release carries is-upgrade or is-downgrade in Flags; a release of the
// installed version carries neither.
type fwupdRelease struct {
	Name     string   `json:"Name"`
	Version  string   `json:"Version"`
	Summary  string   `json:"Summary"`
	Vendor   string   `json:"Vendor"`
	RemoteId string   `json:"RemoteId"`
	Created  int64    `json:"Created"`
	Flags    []string `json:"Flags"`
}

// ParseFwupd parses the JSON output of `fwupdmgr get-devices --json`. When
// fwupdmgr reports that it detected no devices, the result is an empty list;
// any other error object it prints is returned as a *FwupdError.
func ParseFwupd(r io.Reader) ([]Device, error) {
	var out fwupdOutput
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, err
	}
	if out.Error != nil {
		if out.Error.Code == FwupdErrorNothingToDo {
			return []Device{}, nil
		}
		return nil, out.Error
	}

	devices := make([]Device, 0, len(out.Devices))
	for _, d := range out.Devices {
		// Skip devices without a name (they are typically internal bus entries)
		if d.Name == "" {
			continue
		}

		vendorID := strings.Join(d.VendorIds, "|")
		if vendorID == "" {
			vendorID = d.VendorId
		}
		protocol := strings.Join(d.Protocols, ",")
		if protocol == "" {
			protocol = d.Protocol
		}

		dev := Device{
			Name:          d.Name,
			DeviceId:      d.DeviceId,
			Version:       d.Version,
			Vendor:        d.Vendor,
			VendorId:      vendorID,
			Summary:       d.Summary,
			Guid:          d.Guid,
			Plugin:        d.Plugin,
			Protocol:      protocol,
			Flags:         d.Flags,
			VersionFormat: d.VersionFormat,
			Updatable:     slices.Contains(d.Flags, "updatable"),
			Purl:          GeneratePurl(d.Vendor, d.Name, d.Version),
			Releases:      make([]Release, 0, len(d.Releases)),
		}
		for _, r := range d.Releases {
			dev.Releases = append(dev.Releases, Release{
				Name:     r.Name,
				Version:  r.Version,
				Summary:  r.Summary,
				Vendor:   r.Vendor,
				RemoteId: r.RemoteId,
				Created:  r.Created,
				Flags:    r.Flags,
				Upgrade:  slices.Contains(r.Flags, "is-upgrade"),
			})
		}
		devices = append(devices, dev)
	}

	return devices, nil
}
