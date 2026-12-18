// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/firmware"
	"go.mondoo.com/mql/types"
)

const (
	fwupdDevicesCommand  = "fwupdmgr get-devices --json"
	sysProfilerFwCommand = "system_profiler SPHardwareDataType SPNVMeDataType SPUSBDataType SPThunderboltDataType SPBluetoothDataType SPDisplaysDataType -json"
	winBIOSCommand       = "powershell -NoProfile -Command \"Get-CimInstance Win32_BIOS | ConvertTo-Json\""
	winDiskDriveCommand  = "powershell -NoProfile -Command \"Get-CimInstance Win32_DiskDrive | Select-Object Model, FirmwareRevision, PNPDeviceID, Manufacturer | ConvertTo-Json\""
	winVideoCommand      = "powershell -NoProfile -Command \"Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, AdapterCompatibility | ConvertTo-Json\""
	winSMBIOSCommand     = "powershell -NoProfile -Command \"[Convert]::ToBase64String((Get-CimInstance -Namespace root/wmi -ClassName MSSmBios_RawSMBiosTables | Select-Object -First 1).SMBiosData)\""
)

func (r *mqlFirmware) id() (string, error) {
	return "firmware", nil
}

func (r *mqlFirmware) devices() ([]any, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().GetPlatform()
	if pf == nil {
		return nil, llx.NotApplicable(errors.New("firmware inventory needs a known platform"))
	}

	var devices []firmware.Device
	var err error
	switch {
	case pf.IsFamily("linux"):
		devices, err = r.collectLinux(conn)
	case pf.IsFamily("darwin"):
		devices, err = r.collectMacOS(conn)
	case pf.IsFamily("windows"):
		devices, err = r.collectWindows(conn)
	default:
		return nil, llx.NotApplicable(fmt.Errorf("firmware inventory is available on Linux, macOS and Windows, not on %s", pf.Name))
	}
	if err != nil {
		return nil, err
	}

	return r.toMqlDevices(devices)
}

// firmwareCommand runs a command through the command resource and returns its
// output and exit code. It refuses connections that cannot run commands, such
// as container images and disk snapshots, where firmware is not present.
func (r *mqlFirmware) firmwareCommand(conn shared.Connection, command string) (string, string, int64, error) {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return "", "", 0, llx.NotApplicable(errors.New("firmware inventory needs a running system, and this connection cannot run commands"))
	}
	o, err := CreateResource(r.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(command),
	})
	if err != nil {
		return "", "", 0, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", "", 0, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return "", "", 0, stdout.Error
	}
	stderr := cmd.GetStderr()
	if stderr.Error != nil {
		return "", "", 0, stderr.Error
	}
	return stdout.Data, stderr.Data, exit.Data, nil
}

// collectLinux lists the devices fwupd manages, and adds the Intel ME read
// from the kernel when fwupd does not report it. Where fwupd is not
// installed or fails, the Intel ME is the whole answer; the fwupd error is
// returned only when there is no Intel ME to report either.
func (r *mqlFirmware) collectLinux(conn shared.Connection) ([]firmware.Device, error) {
	stdout, stderr, exit, err := r.firmwareCommand(conn, fwupdDevicesCommand)
	if err != nil {
		return nil, err
	}
	devices, fwupdErr := parseFwupdOutput(stdout, stderr, exit)
	if fwupdErr == nil && slices.ContainsFunc(devices, firmware.IsIntelME) {
		return devices, nil
	}

	me := firmware.ReadIntelMELinux(conn.FileSystem())
	if fwupdErr != nil {
		if me == nil {
			return nil, fwupdErr
		}
		log.Debug().Err(fwupdErr).Msg("mql[firmware]> fwupd could not list devices, reporting only the Intel ME")
		return []firmware.Device{*me}, nil
	}
	if me != nil {
		devices = append(devices, *me)
	}
	return devices, nil
}

// parseFwupdOutput classifies the result of fwupdDevicesCommand.
func parseFwupdOutput(stdout, stderr string, exit int64) ([]firmware.Device, error) {
	if exit == 127 {
		return nil, llx.NotFound(errors.New("could not list firmware devices: fwupdmgr is not installed"))
	}

	// fwupdmgr prints its error object as JSON as well, with a non-zero exit.
	out := stdout
	if strings.TrimSpace(out) == "" {
		out = stderr
	}
	devices, err := firmware.ParseFwupd(strings.NewReader(out))
	var fwErr *firmware.FwupdError
	switch {
	case errors.As(err, &fwErr):
		if fwErr.Code == firmware.FwupdErrorPermissionDenied {
			return nil, llx.Forbidden(fwErr)
		}
		return nil, fwErr
	case err != nil && exit != 0:
		return nil, fmt.Errorf("could not list firmware devices: fwupdmgr exited with %d: %s (output did not parse: %w)", exit, strings.TrimSpace(stderr), err)
	case err != nil:
		return nil, llx.MalformedData(fmt.Errorf("could not parse fwupdmgr output: %w", err))
	}
	return devices, nil
}

func (r *mqlFirmware) collectMacOS(conn shared.Connection) ([]firmware.Device, error) {
	stdout, stderr, exit, err := r.firmwareCommand(conn, sysProfilerFwCommand)
	if err != nil {
		return nil, err
	}
	if exit != 0 {
		return nil, fmt.Errorf("could not list firmware devices: system_profiler exited with %d: %s", exit, strings.TrimSpace(stderr))
	}

	devices, err := firmware.ParseSystemProfiler(strings.NewReader(stdout))
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("could not parse system_profiler output: %w", err))
	}
	return devices, nil
}

func (r *mqlFirmware) collectWindows(conn shared.Connection) ([]firmware.Device, error) {
	// Local connection: use native Win32 APIs (no PowerShell overhead). A
	// successful read with no devices is an answer, not a reason to ask
	// PowerShell again.
	if conn.Type() == shared.Type_Local {
		if devices, ok := firmware.CollectNative(); ok {
			return devices, nil
		}
		log.Debug().Msg("mql[firmware]> native Windows APIs could not be read, falling back to PowerShell")
	}

	// Remote (WinRM) or native fallback: use PowerShell CIM queries
	queries := []struct {
		command string
		class   string
		parse   func([]byte) ([]firmware.Device, error)
	}{
		{winBIOSCommand, "Win32_BIOS", func(b []byte) ([]firmware.Device, error) { return firmware.ParseWindowsBIOS(bytes.NewReader(b)) }},
		{winDiskDriveCommand, "Win32_DiskDrive", func(b []byte) ([]firmware.Device, error) { return firmware.ParseWindowsDiskDrive(bytes.NewReader(b)) }},
		{winVideoCommand, "Win32_VideoController", func(b []byte) ([]firmware.Device, error) {
			return firmware.ParseWindowsVideoController(bytes.NewReader(b))
		}},
	}

	devices := []firmware.Device{}
	for _, q := range queries {
		stdout, stderr, exit, err := r.firmwareCommand(conn, q.command)
		if err != nil {
			return nil, err
		}
		if exit != 0 {
			return nil, fmt.Errorf("could not read %s: PowerShell exited with %d: %s", q.class, exit, strings.TrimSpace(stderr))
		}
		found, err := q.parse([]byte(stdout))
		if err != nil {
			return nil, llx.MalformedData(fmt.Errorf("could not parse %s: %w", q.class, err))
		}
		devices = append(devices, found...)
	}

	// The Intel ME is one device among the others: a system without one, or
	// whose SMBIOS table cannot be read, still reports the rest.
	stdout, stderr, exit, err := r.firmwareCommand(conn, winSMBIOSCommand)
	switch {
	case err != nil:
		return nil, err
	case exit != 0:
		log.Debug().Int64("exit", exit).Str("stderr", strings.TrimSpace(stderr)).Msg("mql[firmware]> could not read the SMBIOS table")
	default:
		me, err := firmware.ParseWindowsSMBIOSIntelME(strings.NewReader(stdout))
		if err != nil {
			log.Debug().Err(err).Msg("mql[firmware]> could not parse the SMBIOS table")
		} else if me != nil {
			devices = append(devices, *me)
		}
	}
	return devices, nil
}

func (r *mqlFirmware) toMqlDevices(devices []firmware.Device) ([]any, error) {
	mqlDevices := make([]any, 0, len(devices))
	ids := firmwareDeviceIDs(devices)
	for i, dev := range devices {
		guid := make([]any, len(dev.Guid))
		for i, g := range dev.Guid {
			guid[i] = g
		}
		flags := make([]any, len(dev.Flags))
		for i, f := range dev.Flags {
			flags[i] = f
		}

		releases, err := r.toMqlReleases(ids[i], dev.Releases)
		if err != nil {
			return nil, err
		}

		mqlDev, err := CreateResource(r.MqlRuntime, "firmware.device", map[string]*llx.RawData{
			"__id":          llx.StringData(ids[i]),
			"name":          llx.StringData(dev.Name),
			"deviceId":      llx.StringData(dev.DeviceId),
			"version":       llx.StringData(dev.Version),
			"vendor":        llx.StringData(dev.Vendor),
			"vendorId":      llx.StringData(dev.VendorId),
			"summary":       llx.StringData(dev.Summary),
			"guid":          llx.ArrayData(guid, types.String),
			"plugin":        llx.StringData(dev.Plugin),
			"protocol":      llx.StringData(dev.Protocol),
			"flags":         llx.ArrayData(flags, types.String),
			"versionFormat": llx.StringData(dev.VersionFormat),
			"updatable":     llx.BoolData(dev.Updatable),
			"purl":          llx.StringData(dev.Purl),
			"releases":      releases,
		})
		if err != nil {
			return nil, err
		}
		mqlDevices = append(mqlDevices, mqlDev)
	}
	return mqlDevices, nil
}

// toMqlReleases returns a device's releases as a list, or null when the
// source publishes no releases at all.
func (r *mqlFirmware) toMqlReleases(deviceID string, releases []firmware.Release) (*llx.RawData, error) {
	if releases == nil {
		return llx.NilData, nil
	}
	list := make([]any, 0, len(releases))
	ids := firmwareReleaseIDs(deviceID, releases)
	for i, rel := range releases {
		flags := make([]any, len(rel.Flags))
		for j, f := range rel.Flags {
			flags[j] = f
		}
		var created *time.Time
		if rel.Created > 0 {
			created = new(time.Unix(rel.Created, 0).UTC())
		}
		mqlRel, err := CreateResource(r.MqlRuntime, "firmware.release", map[string]*llx.RawData{
			"__id":     llx.StringData(ids[i]),
			"name":     llx.StringData(rel.Name),
			"version":  llx.StringData(rel.Version),
			"summary":  llx.StringData(rel.Summary),
			"vendor":   llx.StringData(rel.Vendor),
			"remoteId": llx.StringData(rel.RemoteId),
			"created":  llx.TimeDataPtr(created),
			"flags":    llx.ArrayData(flags, types.String),
			"upgrade":  llx.BoolData(rel.Upgrade),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, mqlRel)
	}
	return llx.ArrayData(list, types.Resource("firmware.release")), nil
}

// firmwareReleaseIDs returns a resource id per release, keyed by the remote
// and version so an id names the same release whatever order fwupd lists
// them in. Two remotes can offer the same version (lvfs and a vendor
// directory); a remote listing one version twice gets a counter on the
// repeat, as firmwareDeviceIDs does for identical devices.
func firmwareReleaseIDs(deviceID string, releases []firmware.Release) []string {
	ids := make([]string, len(releases))
	seen := map[string]int{}
	for i, rel := range releases {
		id := deviceID + "/releases/" + rel.RemoteId + "/" + rel.Version
		if n := seen[id]; n > 0 {
			ids[i] = fmt.Sprintf("%s#%d", id, n)
		} else {
			ids[i] = id
		}
		seen[id]++
	}
	return ids
}

func firmwareDeviceID(deviceID, vendor, name, version string) string {
	if deviceID != "" {
		return "firmware.device/" + deviceID
	}
	return "firmware.device/" + vendor + "/" + name + "@" + version
}

// firmwareDeviceIDs returns a resource id per device. A device without a
// device ID is identified by vendor, name and version, which two identical
// devices share (two of the same USB key); a repeat gets its position among
// the repeats, so each device keeps its own resource instead of the runtime
// returning the cached first one.
func firmwareDeviceIDs(devices []firmware.Device) []string {
	ids := make([]string, len(devices))
	seen := map[string]int{}
	for i, dev := range devices {
		id := firmwareDeviceID(dev.DeviceId, dev.Vendor, dev.Name, dev.Version)
		if n := seen[id]; n > 0 {
			ids[i] = fmt.Sprintf("%s#%d", id, n)
		} else {
			ids[i] = id
		}
		seen[id]++
	}
	return ids
}

func (r *mqlFirmwareDevice) id() (string, error) {
	return r.__id, nil
}

func (r *mqlFirmwareRelease) id() (string, error) {
	return r.__id, nil
}
