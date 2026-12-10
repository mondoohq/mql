// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/wireguard"
	"go.mondoo.com/mql/types"
)

// wgShowCommand prints the running interfaces. Any WG_HIDE_KEYS value other
// than "never" makes wg print "(hidden)" for private and preshared keys, so
// no secret reaches the command's output.
const wgShowCommand = "WG_HIDE_KEYS=always wg show all"

// wireguardConfigDirs are the directories wg-quick looks for <name>.conf in:
// /etc/wireguard on Linux, and also the two Homebrew prefixes on macOS.
var wireguardConfigDirs = []string{"/etc/wireguard", "/usr/local/etc/wireguard", "/opt/homebrew/etc/wireguard"}

func (w *mqlWireguard) id() (string, error) {
	return "wireguard", nil
}

func (w *mqlWireguard) interfaces() ([]any, error) {
	conn, ok := w.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, llx.NotApplicable(errors.New("running WireGuard interfaces need a running system, and this connection cannot run commands"))
	}
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily(inventory.FAMILY_WINDOWS) {
		return nil, errors.New("running WireGuard interfaces are not read on Windows")
	}

	cmd, err := runSbinCommand(w.MqlRuntime, wgShowCommand)
	if err != nil {
		return nil, err
	}
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	stderr := cmd.GetStderr().Data
	if isCommandNotFound(exit.Data, stderr) {
		names, err := wireguardInterfacesWithoutTools(conn)
		if err != nil {
			return nil, err
		}
		if len(names) > 0 {
			return nil, fmt.Errorf("wg is not installed, and it is needed to read the WireGuard interfaces %s", strings.Join(names, ", "))
		}
		return []any{}, nil
	}
	if exit.Data != 0 {
		err := fmt.Errorf("%s failed (exit %d): %s", wgShowCommand, exit.Data, strings.TrimSpace(stderr))
		if isWgPermissionError(stderr) {
			return nil, llx.Forbidden(fmt.Errorf("%w (reading WireGuard interfaces needs root)", err))
		}
		return nil, err
	}

	ifaces, err := wireguard.ParseShow(cmd.GetStdout().Data)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	res := make([]any, 0, len(ifaces))
	for _, iface := range ifaces {
		obj, err := newWireguardInterface(w.MqlRuntime, "wireguard.interface/running/"+iface.Name, iface, "")
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// isWgPermissionError reports whether wg could not read an interface because
// the scan is not root: "Unable to access interface: Operation not
// permitted" on Linux, "Permission denied" for a userspace interface's socket.
func isWgPermissionError(stderr string) bool {
	return strings.Contains(stderr, "Operation not permitted") || strings.Contains(stderr, "Permission denied")
}

// wireguardInterfacesWithoutTools returns the WireGuard interfaces a system
// has when wg is not installed: on Linux the network devices whose uevent
// names the wireguard device type, elsewhere the control sockets of
// userspace implementations in /var/run/wireguard.
func wireguardInterfacesWithoutTools(conn shared.Connection) ([]string, error) {
	afs := &afero.Afero{Fs: conn.FileSystem()}
	var names []string
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily(inventory.FAMILY_LINUX) {
		entries, err := afs.ReadDir("/sys/class/net")
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		for _, e := range entries {
			uevent, err := afs.ReadFile("/sys/class/net/" + e.Name() + "/uevent")
			if err != nil {
				continue
			}
			if wireguard.IsWireguardUevent(string(uevent)) {
				names = append(names, e.Name())
			}
		}
		return names, nil
	}
	entries, err := afs.ReadDir("/var/run/wireguard")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil, llx.Forbidden(fmt.Errorf("cannot list /var/run/wireguard: %w", err))
		}
		return nil, err
	}
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".sock"); ok {
			names = append(names, name)
		}
	}
	return names, nil
}

func (w *mqlWireguard) configurations() ([]any, error) {
	conn, ok := w.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("wireguard: unsupported connection")
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	res := []any{}
	for _, dir := range wireguardConfigDirs {
		entries, err := afs.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, fs.ErrPermission) {
				return nil, llx.Forbidden(fmt.Errorf("cannot list %s: %w", dir, err))
			}
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			name, ok := strings.CutSuffix(e.Name(), ".conf")
			if !ok || e.IsDir() {
				continue
			}
			p := path.Join(dir, e.Name())
			// Read directly, not through the file resource: the file holds
			// the private key, which must not end up in a field's cache.
			content, err := afs.ReadFile(p)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) || errors.Is(err, os.ErrPermission) {
					return nil, llx.Forbidden(fmt.Errorf("cannot read %s: %w", p, err))
				}
				return nil, err
			}
			iface, err := wireguard.ParseConfig(name, string(content))
			if err != nil {
				return nil, llx.MalformedData(err)
			}
			obj, err := newWireguardInterface(w.MqlRuntime, "wireguard.interface/"+p, iface, p)
			if err != nil {
				return nil, err
			}
			res = append(res, obj)
		}
	}
	return res, nil
}

type mqlWireguardInterfaceInternal struct {
	iface wireguard.Interface
	// path is the configuration file, "" for a running interface.
	path string
}

func newWireguardInterface(runtime *plugin.Runtime, id string, iface wireguard.Interface, configPath string) (*mqlWireguardInterface, error) {
	obj, err := CreateResource(runtime, "wireguard.interface", map[string]*llx.RawData{
		"__id": llx.StringData(id),
		"name": llx.StringData(iface.Name),
	})
	if err != nil {
		return nil, err
	}
	r := obj.(*mqlWireguardInterface)
	r.iface = iface
	r.path = configPath
	return r, nil
}

func (w *mqlWireguardInterface) file() (*mqlFile, error) {
	if w.path == "" {
		w.File.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(w.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(w.path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (w *mqlWireguardInterface) listenPort() (int64, error) {
	if w.iface.ListenPort == 0 {
		w.ListenPort.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return w.iface.ListenPort, nil
}

func (w *mqlWireguardInterface) publicKey() (string, error) {
	if w.iface.PublicKey == "" {
		w.PublicKey.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return w.iface.PublicKey, nil
}

func (w *mqlWireguardInterface) peers() ([]any, error) {
	res := make([]any, 0, len(w.iface.Peers))
	for i, p := range w.iface.Peers {
		allowed := make([]any, len(p.AllowedIPs))
		for j, ip := range p.AllowedIPs {
			allowed[j] = ip
		}
		// The index: a configuration file can list the same peer twice.
		obj, err := CreateResource(w.MqlRuntime, "wireguard.peer", map[string]*llx.RawData{
			"__id":            llx.StringData(w.__id + "/peer/" + strconv.Itoa(i)),
			"publicKey":       llx.StringData(p.PublicKey),
			"hasPresharedKey": llx.BoolData(p.HasPresharedKey),
			"allowedIps":      llx.ArrayData(allowed, types.String),
		})
		if err != nil {
			return nil, err
		}
		peer := obj.(*mqlWireguardPeer)
		peer.endpointValue = p.Endpoint
		res = append(res, peer)
	}
	return res, nil
}

type mqlWireguardPeerInternal struct {
	endpointValue string
}

func (p *mqlWireguardPeer) endpoint() (string, error) {
	if p.endpointValue == "" {
		p.Endpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return p.endpointValue, nil
}
