// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/fstab"
)

func initFstab(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		p, ok := x.Value.(string)
		if !ok || p == "" {
			p = defaultFstabPath(runtime)
		}

		f, err := CreateResource(runtime, "fstab", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, nil, err
		}
		args["path"] = llx.StringData(p)
		return args, f, nil
	}

	args["path"] = llx.StringData(defaultFstabPath(runtime))
	return args, nil, nil
}

// defaultFstabPath is the static mount table of the scanned platform:
// /etc/vfstab on Solaris, /etc/fstab everywhere else.
func defaultFstabPath(runtime *plugin.Runtime) string {
	if runtime != nil {
		if conn, ok := runtime.Connection.(shared.Connection); ok {
			if a := conn.Asset(); a != nil && a.Platform != nil && a.Platform.Name == "solaris" {
				return "/etc/vfstab"
			}
		}
	}
	return "/etc/fstab"
}

// id keys the resource on the file it reads. Without it every fstab shares
// the empty cache key, so `fstab("/a")` and `fstab("/b")` resolve to whichever
// one was built first.
func (f *mqlFstab) id() (string, error) {
	return "fstab:" + f.Path.Data, nil
}

func (f *mqlFstab) entries() ([]any, error) {
	conn, ok := f.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("wrong connection type")
	}

	afs := conn.FileSystem()
	if afs == nil {
		return nil, errors.New("filesystem not available")
	}

	fstabFile, err := afs.Open(f.GetPath().Data)
	if err != nil {
		// No fstab means no static mounts: most container images, distroless
		// images, and macOS ship without one. The connection's virtual
		// filesystem may not return *os.PathError, so match the wrapped
		// sentinel rather than using os.IsNotExist.
		if errors.Is(err, fs.ErrNotExist) {
			return []any{}, nil
		}
		return nil, err
	}
	defer fstabFile.Close()

	parse := fstab.Parse
	if path.Base(f.GetPath().Data) == "vfstab" {
		parse = fstab.ParseVfstab
	}
	entries, err := parse(fstabFile)
	if err != nil {
		return nil, err
	}

	resources := []any{}
	for _, entry := range entries {
		resource, err := CreateResource(f.MqlRuntime, "fstab.entry", map[string]*llx.RawData{
			"device":     llx.StringData(entry.Device),
			"mountpoint": llx.StringData(entry.Mountpoint),
			"fstype":     llx.StringData(entry.Fstype),
			"options":    llx.StringData(strings.Join(entry.Options, ",")),
			"dump":       llx.IntData(entry.Dump),
			"fsck":       llx.IntData(entry.Fsck),
		})
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}

	return resources, nil
}

func (e *mqlFstabEntry) id() (string, error) {
	// The device alone is not unique: "tmpfs /tmp" and "tmpfs /dev/shm" are both
	// ordinary fstab rows, as are two swap devices that both mount at "none".
	// Sharing an __id makes the runtime serve the first entry for every
	// collision, so the later rows vanish from the list entirely. A mount point
	// appears at most once, so device plus mount point is unique.
	return e.Device.Data + " " + e.Mountpoint.Data, nil
}
