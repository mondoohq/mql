// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/logindefs"
)

func initLogindefs(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in logindefs initialization, it must be a string")
		}

		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")
		delete(args, "path")
	}

	return args, nil, nil
}

const (
	defaultLoginDefsConfig = "/etc/login.defs"
	vendorLoginDefsConfig  = "/usr/etc/login.defs"
)

func (s *mqlLogindefs) id() (string, error) {
	file := s.GetFile()
	if file.Data == nil {
		return "", errors.New("no file for logindefs")
	}
	return file.Data.Path.Data, nil
}

func (s *mqlLogindefs) file() (*mqlFile, error) {
	path := defaultLoginDefsConfig
	if conn, ok := s.MqlRuntime.Connection.(shared.Connection); ok {
		path = resolveVendorConfigPath(conn.FileSystem(), defaultLoginDefsConfig)
	}

	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// borrowed from ssh resource
func (s *mqlLogindefs) content(file *mqlFile) (string, error) {
	c := file.GetContent()
	return c.Data, c.Error
}

func (s *mqlLogindefs) params(content string) (map[string]any, error) {
	params := logindefs.Parse(strings.NewReader(content))

	paths, err := s.dropIns()
	if err != nil {
		return nil, err
	}
	// A login.defs that does not exist reads as empty content. With no
	// drop-ins to apply there is nothing to read, which is not the same as a
	// login.defs that sets nothing.
	if len(paths) == 0 {
		if err := s.mainFileMissing(); err != nil {
			return nil, err
		}
	} else {
		layers, err := s.dropInParams(paths)
		if err != nil {
			return nil, err
		}
		params = logindefs.Overlay(append([]map[string]string{params}, layers...)...)
	}

	res := make(map[string]any, len(params))
	for k, v := range params {
		res[k] = v
	}
	return res, nil
}

// mainFileMissing returns an error naming the login.defs file when it does not
// exist, NotFound under structured errors, and nil when it exists.
func (s *mqlLogindefs) mainFileMissing() error {
	file := s.GetFile()
	if file.Error != nil {
		return file.Error
	}
	if file.Data == nil {
		return errors.New("no file for logindefs")
	}
	// file.content is null, without an error, only for a file that does not
	// exist.
	content := file.Data.GetContent()
	if content.Error != nil {
		return classifyFsError(content.Error)
	}
	if !content.IsNull() {
		return nil
	}
	err := fmt.Errorf("logindefs file %s does not exist", file.Data.Path.Data)
	if plugin.StructuredErrors() {
		err = llx.NotFound(err)
	}
	return err
}

// dropIns lists the login.defs drop-ins the shadow tools apply after the
// system login.defs, in order. None for a login.defs passed by path.
func (s *mqlLogindefs) dropIns() ([]string, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, nil
	}
	file := s.GetFile()
	if file.Data == nil || !isSystemLoginDefs(file.Data.Path.Data) {
		return nil, nil
	}
	platform := conn.Asset().GetPlatform()
	fs := conn.FileSystem()
	suse := platform != nil && platform.IsFamily("suse")
	// Whether shadow reads drop-ins depends on its build. Probe useradd only
	// when there is a drop-in directory.
	econf := false
	if fs != nil && loginDefsHasDropInDir(fs, suse) {
		links, found := logindefs.ShadowLinksLibeconf(fs)
		econf = links
		if suse && !found {
			// Nothing to probe (a minimal image without useradd): SUSE's
			// shadow links libeconf from SLES 15 on, so decide by release.
			econf = !suseShadowPredatesLibeconf(platform.Name, platform.Version)
		}
	}
	mode := loginDefsDropInMode(platform, file.Data.Path.Data, econf)
	if mode == loginDefsNoDropIns {
		return nil, nil
	}
	return loginDefsDropInPaths(fs, mode == loginDefsVendorAndEtcDropIns)
}

// suseShadowPredatesLibeconf reports whether a SUSE release ships a shadow
// that does not link libeconf and so reads /etc/login.defs alone: SLES 12
// (shadow 4.2.1) and openSUSE releases built from it (Leap 42, openSUSE 13
// and older). Other names, and versions that don't parse, report false.
// Tumbleweed versions are snapshot dates.
func suseShadowPredatesLibeconf(name string, version string) bool {
	majorStr, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil {
		return false
	}
	switch name {
	case "sles", "sled":
		return major < 15
	case "opensuse", "opensuse-leap":
		return major == 42 || major < 15
	}
	return false
}

// loginDefsDropIns says which login.defs.d directories the shadow tools read
// after the main login.defs.
type loginDefsDropIns int

const (
	// loginDefsNoDropIns: login.defs is read alone.
	loginDefsNoDropIns loginDefsDropIns = iota
	// loginDefsEtcDropIns: /etc/login.defs.d only. shadow built with libeconf
	// but without a vendor directory: RHEL 10, CentOS Stream 10, AlmaLinux 10
	// and Fedora 44 apply /etc/login.defs.d/*.defs and ignore
	// /usr/etc/login.defs.d, even when /usr/etc/login.defs exists.
	loginDefsEtcDropIns
	// loginDefsVendorAndEtcDropIns: /usr/etc/login.defs.d (when the vendor
	// login.defs exists), then /etc/login.defs.d. SUSE builds shadow with
	// libeconf and a vendor directory from SLES 15 on.
	loginDefsVendorAndEtcDropIns
)

func isSystemLoginDefs(mainPath string) bool {
	return mainPath == defaultLoginDefsConfig || mainPath == vendorLoginDefsConfig
}

// loginDefsHasDropInDir reports whether a login.defs.d directory the shadow
// tools could read exists: /etc/login.defs.d, and on SUSE also
// /usr/etc/login.defs.d.
func loginDefsHasDropInDir(fs afero.Fs, suse bool) bool {
	if _, err := fs.Stat(logindefs.EtcDropInDir); err == nil {
		return true
	}
	if !suse {
		return false
	}
	_, err := fs.Stat(logindefs.VendorDropInDir)
	return err == nil
}

// loginDefsDropInMode picks the drop-in directories the shadow tools read on
// top of mainPath. econf says whether useradd links libeconf. Debian and
// Ubuntu (through shadow 4.17), RHEL 7 to 9 and SLES 12 (shadow 4.2.1) do
// not, so their useradd reads login.defs alone even when a login.defs.d
// directory exists. Drop-ins only extend the system login.defs, never a file
// passed by path.
func loginDefsDropInMode(platform *inventory.Platform, mainPath string, econf bool) loginDefsDropIns {
	if !isSystemLoginDefs(mainPath) || !econf {
		return loginDefsNoDropIns
	}
	if platform != nil && platform.IsFamily("suse") {
		return loginDefsVendorAndEtcDropIns
	}
	return loginDefsEtcDropIns
}

// loginDefsDropInPaths lists the login.defs drop-ins in the order shadow
// applies them. The vendor drop-in directory is read only when withVendor is
// set and the vendor login.defs exists: SLES 15 and Leap 15 build shadow
// without a vendor directory and ignore /usr/etc/login.defs.d.
func loginDefsDropInPaths(fs afero.Fs, withVendor bool) ([]string, error) {
	if fs == nil {
		return nil, nil
	}

	var vendorNames []string
	if withVendor {
		if _, err := fs.Stat(vendorLoginDefsConfig); err == nil {
			names, err := loginDefsDropInNames(fs, logindefs.VendorDropInDir)
			if err != nil {
				return nil, err
			}
			vendorNames = names
		}
	}
	etcNames, err := loginDefsDropInNames(fs, logindefs.EtcDropInDir)
	if err != nil {
		return nil, err
	}
	return logindefs.DropInPaths(vendorNames, etcNames), nil
}

// dropInParams parses the login.defs drop-ins at paths, in order.
func (s *mqlLogindefs) dropInParams(paths []string) ([]map[string]string, error) {
	var layers []map[string]string
	for _, p := range paths {
		content, err := s.readDropIn(p)
		if err != nil {
			return nil, err
		}
		layers = append(layers, logindefs.Parse(strings.NewReader(content)))
	}
	return layers, nil
}

// readDropIn reads the login.defs drop-in at p.
func (s *mqlLogindefs) readDropIn(p string) (string, error) {
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return "", err
	}
	content := f.(*mqlFile).GetContent()
	if content.Error != nil {
		return "", fmt.Errorf("failed to read %s: %w", p, content.Error)
	}
	return content.Data, nil
}

// loginDefsDropInNames lists the entries of dir that are not directories. A missing directory has
// no drop-ins; one that cannot be read is an error, since its files may change
// the effective settings.
func loginDefsDropInNames(fs afero.Fs, dir string) ([]string, error) {
	entries, err := afero.ReadDir(fs, dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to list %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}
