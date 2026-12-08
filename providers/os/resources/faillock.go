// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/faillock"
	"go.mondoo.com/mql/types"
)

// faillockModuleDirs are the directories Linux-PAM installs its modules in:
// lib64 on the RPM distributions, the multiarch directories on Debian and
// Ubuntu, and lib elsewhere.
var faillockModuleDirs = []string{
	"/usr/lib64/security",
	"/lib64/security",
	"/usr/lib/x86_64-linux-gnu/security",
	"/lib/x86_64-linux-gnu/security",
	"/usr/lib/aarch64-linux-gnu/security",
	"/lib/aarch64-linux-gnu/security",
	"/usr/lib/arm-linux-gnueabihf/security",
	"/usr/lib/i386-linux-gnu/security",
	"/usr/lib/powerpc64le-linux-gnu/security",
	"/usr/lib/s390x-linux-gnu/security",
	"/usr/lib/riscv64-linux-gnu/security",
	"/usr/lib/security",
	"/lib/security",
}

// maxFaillockModuleSize bounds the read of the module binary, which is about
// 70 KB.
const maxFaillockModuleSize = 8 << 20

type mqlFaillockInternal struct {
	lock        sync.Mutex
	looked      bool
	build       faillock.Build
	defaultPath string
	configCache map[string]faillockConfig
}

// faillockConfig is one configuration file read on top of the defaults.
type faillockConfig struct {
	settings *faillock.Settings
	exists   bool
}

func (s *mqlFaillock) id() (string, error) {
	return "faillock", nil
}

func (s *mqlFaillock) fs() (afero.Fs, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("faillock requires a connection with a file system")
	}
	return conn.FileSystem(), nil
}

// lookup reads the paths compiled into pam_faillock and picks the file it
// reads without conf=, once. Called with s.lock held.
func (s *mqlFaillock) lookup() error {
	if s.looked {
		return nil
	}
	fs, err := s.fs()
	if err != nil {
		return err
	}
	build, err := readFaillockBuild(fs)
	if err != nil {
		return err
	}
	p, err := faillockDefaultFile(fs, build)
	if err != nil {
		return err
	}
	s.build, s.defaultPath, s.looked = build, p, true
	return nil
}

// defaultFile is the file pam_faillock reads without conf=: the /etc one, or
// the vendor one when only that exists.
func (s *mqlFaillock) defaultFile() (string, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if err := s.lookup(); err != nil {
		return "", err
	}
	return s.defaultPath, nil
}

// readFaillockBuild reads the paths compiled into the first pam_faillock
// module found. Without one, it returns the documented paths.
func readFaillockBuild(fs afero.Fs) (faillock.Build, error) {
	for _, dir := range faillockModuleDirs {
		p := dir + "/pam_faillock.so"
		ok, err := regularFileExists(fs, p)
		if err != nil {
			return faillock.Build{}, err
		}
		if !ok {
			continue
		}
		f, err := fs.Open(p)
		if err != nil {
			return faillock.Build{}, fmt.Errorf("failed to read %s: %w", p, err)
		}
		data, err := io.ReadAll(io.LimitReader(f, maxFaillockModuleSize))
		f.Close()
		if err != nil {
			return faillock.Build{}, fmt.Errorf("failed to read %s: %w", p, err)
		}
		return faillock.ReadBuild(data), nil
	}
	return faillock.Build{Dir: faillock.DefaultDir, VendorFile: faillock.VendorFile}, nil
}

// faillockDefaultFile picks the configuration file pam_faillock reads when
// its line has no conf= argument: DefaultFile, or the vendor file of the build
// when only that one exists.
func faillockDefaultFile(fs afero.Fs, build faillock.Build) (string, error) {
	ok, err := regularFileExists(fs, faillock.DefaultFile)
	if err != nil || ok || build.VendorFile == "" {
		return faillock.DefaultFile, err
	}
	ok, err = regularFileExists(fs, build.VendorFile)
	if err != nil {
		return "", err
	}
	if ok {
		return build.VendorFile, nil
	}
	return faillock.DefaultFile, nil
}

// readFaillockConfig applies the configuration file p to the defaults. A
// missing file leaves the defaults.
func readFaillockConfig(fs afero.Fs, p string, dir string) (faillockConfig, error) {
	settings := faillock.New(dir)
	ok, err := regularFileExists(fs, p)
	if err != nil {
		return faillockConfig{}, err
	}
	if !ok {
		return faillockConfig{settings: settings}, nil
	}
	f, err := fs.Open(p)
	if err != nil {
		return faillockConfig{}, fmt.Errorf("failed to read %s: %w", p, err)
	}
	defer f.Close()
	if err := settings.Apply(f); err != nil {
		return faillockConfig{}, fmt.Errorf("failed to read %s: %w", p, err)
	}
	return faillockConfig{settings: settings, exists: true}, nil
}

// config reads the configuration file p once.
func (s *mqlFaillock) config(p string) (faillockConfig, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if c, ok := s.configCache[p]; ok {
		return c, nil
	}
	if err := s.lookup(); err != nil {
		return faillockConfig{}, err
	}
	fs, err := s.fs()
	if err != nil {
		return faillockConfig{}, err
	}
	c, err := readFaillockConfig(fs, p, s.build.Dir)
	if err != nil {
		return faillockConfig{}, err
	}
	if s.configCache == nil {
		s.configCache = map[string]faillockConfig{}
	}
	s.configCache[p] = c
	return c, nil
}

func (s *mqlFaillock) file() (*mqlFile, error) {
	p, err := s.defaultFile()
	if err != nil {
		return nil, err
	}
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (s *mqlFaillock) settings(file *mqlFile) (*mqlFaillockSettings, error) {
	p, err := s.defaultFile()
	if err != nil {
		return nil, err
	}
	c, err := s.config(p)
	if err != nil {
		return nil, err
	}
	if !c.exists {
		pam := s.GetPam()
		if pam.Error != nil {
			return nil, pam.Error
		}
		if len(pam.Data) == 0 {
			s.Settings.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
	}
	return newFaillockSettings(s.MqlRuntime, "faillock.settings", c.settings)
}

func (s *mqlFaillock) pam() ([]any, error) {
	obj, err := CreateResource(s.MqlRuntime, "pam.conf", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	conf := obj.(*mqlPamConf)
	exists := conf.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		return []any{}, nil
	}
	entries := conf.GetEntries()
	if entries.Error != nil {
		return nil, entries.Error
	}

	// a file another one links to is read once, under the link's name
	aliases := conf.pamAliasTargets()
	services := make([]string, 0, len(entries.Data))
	for service := range entries.Data {
		if aliases[service] {
			continue
		}
		services = append(services, service)
	}
	sort.Strings(services)

	defaultPath, err := s.defaultFile()
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, service := range services {
		list, _ := entries.Data[service].([]any)
		for _, raw := range list {
			entry, ok := raw.(*mqlPamConfServiceEntry)
			if !ok || !isFaillockModule(entry.Module.Data) {
				continue
			}
			args := make([]string, 0, len(entry.Options.Data))
			for _, o := range entry.Options.Data {
				if str, ok := o.(string); ok {
					args = append(args, str)
				}
			}

			cfg := defaultPath
			if c, ok := faillock.ConfFile(args); ok {
				cfg = c
			}
			base, err := s.config(cfg)
			if err != nil {
				return nil, err
			}
			settings := base.settings.Clone()
			for _, a := range args {
				settings.ApplyArgument(a)
			}

			id := "faillock.pamModule/" + service + "/" + strconv.FormatInt(entry.LineNumber.Data, 10)
			fs, err := newFaillockSettings(s.MqlRuntime, id, settings)
			if err != nil {
				return nil, err
			}
			file, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(cfg)})
			if err != nil {
				return nil, err
			}
			mod, err := CreateResource(s.MqlRuntime, "faillock.pamModule", map[string]*llx.RawData{
				"__id":       llx.StringData(id),
				"service":    llx.StringData(service),
				"lineNumber": llx.IntData(entry.LineNumber.Data),
				"pamType":    llx.StringData(entry.PamType.Data),
				"control":    llx.StringData(entry.Control.Data),
				"arguments":  llx.ArrayData(llx.TArr2Raw(args), types.String),
				"file":       llx.ResourceData(file, "file"),
				"settings":   llx.ResourceData(fs, "faillock.settings"),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mod)
		}
	}
	return res, nil
}

// isFaillockModule reports whether a PAM module path names pam_faillock, with
// or without a directory.
func isFaillockModule(module string) bool {
	return path.Base(module) == "pam_faillock.so"
}

func newFaillockSettings(runtime *plugin.Runtime, id string, s *faillock.Settings) (*mqlFaillockSettings, error) {
	params := make(map[string]any, len(s.Params))
	for k, v := range s.Params {
		params[k] = v
	}
	res, err := CreateResource(runtime, "faillock.settings", map[string]*llx.RawData{
		"__id":           llx.StringData(id),
		"params":         llx.MapData(params, types.String),
		"deny":           llx.IntData(s.Deny),
		"failInterval":   llx.IntData(s.FailInterval),
		"unlockTime":     llx.IntData(s.UnlockTime),
		"rootUnlockTime": llx.IntData(s.RootUnlockTime()),
		"evenDenyRoot":   llx.BoolData(s.EvenDenyRoot),
		"dir":            llx.StringData(s.Dir),
		"audit":          llx.BoolData(s.Audit),
		"silent":         llx.BoolData(s.Silent),
		"noLogInfo":      llx.BoolData(s.NoLogInfo),
		"localUsersOnly": llx.BoolData(s.LocalUsersOnly),
		"nodelay":        llx.BoolData(s.NoDelay),
		"adminGroup":     llx.StringData(s.AdminGroup),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFaillockSettings), nil
}

// initFaillockSettings makes `faillock.settings` queried by its own path the
// settings of the configuration file, which the field of the same name
// returns.
func initFaillockSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	obj, err := CreateResource(runtime, "faillock", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	settings := obj.(*mqlFaillock).GetSettings()
	if settings.Error != nil {
		return nil, nil, settings.Error
	}
	return nil, settings.Data, nil
}
