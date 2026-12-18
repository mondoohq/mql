// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/opensslcnf"
)

// opensslConfPaths are the places OpenSSL builds keep openssl.cnf (their
// OPENSSLDIR), the first that exists being read. Red Hat's comes first,
// since Fedora and RHEL 9 also link /etc/ssl/openssl.cnf to it.
var opensslConfPaths = []string{
	// RHEL, Fedora, Amazon Linux, and their rebuilds
	"/etc/pki/tls/openssl.cnf",
	// Debian and Ubuntu (which link /usr/lib/ssl/openssl.cnf here), Alpine,
	// SUSE, Arch, FreeBSD's base system
	"/etc/ssl/openssl.cnf",
	"/usr/lib/ssl/openssl.cnf",
	// OpenSSL built from source with its default prefix
	"/usr/local/ssl/openssl.cnf",
	// FreeBSD's security/openssl ports
	"/usr/local/etc/ssl/openssl.cnf",
	// Homebrew's openssl@3 on Apple Silicon and Intel Macs
	"/opt/homebrew/etc/openssl@3/openssl.cnf",
	"/usr/local/etc/openssl@3/openssl.cnf",
}

type mqlOpensslConfInternal struct {
	lock   sync.Mutex
	loaded bool
	cfg    *opensslcnf.Config
	err    error
}

func initOpensslConf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		p, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in openssl.conf initialization, it must be a string")
		}
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")
		delete(args, "path")
	}
	return args, nil, nil
}

func (s *mqlOpensslConf) id() (string, error) {
	f := s.GetFile()
	if f.Error != nil {
		return "", f.Error
	}
	return f.Data.Path.Data, nil
}

func (s *mqlOpensslConf) file() (*mqlFile, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	p := findOpensslConf(conn.FileSystem())
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// findOpensslConf returns the first of opensslConfPaths that exists, or the
// first of them when none does.
func findOpensslConf(fsys afero.Fs) string {
	for _, p := range opensslConfPaths {
		if _, err := fsys.Stat(p); err == nil {
			return p
		}
	}
	return opensslConfPaths[0]
}

// load parses the configuration once. It returns a nil config without an
// error when the file does not exist.
func (s *mqlOpensslConf) load() (*opensslcnf.Config, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded {
		return s.cfg, s.err
	}
	s.loaded = true

	f := s.GetFile()
	if f.Error != nil {
		s.err = f.Error
		return nil, s.err
	}
	p := f.Data.Path.Data
	conn := s.MqlRuntime.Connection.(shared.Connection)
	cfg, err := opensslcnf.Load(conn.FileSystem(), p)
	switch {
	case err == nil:
		s.cfg = cfg
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		s.err = llx.Forbidden(fmt.Errorf("cannot read the OpenSSL configuration %s: %w", p, err))
	default:
		s.err = fmt.Errorf("cannot read the OpenSSL configuration %s: %w", p, err)
	}
	return s.cfg, s.err
}

func (s *mqlOpensslConf) files() ([]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		s.Files.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(cfg.Files))
	for _, p := range cfg.Files {
		f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

func (s *mqlOpensslConf) sections() (map[string]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		s.Sections.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return opensslSectionsToDict(cfg), nil
}

func opensslSectionsToDict(cfg *opensslcnf.Config) map[string]any {
	res := make(map[string]any, len(cfg.Sections))
	for _, sec := range cfg.Sections {
		values := make(map[string]any, len(sec.Values))
		for _, v := range sec.Values {
			values[v.Name] = v.Value
		}
		res[sec.Name] = values
	}
	return res
}

func (s *mqlOpensslConf) systemDefaultSection() (string, error) {
	cfg, err := s.load()
	if err != nil {
		return "", err
	}
	if sec := systemDefaultOf(cfg); sec != nil {
		return sec.Name, nil
	}
	s.SystemDefaultSection.State = plugin.StateIsSet | plugin.StateIsNull
	return "", nil
}

func systemDefaultOf(cfg *opensslcnf.Config) *opensslcnf.Section {
	if cfg == nil {
		return nil
	}
	return cfg.SystemDefault()
}

func (s *mqlOpensslConf) systemDefault() (map[string]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		s.SystemDefault.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := map[string]any{}
	if sec := cfg.SystemDefault(); sec != nil {
		for _, v := range sec.Values {
			res[v.Name] = v.Value
		}
	}
	return res, nil
}

// command returns a system_default command as a TLS connection applies it,
// and whether any command sets it.
func (s *mqlOpensslConf) command(name string) (string, bool, error) {
	cfg, err := s.load()
	if err != nil {
		return "", false, err
	}
	v, ok := opensslcnf.Command(systemDefaultOf(cfg), name)
	return v, ok, nil
}

func (s *mqlOpensslConf) stringCommand(name string, field *plugin.TValue[string]) (string, error) {
	v, ok, err := s.command(name)
	if err != nil {
		return "", err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (s *mqlOpensslConf) listCommand(name string, split func(string) []string, field *plugin.TValue[[]any]) ([]any, error) {
	v, ok, err := s.command(name)
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(split(v)), nil
}

func (s *mqlOpensslConf) minProtocol() (string, error) {
	return s.stringCommand("MinProtocol", &s.MinProtocol)
}

func (s *mqlOpensslConf) maxProtocol() (string, error) {
	return s.stringCommand("MaxProtocol", &s.MaxProtocol)
}

func (s *mqlOpensslConf) cipherString() (string, error) {
	return s.stringCommand("CipherString", &s.CipherString)
}

func (s *mqlOpensslConf) ciphersuites() ([]any, error) {
	return s.listCommand("Ciphersuites", opensslcnf.SplitList, &s.Ciphersuites)
}

func (s *mqlOpensslConf) groups() ([]any, error) {
	return s.listCommand("Groups", opensslcnf.SplitGroups, &s.Groups)
}

func (s *mqlOpensslConf) signatureAlgorithms() ([]any, error) {
	return s.listCommand("SignatureAlgorithms", opensslcnf.SplitSignatureAlgorithms, &s.SignatureAlgorithms)
}
