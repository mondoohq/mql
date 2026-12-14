// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/javasecurity"
)

// javaSecurityFiles are the places a java.security file sits in a JVM home:
// conf/security from Java 9 on, lib/security in a Java 8 JRE, and
// jre/lib/security in a Java 8 JDK.
var javaSecurityFiles = []string{
	"conf/security/java.security",
	"lib/security/java.security",
	"jre/lib/security/java.security",
}

type mqlJavaSecurityConfigInternal struct {
	lock   sync.Mutex
	loaded bool
	cfg    *javasecurity.Config
	err    error
}

func initJavaSecurityConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		p, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in java.securityConfig initialization, it must be a string")
		}
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")
	}
	return args, nil, nil
}

func (s *mqlJavaSecurityConfig) id() (string, error) {
	return s.Path.Data, nil
}

func (s *mqlJavaSecurityConfig) file() (*mqlFile, error) {
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(s.Path.Data),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// load reads the security properties once. It returns a nil config without
// an error when the file does not exist.
func (s *mqlJavaSecurityConfig) load() (*javasecurity.Config, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded {
		return s.cfg, s.err
	}
	s.loaded = true

	p := s.Path.Data
	conn := s.MqlRuntime.Connection.(shared.Connection)
	cfg, err := javasecurity.Load(conn.FileSystem(), p, javasecurity.JavaHome(p))
	switch {
	case err == nil:
		s.cfg = cfg
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		s.err = llx.Forbidden(fmt.Errorf("cannot read the Java security properties %s: %w", p, err))
	default:
		s.err = fmt.Errorf("cannot read the Java security properties %s: %w", p, err)
	}
	return s.cfg, s.err
}

func (s *mqlJavaSecurityConfig) files() ([]any, error) {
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

func (s *mqlJavaSecurityConfig) properties() (map[string]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		s.Properties.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make(map[string]any, len(cfg.Properties))
	for k, v := range cfg.Properties {
		res[k] = v
	}
	return res, nil
}

func (s *mqlJavaSecurityConfig) algorithms(property string, field *plugin.TValue[[]any]) ([]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	v, ok := cfg.Properties[property]
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(javasecurity.SplitAlgorithms(v)), nil
}

func (s *mqlJavaSecurityConfig) tlsDisabledAlgorithms() ([]any, error) {
	return s.algorithms("jdk.tls.disabledAlgorithms", &s.TlsDisabledAlgorithms)
}

func (s *mqlJavaSecurityConfig) tlsLegacyAlgorithms() ([]any, error) {
	return s.algorithms("jdk.tls.legacyAlgorithms", &s.TlsLegacyAlgorithms)
}

func (s *mqlJavaSecurityConfig) certpathDisabledAlgorithms() ([]any, error) {
	return s.algorithms("jdk.certpath.disabledAlgorithms", &s.CertpathDisabledAlgorithms)
}

func (s *mqlJavaSecurityConfig) jarDisabledAlgorithms() ([]any, error) {
	return s.algorithms("jdk.jar.disabledAlgorithms", &s.JarDisabledAlgorithms)
}

func (s *mqlJavaSecurityConfig) providers() ([]any, error) {
	cfg, err := s.load()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		s.Providers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(javasecurity.Providers(cfg.Properties)), nil
}

func (s *mqlJavaSecurityConfigs) id() (string, error) {
	return "java.securityConfigs", nil
}

func (s *mqlJavaSecurityConfigs) paths() ([]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	if conn.Asset().Platform.IsFamily("windows") {
		var found []string
		for _, home := range javaWindowsHomes(afs) {
			for _, rel := range javaSecurityFiles {
				p := windowsPathJoin(home, strings.ReplaceAll(rel, "/", `\`))
				if ok, _ := afs.Exists(p); ok {
					found = append(found, p)
				}
			}
		}
		return stringsToAny(dedupeByRealPath(found, nil, nil)), nil
	}

	var userHomes []string
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily("darwin") {
		users, err := targetUserHomes(s.MqlRuntime)
		if err != nil {
			log.Debug().Err(err).Msg("could not list user homes for per-user JVMs")
		}
		for _, u := range users {
			userHomes = append(userHomes, u.home)
		}
	}
	found := javaSecurityCandidates(afs, userHomes)
	// Distributions keep the file under /etc and link each JVM name to it
	// (Debian's /etc/java-21-openjdk/security/java.security, Fedora's
	// /etc/java/java-21-openjdk), and version aliases such as
	// /usr/lib/jvm/default-java name a JDK that is listed as well. The JVM
	// directories are resolved in the same pass, so that the file is reported
	// under the JDK's own directory rather than an alias of it.
	homes := javaSecurityHomes(found)
	resolve := slices.Clone(found)
	for _, home := range homes {
		resolve = append(resolve, home)
	}
	slices.Sort(resolve)
	resolve = slices.Compact(resolve)
	return stringsToAny(dedupeJavaSecurityPaths(found, homes, resolveTruststorePaths(conn, resolve))), nil
}

// javaSecurityHomes maps each java.security candidate to the JVM directory it
// was found in.
func javaSecurityHomes(found []string) map[string]string {
	homes := make(map[string]string, len(found))
	for _, p := range found {
		for _, rel := range javaSecurityFiles {
			if home, ok := strings.CutSuffix(p, "/"+rel); ok {
				homes[p] = home
				break
			}
		}
	}
	return homes
}

// dedupeJavaSecurityPaths keeps one name per java.security file, preferring a
// name in a JVM directory that is not a link to another one. real maps the
// candidates and their JVM directories to the paths they resolve to.
func dedupeJavaSecurityPaths(found []string, homes map[string]string, real map[string]string) []string {
	linked := map[string]bool{}
	for p, home := range homes {
		if r, ok := real[home]; ok && r != home {
			linked[p] = true
		}
	}
	return dedupeByRealPath(found, real, linked)
}

// javaSecurityCandidates returns the java.security files of the JVM homes,
// including those under userHomes, in no particular order.
func javaSecurityCandidates(afs *afero.Afero, userHomes []string) []string {
	found := map[string]struct{}{}
	for _, home := range javaHomeCandidates(afs, userHomes) {
		for _, rel := range javaSecurityFiles {
			p := path.Join(home, rel)
			if ok, _ := afs.Exists(p); ok {
				found[p] = struct{}{}
			}
		}
	}
	res := make([]string, 0, len(found))
	for p := range found {
		res = append(res, p)
	}
	return res
}

func (s *mqlJavaSecurityConfigs) list(paths []any) ([]any, error) {
	res := make([]any, 0, len(paths))
	for i := range paths {
		p, ok := paths[i].(string)
		if !ok {
			continue
		}
		raw, err := CreateResource(s.MqlRuntime, "java.securityConfig", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, raw)
	}
	return res, nil
}
