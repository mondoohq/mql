// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"debug/buildinfo"
	"errors"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/traefik"
	"go.mondoo.com/mql/types"
)

// ======================================================================
// traefik: version
// ======================================================================

// traefikBinaries are where release archives, packages, Homebrew and the
// official container image put the traefik binary.
var traefikBinaries = []string{
	"/usr/local/bin/traefik",
	"/usr/bin/traefik",
	"/usr/sbin/traefik",
	"/opt/homebrew/bin/traefik",
}

func (t *mqlTraefik) version() (string, error) {
	conn := t.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	var candidates []string
	if start, ok := findTraefikStart(t.MqlRuntime, afs); ok {
		// The running binary, which can be in a container or deleted since.
		if start.pid > 0 {
			candidates = append(candidates, "/proc/"+strconv.Itoa(start.pid)+"/exe")
		}
		if path.IsAbs(start.argv0) {
			candidates = append(candidates, start.resolve(start.argv0))
		}
	}
	candidates = append(candidates, traefikBinaries...)
	for _, p := range candidates {
		if v := traefikBinaryVersion(afs, p); v != "" {
			return v, nil
		}
	}

	// A binary that is not a Go module build (or carries no build
	// information) still answers `traefik version` where commands run.
	if cmd, err := conn.RunCommand("traefik version"); err == nil && cmd.ExitStatus == 0 {
		if out, err := io.ReadAll(cmd.Stdout); err == nil {
			if v := traefik.ParseVersionOutput(string(out)); v != "" {
				return v, nil
			}
		}
	}

	t.Version = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
	return "", nil
}

// traefikBinaryVersion returns the version in the Go build information of a
// traefik binary, "" when the file is not a Traefik build or carries none.
func traefikBinaryVersion(afs *afero.Afero, p string) string {
	// The path can come from a process's command line, which its owner
	// chooses: never open a FIFO or device, which would block or never end.
	// A followed symlink can keep its link bit, as the stat of an ssh scan
	// does for /proc/<pid>/exe, so the check is on what it must not be.
	st, err := afs.Stat(p)
	if err != nil {
		return ""
	}
	if !traefikReadableBinary(st.Mode()) {
		log.Debug().Str("path", p).Str("mode", st.Mode().String()).Msg("traefik> not reading a binary that is not a file")
		return ""
	}
	f, err := afs.Open(p)
	if err != nil {
		log.Debug().Err(err).Str("path", p).Msg("traefik> cannot open binary")
		return ""
	}
	defer f.Close()
	info, err := buildinfo.Read(f)
	if err != nil {
		log.Debug().Err(err).Str("path", p).Msg("traefik> cannot read the build information of the binary")
		return ""
	}
	return traefik.ModuleVersion(info.Main.Path, info.Main.Version)
}

// traefikReadableBinary reports whether a file with this mode can be read to
// its end without blocking: not a directory, FIFO, socket or device.
func traefikReadableBinary(m fs.FileMode) bool {
	return m&(fs.ModeDir|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice|fs.ModeIrregular) == 0
}

// ======================================================================
// traefik.config: loading
// ======================================================================

type mqlTraefikConfigInternal struct {
	lock   sync.Mutex
	loaded bool
	err    error

	// present is set when Traefik runs, is started by a scanned image or
	// unit, or has a static configuration file.
	present bool
	// staticKnown is set when the static configuration could be read.
	staticKnown  bool
	start        traefikStart
	staticSource string
	staticFile   string
	inv          traefik.Inventory
	problems     []string

	dynamicFiles   []string
	fileRouting    traefik.Merged
	dockerRoute    traefik.Merged
	containers     map[string]*mqlDockerContainer
	tlsOptionConfs []traefik.TLSOptionConfig

	buildOnce     sync.Once
	entryPointRes []*mqlTraefikEntryPoint
	resolverRes   []*mqlTraefikCertificateResolver
	routerRes     []any
	serviceRes    []*mqlTraefikService
	middlewareRes []*mqlTraefikMiddleware
	transportRes  []*mqlTraefikServersTransport
	tlsOptionRes  []*mqlTraefikTlsOption
	buildErr      error
}

func initTraefikConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		p, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in traefik.config initialization, it must be a string")
		}
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")
		delete(args, "path")
	}
	return args, nil, nil
}

// explicitFile is the file the resource was initialized with, nil when it
// reads the configuration Traefik starts with.
func (s *mqlTraefikConfig) explicitFile() *mqlFile {
	if s.File.State&plugin.StateIsSet != 0 && s.File.Data != nil && !s.loaded {
		return s.File.Data
	}
	return nil
}

func (s *mqlTraefikConfig) id() (string, error) {
	if f := s.explicitFile(); f != nil {
		return "traefik.config:" + f.Path.Data, nil
	}
	return "traefik.config", nil
}

// load reads the static configuration and the routing, once.
func (s *mqlTraefikConfig) load() error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded {
		return s.err
	}
	explicit := s.explicitFile()
	s.loaded = true
	s.err = s.doLoad(explicit)
	return s.err
}

func (s *mqlTraefikConfig) doLoad(explicit *mqlFile) error {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	start, started := findTraefikStart(s.MqlRuntime, afs)
	s.start = start

	var keys traefik.Keys
	var names traefik.NameCase
	var err error
	if explicit != nil {
		s.staticFile = explicit.Path.Data
		var data []byte
		data, err = afs.ReadFile(s.staticFile)
		if err == nil {
			var tree map[string]any
			if tree, err = traefik.ParseFile(s.staticFile, data); err == nil {
				keys, names = traefik.Flatten(tree), traefik.NameCaseOf(tree)
			}
		}
	} else {
		keys, names, s.staticFile, err = traefikReadStatic(afs, start)
	}
	s.present = started || s.staticFile != ""
	if !s.present {
		return nil
	}

	switch {
	case err == nil:
		s.staticKnown = true
	case errors.Is(err, fs.ErrPermission):
		return llx.Forbidden(err)
	case errors.Is(err, fs.ErrNotExist):
		s.problems = append(s.problems, s.staticFile+": the static configuration file does not exist")
		return nil
	default:
		s.problems = append(s.problems, s.staticFile+": "+err.Error())
		return nil
	}

	switch {
	case s.staticFile != "":
		s.staticSource = string(traefik.SourceFile)
	case len(traefik.FlagKeys(start.args)) > 0:
		s.staticSource = string(traefik.SourceFlags)
	case len(keys) > 0:
		s.staticSource = string(traefik.SourceEnvironment)
	default:
		s.staticSource = string(traefik.SourceDefaults)
	}
	s.inv = traefik.NewInventory(keys, names)

	s.loadFileProvider(afs)
	s.loadDockerProvider()
	s.tlsOptionConfs = traefik.WithDefaultTLSOption(s.fileRouting.TLSOptions)
	return nil
}

// loadFileProvider reads the routing of the file provider's files, merged
// the way Traefik merges them.
func (s *mqlTraefikConfig) loadFileProvider(afs *afero.Afero) {
	var filename, directory string
	for _, p := range s.inv.Providers {
		if p.Name == "file" {
			filename, directory = p.Filename, p.Directory
		}
	}
	s.dynamicFiles = traefikDynamicFiles(afs, traefik.Static{FileFilename: filename, FileDirectory: directory}, s.start)
	if directory != "" && filename == "" {
		if _, err := afs.Stat(s.resolve(directory)); err != nil {
			s.problems = append(s.problems, directory+": the file provider's directory cannot be read: "+err.Error())
		}
	}

	var parts []traefik.NamedRouting
	for _, f := range s.dynamicFiles {
		data, err := traefikReadFile(afs, f)
		if err != nil {
			s.problems = append(s.problems, f+": "+err.Error())
			continue
		}
		tree, err := traefik.ParseFile(f, data)
		if err != nil {
			msg := f + ": " + err.Error()
			if strings.Contains(string(data), "{{") {
				msg += " (the file holds a Go template, which Traefik renders before it parses the file)"
			}
			s.problems = append(s.problems, msg)
			continue
		}
		parts = append(parts, traefik.NamedRouting{
			Source:  f,
			Routing: traefik.NewRouting(traefik.Flatten(tree), traefik.NameCaseOf(tree)),
		})
	}
	s.fileRouting = traefik.Merge(parts)
	s.problems = append(s.problems, s.fileRouting.Duplicates...)
}

// loadDockerProvider reads the routing of the running containers' labels,
// when the Docker provider is on and talks to a local daemon, which is the
// one mql lists containers from.
func (s *mqlTraefikConfig) loadDockerProvider() {
	var docker *traefik.Provider
	for i := range s.inv.Providers {
		if s.inv.Providers[i].Name == "docker" {
			docker = &s.inv.Providers[i]
		}
	}
	if docker == nil || len(docker.Endpoints) == 0 || !strings.HasPrefix(docker.Endpoints[0], "unix://") {
		return
	}
	o, err := NewResource(s.MqlRuntime, "docker", map[string]*llx.RawData{})
	if err != nil {
		return
	}
	containers := o.(*mqlDocker).GetContainers()
	if containers.Error != nil {
		log.Debug().Err(containers.Error).Msg("traefik> cannot list docker containers for traefik's docker provider")
		return
	}
	defaultRule := docker.DefaultRule
	if defaultRule == "" {
		defaultRule = traefik.DefaultDockerRule
	}
	// Traefik's default when unset is to route every container.
	exposedByDefault := docker.ExposedByDefault == nil || *docker.ExposedByDefault
	s.containers = map[string]*mqlDockerContainer{}
	var parts []traefik.NamedRouting
	for _, raw := range containers.Data {
		c, ok := raw.(*mqlDockerContainer)
		if !ok || c.State.Data != "running" {
			continue
		}
		tc := traefik.Container{Labels: map[string]string{}}
		if len(c.Names.Data) > 0 {
			tc.Name, _ = c.Names.Data[0].(string)
			tc.Name = strings.TrimPrefix(tc.Name, "/")
		}
		for k, v := range c.Labels.Data {
			if str, ok := v.(string); ok {
				tc.Labels[k] = str
			}
		}
		routing, ok := traefik.DockerRouting(tc, exposedByDefault, defaultRule)
		if !ok {
			continue
		}
		source := "container " + tc.Name
		s.containers[source] = c
		parts = append(parts, traefik.NamedRouting{Source: source, Routing: routing})
	}
	s.dockerRoute = traefik.Merge(parts)
	s.problems = append(s.problems, s.dockerRoute.Duplicates...)
}

// state returns the loaded configuration and whether the static
// configuration is known.
func (s *mqlTraefikConfig) state() (bool, error) {
	if err := s.load(); err != nil {
		return false, err
	}
	return s.present && s.staticKnown, nil
}

// traefikScalar returns a setting of the static configuration, null when
// it is not known.
func traefikScalar[T any](s *mqlTraefikConfig, tv *plugin.TValue[T], get func(inv *traefik.Inventory) T) (T, error) {
	var zero T
	known, err := s.state()
	if err != nil {
		return zero, err
	}
	if !known {
		*tv = plugin.TValue[T]{State: plugin.StateIsSet | plugin.StateIsNull}
		return zero, nil
	}
	return get(&s.inv), nil
}

// resolve makes a path from the configuration absolute, against the
// directory Traefik starts in.
func (s *mqlTraefikConfig) resolve(p string) string {
	return s.start.resolve(p)
}

func (s *mqlTraefikConfig) source() (string, error) {
	return traefikScalar(s, &s.Source, func(*traefik.Inventory) string { return s.staticSource })
}

func (s *mqlTraefikConfig) file() (*mqlFile, error) {
	if err := s.load(); err != nil {
		return nil, err
	}
	if s.staticFile == "" {
		s.File.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(s.staticFile)})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (s *mqlTraefikConfig) files() ([]any, error) {
	if err := s.load(); err != nil {
		return nil, err
	}
	paths := []string{}
	if s.staticFile != "" {
		paths = append(paths, s.staticFile)
	}
	paths = append(paths, s.dynamicFiles...)
	out := make([]any, 0, len(paths))
	for _, p := range paths {
		f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *mqlTraefikConfig) errors() ([]any, error) {
	if err := s.load(); err != nil {
		return nil, err
	}
	return stringSliceToAny(s.problems), nil
}

func (s *mqlTraefikConfig) apiEnabled() (bool, error) {
	return traefikScalar(s, &s.ApiEnabled, func(i *traefik.Inventory) bool { return i.APIEnabled })
}

func (s *mqlTraefikConfig) apiInsecure() (bool, error) {
	return traefikScalar(s, &s.ApiInsecure, func(i *traefik.Inventory) bool { return i.APIInsecure })
}

func (s *mqlTraefikConfig) apiDashboard() (bool, error) {
	return traefikScalar(s, &s.ApiDashboard, func(i *traefik.Inventory) bool { return i.APIDashboard })
}

func (s *mqlTraefikConfig) apiDebug() (bool, error) {
	return traefikScalar(s, &s.ApiDebug, func(i *traefik.Inventory) bool { return i.APIDebug })
}

func (s *mqlTraefikConfig) pingEnabled() (bool, error) {
	return traefikScalar(s, &s.PingEnabled, func(i *traefik.Inventory) bool { return i.PingEnabled })
}

func (s *mqlTraefikConfig) logLevel() (string, error) {
	return traefikScalar(s, &s.LogLevel, func(i *traefik.Inventory) string { return i.LogLevel })
}

func (s *mqlTraefikConfig) logFormat() (string, error) {
	return traefikScalar(s, &s.LogFormat, func(i *traefik.Inventory) string { return i.LogFormat })
}

func (s *mqlTraefikConfig) logFilePath() (string, error) {
	return traefikScalar(s, &s.LogFilePath, func(i *traefik.Inventory) string { return i.LogFilePath })
}

func (s *mqlTraefikConfig) accessLogEnabled() (bool, error) {
	return traefikScalar(s, &s.AccessLogEnabled, func(i *traefik.Inventory) bool { return i.AccessLogEnabled })
}

func (s *mqlTraefikConfig) accessLogFilePath() (string, error) {
	return traefikScalar(s, &s.AccessLogFilePath, func(i *traefik.Inventory) string { return i.AccessLogFilePath })
}

func (s *mqlTraefikConfig) accessLogFormat() (string, error) {
	return traefikScalar(s, &s.AccessLogFormat, func(i *traefik.Inventory) string { return i.AccessLogFormat })
}

func (s *mqlTraefikConfig) accessLogHeaders() (map[string]any, error) {
	return traefikScalar(s, &s.AccessLogHeaders, func(i *traefik.Inventory) map[string]any {
		out := make(map[string]any, len(i.AccessLogHeaders))
		for name, mode := range i.AccessLogHeaders {
			out[name] = mode
		}
		return out
	})
}

func (s *mqlTraefikConfig) accessLogHeadersMode() (string, error) {
	return traefikScalar(s, &s.AccessLogHeadersMode, func(i *traefik.Inventory) string { return i.AccessLogHeadersMode })
}

func (s *mqlTraefikConfig) metricsExporters() ([]any, error) {
	return traefikScalar(s, &s.MetricsExporters, func(i *traefik.Inventory) []any { return stringSliceToAny(i.MetricsExporters) })
}

func (s *mqlTraefikConfig) tracingEnabled() (bool, error) {
	return traefikScalar(s, &s.TracingEnabled, func(i *traefik.Inventory) bool { return i.TracingEnabled })
}

func (s *mqlTraefikConfig) checkNewVersion() (bool, error) {
	return traefikScalar(s, &s.CheckNewVersion, func(i *traefik.Inventory) bool { return i.CheckNewVersion })
}

func (s *mqlTraefikConfig) sendAnonymousUsage() (bool, error) {
	return traefikScalar(s, &s.SendAnonymousUsage, func(i *traefik.Inventory) bool { return i.SendAnonymousUsage })
}

func (s *mqlTraefikConfig) serversTransportInsecureSkipVerify() (bool, error) {
	return traefikScalar(s, &s.ServersTransportInsecureSkipVerify, func(i *traefik.Inventory) bool { return i.ServersTransportInsecureSkipVerify })
}

func (s *mqlTraefikConfig) serversTransportRootCAs() ([]any, error) {
	return traefikScalar(s, &s.ServersTransportRootCAs, func(i *traefik.Inventory) []any { return stringSliceToAny(i.ServersTransportRootCAs) })
}

func (s *mqlTraefikConfig) tcpServersTransportInsecureSkipVerify() (bool, error) {
	return traefikScalar(s, &s.TcpServersTransportInsecureSkipVerify, func(i *traefik.Inventory) bool { return i.TCPServersTransportInsecureSkipVerify })
}

// ======================================================================
// traefik.config: building the sub-resources
// ======================================================================

// build creates every sub-resource once, so that references between them
// resolve to the same instances.
func (s *mqlTraefikConfig) build() error {
	known, err := s.state()
	if err != nil {
		return err
	}
	if !known {
		return nil
	}
	s.buildOnce.Do(func() { s.buildErr = s.doBuild() })
	return s.buildErr
}

func (s *mqlTraefikConfig) childID(parts ...string) string {
	return s.__id + "/" + strings.Join(parts, "/")
}

func (s *mqlTraefikConfig) doBuild() error {
	rt := s.MqlRuntime
	for _, ep := range s.inv.EntryPoints {
		r, err := CreateResource(rt, "traefik.entryPoint", map[string]*llx.RawData{
			"__id":                       llx.StringData(s.childID("entryPoint", ep.Name)),
			"name":                       llx.StringData(ep.Name),
			"address":                    llx.StringData(ep.Address),
			"host":                       llx.StringData(ep.Host),
			"port":                       llx.IntData(ep.Port),
			"protocol":                   llx.StringData(ep.Protocol),
			"implicit":                   llx.BoolData(ep.Implicit),
			"asDefault":                  llx.BoolData(ep.AsDefault),
			"redirectTo":                 llx.StringData(ep.RedirectTo),
			"redirectScheme":             llx.StringData(ep.RedirectScheme),
			"redirectPermanent":          llx.BoolData(ep.RedirectPermanent),
			"tlsEnabled":                 llx.BoolData(ep.TLS),
			"tlsDomains":                 llx.ArrayData(stringSliceToAny(ep.TLSDomains), types.String),
			"middlewareNames":            llx.ArrayData(stringSliceToAny(ep.Middlewares), types.String),
			"forwardedHeadersInsecure":   llx.BoolData(ep.ForwardedHeadersInsecure),
			"forwardedHeadersTrustedIPs": llx.ArrayData(stringSliceToAny(ep.ForwardedHeadersTrustedIPs), types.String),
			"proxyProtocolEnabled":       llx.BoolData(ep.ProxyProtocol),
			"proxyProtocolInsecure":      llx.BoolData(ep.ProxyProtocolInsecure),
			"proxyProtocolTrustedIPs":    llx.ArrayData(stringSliceToAny(ep.ProxyProtocolTrustedIPs), types.String),
			"readTimeout":                llx.IntData(ep.ReadTimeout),
			"writeTimeout":               llx.IntData(ep.WriteTimeout),
			"idleTimeout":                llx.IntData(ep.IdleTimeout),
			"http3Enabled":               llx.BoolData(ep.HTTP3),
			"sanitizePath":               llx.BoolData(ep.SanitizePath),
		})
		if err != nil {
			return err
		}
		e := r.(*mqlTraefikEntryPoint)
		e.cfg, e.conf = s, ep
		s.entryPointRes = append(s.entryPointRes, e)
	}

	for _, cr := range s.inv.CertificateResolvers {
		r, err := CreateResource(rt, "traefik.certificateResolver", map[string]*llx.RawData{
			"__id":                 llx.StringData(s.childID("certificateResolver", cr.Name)),
			"name":                 llx.StringData(cr.Name),
			"type":                 llx.StringData(cr.Type),
			"email":                llx.StringData(cr.Email),
			"caServer":             llx.StringData(cr.CAServer),
			"storage":              llx.StringData(cr.Storage),
			"keyType":              llx.StringData(cr.KeyType),
			"challenge":            llx.StringData(cr.Challenge),
			"dnsProvider":          llx.StringData(cr.DNSProvider),
			"certificatesDuration": llx.IntData(cr.CertificatesDuration),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikCertificateResolver)
		res.cfg, res.conf = s, cr
		s.resolverRes = append(s.resolverRes, res)
	}

	for _, o := range s.tlsOptionConfs {
		provider, file := "", ""
		if !o.Implicit {
			provider = "file"
			file = s.fileRouting.Sources[traefik.SourceKey("tlsOption", "tls", o.Name)]
		}
		r, err := CreateResource(rt, "traefik.tlsOption", map[string]*llx.RawData{
			"__id":                  llx.StringData(s.childID("tlsOption", o.Name)),
			"name":                  llx.StringData(o.Name),
			"provider":              llx.StringData(provider),
			"implicit":              llx.BoolData(o.Implicit),
			"minVersion":            llx.StringData(o.MinVersion),
			"maxVersion":            llx.StringData(o.MaxVersion),
			"cipherSuites":          llx.ArrayData(stringSliceToAny(o.CipherSuites), types.String),
			"curvePreferences":      llx.ArrayData(stringSliceToAny(o.CurvePreferences), types.String),
			"clientAuthType":        llx.StringData(o.ClientAuthType),
			"clientAuthCAFiles":     llx.ArrayData(stringSliceToAny(o.ClientAuthCAFiles), types.String),
			"sniStrict":             llx.BoolData(o.SNIStrict),
			"alpnProtocols":         llx.ArrayData(stringSliceToAny(o.ALPNProtocols), types.String),
			"disableSessionTickets": llx.BoolData(o.DisableSessionTickets),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikTlsOption)
		res.cfg, res.conf, res.sourceFile = s, o, file
		s.tlsOptionRes = append(s.tlsOptionRes, res)
	}

	for _, part := range []struct {
		provider string
		m        *traefik.Merged
	}{{"file", &s.fileRouting}, {"docker", &s.dockerRoute}} {
		if err := s.buildRouting(part.provider, part.m); err != nil {
			return err
		}
	}
	return nil
}

// origin returns the file and container that declare a declaration of a
// provider's routing.
func (s *mqlTraefikConfig) origin(provider string, m *traefik.Merged, key string) (string, *mqlDockerContainer) {
	src := m.Sources[key]
	if provider == "docker" {
		return "", s.containers[src]
	}
	return src, nil
}

func (s *mqlTraefikConfig) buildRouting(provider string, m *traefik.Merged) error {
	rt := s.MqlRuntime
	for _, st := range m.ServersTransports {
		file, _ := s.origin(provider, m, traefik.SourceKey("serversTransport", st.Protocol, st.Name))
		r, err := CreateResource(rt, "traefik.serversTransport", map[string]*llx.RawData{
			"__id":               llx.StringData(s.childID("serversTransport", st.Protocol, provider, st.Name)),
			"name":               llx.StringData(st.Name),
			"protocol":           llx.StringData(st.Protocol),
			"provider":           llx.StringData(provider),
			"serverName":         llx.StringData(st.ServerName),
			"insecureSkipVerify": llx.BoolData(st.InsecureSkipVerify),
			"rootCAs":            llx.ArrayData(stringSliceToAny(st.RootCAs), types.String),
			"minVersion":         llx.StringData(st.MinVersion),
			"disableHTTP2":       llx.BoolData(st.DisableHTTP2),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikServersTransport)
		res.cfg, res.conf, res.sourceFile = s, st, file
		s.transportRes = append(s.transportRes, res)
	}

	for _, mw := range m.Middlewares {
		file, container := s.origin(provider, m, traefik.SourceKey("middleware", mw.Protocol, mw.Name))
		settings := mw.Settings
		if settings == nil {
			settings = map[string]any{}
		}
		r, err := CreateResource(rt, "traefik.middleware", map[string]*llx.RawData{
			"__id":     llx.StringData(s.childID("middleware", mw.Protocol, provider, mw.Name)),
			"name":     llx.StringData(mw.Name),
			"protocol": llx.StringData(mw.Protocol),
			"provider": llx.StringData(provider),
			"type":     llx.StringData(mw.Type),
			"settings": llx.DictData(settings),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikMiddleware)
		res.cfg, res.conf, res.sourceFile, res.dockerContainer = s, mw, file, container
		s.middlewareRes = append(s.middlewareRes, res)
	}

	for _, sv := range m.Services {
		file, container := s.origin(provider, m, traefik.SourceKey("service", sv.Protocol, sv.Name))
		r, err := CreateResource(rt, "traefik.service", map[string]*llx.RawData{
			"__id":                 llx.StringData(s.childID("service", sv.Protocol, provider, sv.Name)),
			"name":                 llx.StringData(sv.Name),
			"protocol":             llx.StringData(sv.Protocol),
			"provider":             llx.StringData(provider),
			"type":                 llx.StringData(sv.Type),
			"servers":              llx.ArrayData(stringSliceToAny(sv.Servers), types.String),
			"serviceNames":         llx.ArrayData(stringSliceToAny(sv.Services), types.String),
			"passHostHeader":       llx.BoolDataPtr(sv.PassHostHeader),
			"healthCheckEnabled":   llx.BoolData(sv.HealthCheck),
			"healthCheckPath":      llx.StringData(sv.HealthCheckPath),
			"stickyCookieEnabled":  llx.BoolData(sv.StickyCookie),
			"stickyCookieSecure":   llx.BoolData(sv.CookieSecure),
			"stickyCookieHttpOnly": llx.BoolData(sv.CookieHTTPOnly),
			"stickyCookieSameSite": llx.StringData(sv.CookieSameSite),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikService)
		res.cfg, res.conf, res.provider, res.sourceFile, res.dockerContainer = s, sv, provider, file, container
		s.serviceRes = append(s.serviceRes, res)
	}

	for _, ro := range m.Routers {
		file, container := s.origin(provider, m, traefik.SourceKey("router", ro.Protocol, ro.Name))
		r, err := CreateResource(rt, "traefik.router", map[string]*llx.RawData{
			"__id":            llx.StringData(s.childID("router", ro.Protocol, provider, ro.Name)),
			"name":            llx.StringData(ro.Name),
			"protocol":        llx.StringData(ro.Protocol),
			"provider":        llx.StringData(provider),
			"rule":            llx.StringData(ro.Rule),
			"priority":        llx.IntData(ro.Priority),
			"serviceName":     llx.StringData(ro.Service),
			"middlewareNames": llx.ArrayData(stringSliceToAny(ro.Middlewares), types.String),
			"tlsEnabled":      llx.BoolData(ro.TLS),
			"tlsPassthrough":  llx.BoolData(ro.TLSPassthrough),
			"tlsDomains":      llx.ArrayData(stringSliceToAny(ro.TLSDomains), types.String),
		})
		if err != nil {
			return err
		}
		res := r.(*mqlTraefikRouter)
		res.cfg, res.conf, res.provider, res.sourceFile, res.dockerContainer = s, ro, provider, file, container
		s.routerRes = append(s.routerRes, res)
	}
	return nil
}

func (s *mqlTraefikConfig) entryPoints() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.entryPointRes))
	for _, e := range s.entryPointRes {
		out = append(out, e)
	}
	return out, nil
}

func (s *mqlTraefikConfig) certificateResolvers() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.resolverRes))
	for _, r := range s.resolverRes {
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) routers() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	return append([]any{}, s.routerRes...), nil
}

func (s *mqlTraefikConfig) services() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.serviceRes))
	for _, r := range s.serviceRes {
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) middlewares() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.middlewareRes))
	for _, r := range s.middlewareRes {
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) serversTransports() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.transportRes))
	for _, r := range s.transportRes {
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) tlsOptions() ([]any, error) {
	if err := s.build(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(s.tlsOptionRes))
	for _, r := range s.tlsOptionRes {
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) providers() ([]any, error) {
	known, err := s.state()
	if err != nil || !known {
		return []any{}, err
	}
	out := make([]any, 0, len(s.inv.Providers))
	for _, p := range s.inv.Providers {
		settings := p.Settings
		if settings == nil {
			settings = map[string]any{}
		}
		r, err := CreateResource(s.MqlRuntime, "traefik.provider", map[string]*llx.RawData{
			"__id":                      llx.StringData(s.childID("provider", p.Name)),
			"name":                      llx.StringData(p.Name),
			"endpoints":                 llx.ArrayData(stringSliceToAny(p.Endpoints), types.String),
			"exposedByDefault":          llx.BoolDataPtr(p.ExposedByDefault),
			"watch":                     llx.BoolDataPtr(p.Watch),
			"tlsInsecureSkipVerify":     llx.BoolDataPtr(p.TLSInsecureSkipVerify),
			"allowCrossNamespace":       llx.BoolDataPtr(p.AllowCrossNamespace),
			"allowExternalNameServices": llx.BoolDataPtr(p.AllowExternalNameServices),
			"namespaces":                llx.ArrayData(stringSliceToAny(p.Namespaces), types.String),
			"constraints":               llx.StringData(p.Constraints),
			"defaultRule":               llx.StringData(p.DefaultRule),
			"filename":                  llx.StringData(p.Filename),
			"directory":                 llx.StringData(p.Directory),
			"settings":                  llx.DictData(settings),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) plugins() ([]any, error) {
	known, err := s.state()
	if err != nil || !known {
		return []any{}, err
	}
	out := make([]any, 0, len(s.inv.Plugins))
	for _, p := range s.inv.Plugins {
		kind := "plugin"
		if p.Local {
			kind = "localPlugin"
		}
		r, err := CreateResource(s.MqlRuntime, "traefik.plugin", map[string]*llx.RawData{
			"__id":       llx.StringData(s.childID(kind, p.Name)),
			"name":       llx.StringData(p.Name),
			"moduleName": llx.StringData(p.ModuleName),
			"version":    llx.StringData(p.Version),
			"hash":       llx.StringData(p.Hash),
			"local":      llx.BoolData(p.Local),
			"useUnsafe":  llx.BoolData(p.UseUnsafe),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *mqlTraefikConfig) tlsCertificates() ([]any, error) {
	known, err := s.state()
	if err != nil || !known {
		return []any{}, err
	}
	out := make([]any, 0, len(s.fileRouting.TLSCertificates))
	for _, c := range s.fileRouting.TLSCertificates {
		file := c.Source
		r, err := CreateResource(s.MqlRuntime, "traefik.tlsCertificate", map[string]*llx.RawData{
			"__id":     llx.StringData(s.childID("tlsCertificate", file, strconv.Itoa(c.Index))),
			"certFile": llx.StringData(traefikPathOnly(c.CertFile)),
			"keyFile":  llx.StringData(traefikPathOnly(c.KeyFile)),
			"stores":   llx.ArrayData(stringSliceToAny(c.Stores), types.String),
		})
		if err != nil {
			return nil, err
		}
		res := r.(*mqlTraefikTlsCertificate)
		res.cfg, res.raw, res.sourceFile = s, c.CertFile, file
		out = append(out, res)
	}
	return out, nil
}

func (s *mqlTraefikConfig) tlsStores() ([]any, error) {
	known, err := s.state()
	if err != nil || !known {
		return []any{}, err
	}
	out := make([]any, 0, len(s.fileRouting.TLSStores))
	for _, st := range s.fileRouting.TLSStores {
		r, err := CreateResource(s.MqlRuntime, "traefik.tlsStore", map[string]*llx.RawData{
			"__id":                       llx.StringData(s.childID("tlsStore", st.Name)),
			"name":                       llx.StringData(st.Name),
			"defaultCertFile":            llx.StringData(traefikPathOnly(st.DefaultCertFile)),
			"defaultGeneratedCertDomain": llx.StringData(st.DefaultGeneratedCertDomain),
		})
		if err != nil {
			return nil, err
		}
		res := r.(*mqlTraefikTlsStore)
		res.cfg, res.conf = s, st
		res.sourceFile = s.fileRouting.Sources[traefik.SourceKey("tlsStore", "tls", st.Name)]
		out = append(out, res)
	}
	return out, nil
}

// traefikPathOnly returns a certificate or key setting when it is a path,
// "" when it is inline PEM content.
func traefikPathOnly(v string) string {
	if traefikInlinePEM(v) {
		return ""
	}
	return v
}

func traefikInlinePEM(v string) bool {
	return strings.HasPrefix(strings.TrimSpace(v), "-----BEGIN")
}

// certificates parses certificate settings, each a path or inline PEM
// content. A file that does not exist contributes nothing.
func (s *mqlTraefikConfig) certificates(values []string) ([]any, error) {
	out := []any{}
	for _, v := range values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		var certs []any
		var err error
		if traefikInlinePEM(v) {
			certs, err = certificatesFromPEM(s.MqlRuntime, v)
		} else {
			p := s.resolve(v)
			if err := traefikCheckFile(&afero.Afero{Fs: s.MqlRuntime.Connection.(shared.Connection).FileSystem()}, p); errors.Is(err, errTraefikNotFile) || errors.Is(err, errTraefikTooLarge) {
				return nil, err
			}
			certs, err = readCertificatesFromPath(s.MqlRuntime, p)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, certs...)
	}
	return out, nil
}

// fileResource returns the file resource of p, nil for "".
func (s *mqlTraefikConfig) fileResource(p string, tv *plugin.TValue[*mqlFile]) (*mqlFile, error) {
	if p == "" {
		tv.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// ======================================================================
// references between sub-resources
// ======================================================================

func (s *mqlTraefikConfig) entryPoint(name string) *mqlTraefikEntryPoint {
	for _, e := range s.entryPointRes {
		if strings.EqualFold(e.conf.Name, name) {
			return e
		}
	}
	return nil
}

func (s *mqlTraefikConfig) resolver(name string) *mqlTraefikCertificateResolver {
	if name == "" {
		return nil
	}
	for _, r := range s.resolverRes {
		if strings.EqualFold(r.conf.Name, name) {
			return r
		}
	}
	return nil
}

// tlsOption resolves a TLS option reference. `default` is the default option
// whoever references it; other names are qualified with the referencing
// provider.
func (s *mqlTraefikConfig) tlsOption(ref, provider string) *mqlTraefikTlsOption {
	if ref == "" {
		return nil
	}
	name, from := traefik.SplitRef(ref, provider)
	for _, o := range s.tlsOptionRes {
		if o.conf.Name != name {
			continue
		}
		if name == traefik.DefaultTLSOptionName || from == "file" {
			return o
		}
	}
	return nil
}

func (s *mqlTraefikConfig) service(ref, protocol, provider string) *mqlTraefikService {
	name, from := traefik.SplitRef(ref, provider)
	for _, sv := range s.serviceRes {
		if sv.conf.Name == name && sv.conf.Protocol == protocol && sv.provider == from {
			return sv
		}
	}
	return nil
}

func (s *mqlTraefikConfig) middleware(ref, protocol, provider string) *mqlTraefikMiddleware {
	name, from := traefik.SplitRef(ref, provider)
	for _, mw := range s.middlewareRes {
		if mw.Name.Data == name && mw.Protocol.Data == protocol && mw.Provider.Data == from {
			return mw
		}
	}
	return nil
}

func (s *mqlTraefikConfig) middlewareList(refs []string, protocol, provider string) []any {
	out := []any{}
	for _, ref := range refs {
		if mw := s.middleware(ref, protocol, provider); mw != nil {
			out = append(out, mw)
		}
	}
	return out
}

func (s *mqlTraefikConfig) serversTransport(ref, protocol, provider string) *mqlTraefikServersTransport {
	if ref == "" {
		return nil
	}
	name, from := traefik.SplitRef(ref, provider)
	for _, st := range s.transportRes {
		if st.conf.Name == name && st.conf.Protocol == protocol && st.Provider.Data == from {
			return st
		}
	}
	return nil
}

// nullResource marks a singular resource field as resolved to null.
func nullResource[T any](tv *plugin.TValue[T]) {
	tv.State = plugin.StateIsSet | plugin.StateIsNull
}

// ======================================================================
// traefik.entryPoint
// ======================================================================

type mqlTraefikEntryPointInternal struct {
	cfg  *mqlTraefikConfig
	conf traefik.EntryPointConfig
}

func (e *mqlTraefikEntryPoint) redirectEntryPoint() (*mqlTraefikEntryPoint, error) {
	if ep := e.cfg.entryPoint(e.conf.RedirectTo); ep != nil && e.conf.RedirectTo != "" {
		return ep, nil
	}
	nullResource(&e.RedirectEntryPoint)
	return nil, nil
}

func (e *mqlTraefikEntryPoint) tlsCertResolver() (*mqlTraefikCertificateResolver, error) {
	if r := e.cfg.resolver(e.conf.TLSCertResolver); r != nil {
		return r, nil
	}
	nullResource(&e.TlsCertResolver)
	return nil, nil
}

func (e *mqlTraefikEntryPoint) tlsOptions() (*mqlTraefikTlsOption, error) {
	// Options an entry point names are qualified with the file provider.
	if o := e.cfg.tlsOption(e.conf.TLSOptions, "file"); o != nil {
		return o, nil
	}
	nullResource(&e.TlsOptions)
	return nil, nil
}

func (e *mqlTraefikEntryPoint) middlewares() ([]any, error) {
	return e.cfg.middlewareList(e.conf.Middlewares, "http", "file"), nil
}

// ======================================================================
// traefik.certificateResolver
// ======================================================================

type mqlTraefikCertificateResolverInternal struct {
	cfg  *mqlTraefikConfig
	conf traefik.CertificateResolver
}

func (r *mqlTraefikCertificateResolver) storageFile() (*mqlFile, error) {
	return r.cfg.fileResource(r.cfg.resolve(r.conf.Storage), &r.StorageFile)
}

func (r *mqlTraefikCertificateResolver) challengeEntryPoint() (*mqlTraefikEntryPoint, error) {
	if r.conf.ChallengeEntryPoint != "" {
		if ep := r.cfg.entryPoint(r.conf.ChallengeEntryPoint); ep != nil {
			return ep, nil
		}
	}
	nullResource(&r.ChallengeEntryPoint)
	return nil, nil
}

// ======================================================================
// traefik.router
// ======================================================================

type mqlTraefikRouterInternal struct {
	cfg             *mqlTraefikConfig
	conf            traefik.RouterConfig
	provider        string
	sourceFile      string
	dockerContainer *mqlDockerContainer
}

func (r *mqlTraefikRouter) file() (*mqlFile, error) {
	return r.cfg.fileResource(r.sourceFile, &r.File)
}

func (r *mqlTraefikRouter) container() (*mqlDockerContainer, error) {
	if r.dockerContainer == nil {
		nullResource(&r.Container)
		return nil, nil
	}
	return r.dockerContainer, nil
}

func (r *mqlTraefikRouter) entryPoints() ([]any, error) {
	names := r.conf.EntryPoints
	if len(names) == 0 {
		names = r.cfg.inv.DefaultEntryPointsFor(r.conf.Protocol)
	}
	out := []any{}
	for _, n := range names {
		if ep := r.cfg.entryPoint(n); ep != nil {
			out = append(out, ep)
		}
	}
	return out, nil
}

func (r *mqlTraefikRouter) service() (*mqlTraefikService, error) {
	if sv := r.cfg.service(r.conf.Service, r.conf.Protocol, r.provider); sv != nil {
		return sv, nil
	}
	nullResource(&r.Service)
	return nil, nil
}

func (r *mqlTraefikRouter) middlewares() ([]any, error) {
	return r.cfg.middlewareList(r.conf.Middlewares, r.conf.Protocol, r.provider), nil
}

func (r *mqlTraefikRouter) effectiveMiddlewares() ([]any, error) {
	proto := r.conf.Protocol
	expand := func(refs []string, provider string) []traefik.MiddlewareRef {
		return traefik.ExpandChains(refs, provider, func(ref traefik.MiddlewareRef) ([]string, bool) {
			mw := r.cfg.middleware(ref.Name, proto, ref.Provider)
			if mw == nil || mw.conf.Type != "chain" {
				return nil, false
			}
			return mw.conf.Chain, true
		})
	}
	var entryPoints [][]traefik.MiddlewareRef
	// Entry points have middlewares for HTTP only.
	if proto == "http" {
		eps, err := r.entryPoints()
		if err != nil {
			return nil, err
		}
		for _, ep := range eps {
			entryPoints = append(entryPoints, expand(ep.(*mqlTraefikEntryPoint).conf.Middlewares, "file"))
		}
	}
	out := []any{}
	for _, ref := range traefik.EffectiveMiddlewares(entryPoints, expand(r.conf.Middlewares, r.provider)) {
		if mw := r.cfg.middleware(ref.Name, proto, ref.Provider); mw != nil {
			out = append(out, mw)
		}
	}
	return out, nil
}

func (r *mqlTraefikRouter) tlsCertResolver() (*mqlTraefikCertificateResolver, error) {
	if res := r.cfg.resolver(r.conf.TLSCertResolver); res != nil {
		return res, nil
	}
	nullResource(&r.TlsCertResolver)
	return nil, nil
}

func (r *mqlTraefikRouter) tlsOptions() (*mqlTraefikTlsOption, error) {
	// A router that passes TLS through does not terminate it, so no TLS
	// option applies.
	if r.conf.TLSPassthrough {
		nullResource(&r.TlsOptions)
		return nil, nil
	}
	ref := r.conf.TLSOptions
	if ref == "" && r.conf.TLS {
		ref = traefik.DefaultTLSOptionName
	}
	if o := r.cfg.tlsOption(ref, r.provider); o != nil {
		return o, nil
	}
	nullResource(&r.TlsOptions)
	return nil, nil
}

// ======================================================================
// traefik.service
// ======================================================================

type mqlTraefikServiceInternal struct {
	cfg             *mqlTraefikConfig
	conf            traefik.ServiceConfig
	provider        string
	sourceFile      string
	dockerContainer *mqlDockerContainer
}

func (sv *mqlTraefikService) file() (*mqlFile, error) {
	return sv.cfg.fileResource(sv.sourceFile, &sv.File)
}

func (sv *mqlTraefikService) container() (*mqlDockerContainer, error) {
	if sv.dockerContainer == nil {
		nullResource(&sv.Container)
		return nil, nil
	}
	return sv.dockerContainer, nil
}

func (sv *mqlTraefikService) services() ([]any, error) {
	out := []any{}
	for _, ref := range sv.conf.Services {
		if child := sv.cfg.service(ref, sv.conf.Protocol, sv.provider); child != nil {
			out = append(out, child)
		}
	}
	return out, nil
}

func (sv *mqlTraefikService) serversTransport() (*mqlTraefikServersTransport, error) {
	if st := sv.cfg.serversTransport(sv.conf.ServersTransport, sv.conf.Protocol, sv.provider); st != nil {
		return st, nil
	}
	nullResource(&sv.ServersTransport)
	return nil, nil
}

// ======================================================================
// traefik.middleware
// ======================================================================

type mqlTraefikMiddlewareInternal struct {
	cfg             *mqlTraefikConfig
	conf            traefik.MiddlewareConfig
	sourceFile      string
	dockerContainer *mqlDockerContainer
}

func (m *mqlTraefikMiddleware) middlewares() ([]any, error) {
	return m.cfg.middlewareList(m.conf.Chain, m.conf.Protocol, m.Provider.Data), nil
}

func (m *mqlTraefikMiddleware) file() (*mqlFile, error) {
	return m.cfg.fileResource(m.sourceFile, &m.File)
}

func (m *mqlTraefikMiddleware) container() (*mqlDockerContainer, error) {
	if m.dockerContainer == nil {
		nullResource(&m.Container)
		return nil, nil
	}
	return m.dockerContainer, nil
}

// ======================================================================
// traefik.serversTransport
// ======================================================================

type mqlTraefikServersTransportInternal struct {
	cfg        *mqlTraefikConfig
	conf       traefik.ServersTransportConfig
	sourceFile string
}

func (st *mqlTraefikServersTransport) file() (*mqlFile, error) {
	return st.cfg.fileResource(st.sourceFile, &st.File)
}

func (st *mqlTraefikServersTransport) rootCertificates() ([]any, error) {
	return st.cfg.certificates(st.conf.RootCAs)
}

func (st *mqlTraefikServersTransport) certificates() ([]any, error) {
	return st.cfg.certificates(st.conf.Certificates)
}

// ======================================================================
// traefik.tlsOption
// ======================================================================

type mqlTraefikTlsOptionInternal struct {
	cfg        *mqlTraefikConfig
	conf       traefik.TLSOptionConfig
	sourceFile string
}

func (o *mqlTraefikTlsOption) file() (*mqlFile, error) {
	return o.cfg.fileResource(o.sourceFile, &o.File)
}

func (o *mqlTraefikTlsOption) clientAuthCertificates() ([]any, error) {
	return o.cfg.certificates(o.conf.ClientAuthCAFiles)
}

// ======================================================================
// traefik.tlsCertificate and traefik.tlsStore
// ======================================================================

type mqlTraefikTlsCertificateInternal struct {
	cfg *mqlTraefikConfig
	// raw is the certFile setting, a path or inline PEM content.
	raw        string
	sourceFile string
}

func (c *mqlTraefikTlsCertificate) file() (*mqlFile, error) {
	return c.cfg.fileResource(c.sourceFile, &c.File)
}

func (c *mqlTraefikTlsCertificate) certificates() ([]any, error) {
	return c.cfg.certificates([]string{c.raw})
}

type mqlTraefikTlsStoreInternal struct {
	cfg        *mqlTraefikConfig
	conf       traefik.TLSStoreConfig
	sourceFile string
}

func (st *mqlTraefikTlsStore) file() (*mqlFile, error) {
	return st.cfg.fileResource(st.sourceFile, &st.File)
}

func (st *mqlTraefikTlsStore) defaultCertificates() ([]any, error) {
	return st.cfg.certificates([]string{st.conf.DefaultCertFile})
}

func (st *mqlTraefikTlsStore) defaultGeneratedCertResolver() (*mqlTraefikCertificateResolver, error) {
	if r := st.cfg.resolver(st.conf.DefaultGeneratedCertResolver); r != nil {
		return r, nil
	}
	nullResource(&st.DefaultGeneratedCertResolver)
	return nil, nil
}
