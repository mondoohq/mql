// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/traefik"
)

// traefikInstallPaths are where Traefik's binary, its static configuration
// and its systemd unit are when it is installed from a release or a package.
var traefikInstallPaths = []string{
	"/usr/local/bin/traefik",
	"/usr/bin/traefik",
	"/usr/sbin/traefik",
	"/etc/traefik/traefik.toml",
	"/etc/traefik/traefik.yaml",
	"/etc/traefik/traefik.yml",
	"/etc/systemd/system/traefik.service",
	"/lib/systemd/system/traefik.service",
	"/usr/lib/systemd/system/traefik.service",
}

// traefikInstalled reports whether Traefik is on the host: its binary, its
// static configuration in /etc/traefik, or its systemd unit.
func traefikInstalled(afs *afero.Afero, _ shared.Connection) bool {
	return anyPathExists(afs, traefikInstallPaths)
}

// traefikLaunch recognizes Traefik's process. The environment is read too,
// since it can hold the whole static configuration.
var traefikLaunch = serverLaunchSpec{Names: []string{"traefik"}, Env: true}

// traefikStart is how Traefik is started.
type traefikStart struct {
	// argv0 is the program the command line runs.
	argv0 string
	// args are the command line's arguments, argv[0] left out.
	args []string
	env  map[string]string
	// dir is the working directory relative paths resolve against.
	dir string
	// pid is the running process, 0 for an image or a systemd unit.
	pid int
	// afs reads the scanned system.
	afs *afero.Afero
	// contained is set for a process in another mount namespace than the
	// scanned system's, such as one in a container: its paths are read
	// through /proc/<pid>/root and /proc/<pid>/cwd, which show the files as
	// the process sees them, bind mounts included.
	contained bool
}

// resolve makes a path from the configuration absolute.
func (s traefikStart) resolve(p string) string {
	if p == "" {
		return p
	}
	if s.contained {
		if !path.IsAbs(p) {
			dir := s.dir
			if !path.IsAbs(dir) {
				dir = "/"
			}
			p = path.Join(dir, p)
		}
		return s.inRoot(p)
	}
	if path.IsAbs(p) {
		return p
	}
	dir := s.dir
	if dir == "" {
		dir = "/"
	}
	return path.Join(dir, p)
}

// traefikMaxLinks bounds the symbolic links one path resolves through, as
// the kernel's limit does.
const traefikMaxLinks = 40

// inRoot returns the path the scan reads for a path of a contained process,
// below /proc/<pid>/root, resolved without leaving that root: `..` stops at
// it and a symbolic link's absolute target starts from it again, where the
// kernel would resolve both against the scanner's root. It returns "" when
// the path cannot be resolved safely.
func (s traefikStart) inRoot(p string) string {
	if s.afs == nil {
		return ""
	}
	lr, okLinks := s.afs.Fs.(afero.LinkReader)
	ls, okLstat := s.afs.Fs.(afero.Lstater)
	if !okLinks || !okLstat {
		return ""
	}
	root := "/proc/" + strconv.Itoa(s.pid) + "/root"
	pending := strings.Split(p, "/")
	cur := "/"
	links := 0
	for len(pending) > 0 {
		c := pending[0]
		pending = pending[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, c)
		info, _, err := ls.LstatIfPossible(root + next)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return ""
			}
			// What does not exist holds no link. The walk goes on, so a
			// later `..` returns to a directory that is checked again.
			cur = next
			continue
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		links++
		if links > traefikMaxLinks {
			return ""
		}
		target, err := lr.ReadlinkIfPossible(root + next)
		if err != nil || target == "" {
			return ""
		}
		if path.IsAbs(target) {
			cur = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	if cur == "/" {
		return root
	}
	return root + cur
}

// remap resolves a path the scan found below a contained process's root,
// such as a file a directory walk listed, again, so a link it is goes
// through inRoot too.
func (s traefikStart) remap(p string) string {
	if !s.contained {
		return p
	}
	root := "/proc/" + strconv.Itoa(s.pid) + "/root"
	rest, ok := strings.CutPrefix(p, root)
	if !ok || (rest != "" && rest[0] != '/') {
		return ""
	}
	return s.inRoot("/" + strings.TrimPrefix(rest, "/"))
}

// errTraefikNotFile and errTraefikTooLarge are files traefikReadFile does
// not read.
var (
	errTraefikNotFile  = errors.New("not a regular file")
	errTraefikTooLarge = errors.New("larger than 64 MiB")
)

// traefikMaxFileSize bounds a configuration, certificate or ACME storage
// file the scan reads.
const traefikMaxFileSize = 64 << 20

// traefikReadFile reads a file Traefik's configuration names. A container
// decides what is at that path, so it reads neither a FIFO, socket or device,
// which would block or never end, nor a file over traefikMaxFileSize.
func traefikReadFile(afs *afero.Afero, p string) ([]byte, error) {
	if err := traefikCheckFile(afs, p); err != nil {
		return nil, err
	}
	return afs.ReadFile(p)
}

// traefikProcRoot matches a path below a process's root.
var traefikProcRoot = regexp.MustCompile(`^/proc/[0-9]+/root(/|$)`)

// traefikCheckFile returns an error for a path traefikReadFile does not read.
// Below a process root, the file inRoot resolved must still not be a link
// when it is read: a container can replace it in between, which narrows to
// the time between this check and the read, since reading over ssh cannot
// resolve a path inside a root the way openat2 does.
func traefikCheckFile(afs *afero.Afero, p string) error {
	if p == "" {
		return &fs.PathError{Op: "read", Path: p, Err: fs.ErrNotExist}
	}
	if traefikProcRoot.MatchString(p) {
		if ls, ok := afs.Fs.(afero.Lstater); ok {
			if info, _, err := ls.LstatIfPossible(p); err == nil && info.Mode()&fs.ModeSymlink != 0 {
				return &fs.PathError{Op: "read", Path: p, Err: errTraefikNotFile}
			}
		}
	}
	st, err := afs.Stat(p)
	if err != nil {
		return err
	}
	if !traefikReadableBinary(st.Mode()) {
		return &fs.PathError{Op: "read", Path: p, Err: errTraefikNotFile}
	}
	if st.Size() > traefikMaxFileSize {
		return &fs.PathError{Op: "read", Path: p, Err: errTraefikTooLarge}
	}
	return nil
}

// findTraefikStart returns how Traefik is started: the running process, or
// the process a scanned image starts, or else the traefik systemd service. It
// reports false when none of them starts Traefik. A process in a container
// running on the scanned host is read through its process root, and only
// when no process outside a container runs Traefik.
func findTraefikStart(runtime *plugin.Runtime, afs *afero.Afero) (traefikStart, bool) {
	var contained *traefikStart
	for _, l := range findServerLaunches(runtime, traefikLaunch) {
		start := traefikStart{argv0: l.Argv[0], args: l.Argv[1:], env: l.Env, dir: l.Dir, pid: l.Pid, afs: afs}
		if l.Source == serverLaunchProcess && !sameMountNamespace(afs, l.Pid) {
			if contained == nil {
				// The working directory reads as the process sees it.
				start.contained = true
				contained = &start
			}
			continue
		}
		return start, true
	}
	if contained != nil {
		return *contained, true
	}
	argv, env, _ := systemdServiceLaunch(afs, systemdDropInDirs(runtime, afs), "traefik.service")
	if len(argv) > 0 {
		return traefikStart{argv0: argv[0], args: argv[1:], env: env, afs: afs}, true
	}
	return traefikStart{}, false
}

// sameMountNamespace reports whether a process sees the filesystem the scan
// reads: whether it is in the mount namespace of the system's pid 1. When the
// namespaces cannot be read, which takes root, it assumes so.
func sameMountNamespace(afs *afero.Afero, pid int) bool {
	lr, ok := afs.Fs.(afero.LinkReader)
	if !ok || pid <= 0 {
		return true
	}
	system, err := lr.ReadlinkIfPossible("/proc/1/ns/mnt")
	if err != nil {
		return true
	}
	own, err := lr.ReadlinkIfPossible(path.Join("/proc", strconv.Itoa(pid), "ns/mnt"))
	if err != nil {
		return true
	}
	return own == system
}

// traefikConfigBases are where Traefik looks for traefik.toml, traefik.yaml
// and traefik.yml, in order, when no --configFile names its static
// configuration.
var traefikConfigBases = []string{"/etc/traefik/traefik", "$XDG_CONFIG_HOME/traefik", "$HOME/.config/traefik", "./traefik"}

// errTraefikConfigNotFound is a --configFile this scan cannot find. Traefik
// does not start without it, so a running Traefik reads one this scan does
// not see.
var errTraefikConfigNotFound = errors.New("traefik's --configFile is not on the scanned filesystem")

// traefikStaticConfig reads Traefik's static configuration the way Traefik
// loads it, see traefikReadStatic.
func traefikStaticConfig(afs *afero.Afero, start traefikStart) (traefik.Keys, string, error) {
	keys, _, file, err := traefikReadStatic(afs, start)
	return keys, file, err
}

// traefikReadStatic reads Traefik's static configuration the way Traefik
// loads it: the file --configFile names or else the first configuration file
// at the places Traefik looks; without one, the command-line flags; without
// those, the TRAEFIK_ environment variables. It returns the names as written
// alongside the keys, and the file it read, "" for flags and the environment.
func traefikReadStatic(afs *afero.Afero, start traefikStart) (traefik.Keys, traefik.NameCase, string, error) {
	var candidates []string
	configFile := traefik.ConfigFileFlag(start.args)
	if configFile != "" {
		candidates = []string{start.resolve(configFile)}
	} else {
		for _, base := range traefikConfigBases {
			// Like Traefik, an unset variable expands to nothing, so without
			// XDG_CONFIG_HOME it looks for /traefik.toml, and a relative
			// value is relative to the working directory.
			base = os.Expand(base, func(v string) string { return start.env[v] })
			for _, ext := range []string{".toml", ".yaml", ".yml"} {
				candidates = append(candidates, start.resolve(base+ext))
			}
		}
	}

	for _, f := range candidates {
		data, err := traefikReadFile(afs, f)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, nil, f, err
		}
		tree, err := traefik.ParseFile(f, data)
		if err != nil {
			return nil, nil, f, err
		}
		return traefik.Flatten(tree), traefik.NameCaseOf(tree), f, nil
	}

	if configFile != "" {
		return nil, nil, candidates[0], errTraefikConfigNotFound
	}
	if flags := traefik.FlagKeys(start.args); len(flags) > 0 {
		return flags, traefik.NameCaseOfDotted(traefik.FlagNames(start.args)), "", nil
	}
	return traefik.EnvKeys(start.env), nil, "", nil
}

// traefikDynamicFiles lists the files the file provider reads: its filename,
// or the .toml, .yaml and .yml files in its directory and the directories
// below it, in name order.
func traefikDynamicFiles(afs *afero.Afero, static traefik.Static, start traefikStart) []string {
	if static.FileFilename != "" {
		return []string{start.resolve(static.FileFilename)}
	}
	if static.FileDirectory == "" {
		return nil
	}
	var files []string
	_ = afs.Walk(start.resolve(static.FileDirectory), func(p string, info fs.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		switch strings.ToLower(path.Ext(p)) {
		case ".toml", ".yaml", ".yml":
			if f := start.remap(p); f != "" {
				files = append(files, f)
			}
		}
		return nil
	})
	return files
}

func traefikWebsites(runtime *plugin.Runtime) ([]websiteEntry, error) {
	conn := runtime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	start, started := findTraefikStart(runtime, afs)
	keys, staticFile, err := traefikStaticConfig(afs, start)
	if err != nil {
		return nil, err
	}
	// Without a configuration file and without anything that starts it,
	// Traefik is installed but has nothing to serve.
	if !started && staticFile == "" {
		return nil, nil
	}
	static := traefik.NewStatic(keys)

	var routers []traefik.Router
	var certFiles []string
	defaultCert := ""
	for _, f := range traefikDynamicFiles(afs, static, start) {
		data, err := traefikReadFile(afs, f)
		if err != nil {
			log.Debug().Err(err).Str("file", f).Msg("websites> cannot read traefik dynamic configuration")
			continue
		}
		tree, err := traefik.ParseFile(f, data)
		if err != nil {
			// Traefik renders Go templates in these files before it parses
			// them, which is left out here.
			log.Debug().Err(err).Str("file", f).Msg("websites> cannot parse traefik dynamic configuration")
			continue
		}
		d := traefik.NewDynamic(traefik.Flatten(tree), f)
		routers = append(routers, d.Routers...)
		for _, c := range d.Certificates {
			if len(c.Stores) == 0 || slices.Contains(c.Stores, "default") {
				certFiles = append(certFiles, start.resolve(c.CertFile))
			}
		}
		if d.DefaultCertificate != "" {
			defaultCert = start.resolve(d.DefaultCertificate)
		}
	}
	if static.Docker {
		routers = append(routers, traefikDockerRouters(runtime, static)...)
	}

	certs := &traefikCerts{runtime: runtime, afs: afs, files: certFiles, defaultFile: defaultCert}
	for _, storage := range static.ACMEStorage {
		certs.acme = append(certs.acme, start.resolve(storage))
	}
	slices.Sort(certs.acme)
	return traefikWebsiteEntries(static, append(traefikInternalRouters(static, staticFile), routers...), staticFile, certs), nil
}

// traefikDockerRouters reads the routers of the running containers' labels.
// The containers come from the Docker daemon mql talks to; on a connection
// that cannot reach the host's daemon there are none.
func traefikDockerRouters(runtime *plugin.Runtime, static traefik.Static) []traefik.Router {
	o, err := NewResource(runtime, "docker", map[string]*llx.RawData{})
	if err != nil {
		return nil
	}
	containers := o.(*mqlDocker).GetContainers()
	if containers.Error != nil {
		log.Debug().Err(containers.Error).Msg("websites> cannot list docker containers for traefik's docker provider")
		return nil
	}
	var routers []traefik.Router
	for _, raw := range containers.Data {
		c, ok := raw.(*mqlDockerContainer)
		if !ok || c.State.Data != "running" {
			continue
		}
		tc := traefik.Container{Labels: map[string]string{}}
		if len(c.Names.Data) > 0 {
			tc.Name, _ = c.Names.Data[0].(string)
		}
		for k, v := range c.Labels.Data {
			if s, ok := v.(string); ok {
				tc.Labels[k] = s
			}
		}
		routers = append(routers, traefik.DockerRouters(tc, static.DockerExposedByDefault, static.DockerDefaultRule)...)
	}
	return routers
}

// traefikInternalRouters are the routers Traefik adds for an insecure API:
// the API under /api and the dashboard for everything else, on the traefik
// entry point. staticFile is the file that turns the API on.
func traefikInternalRouters(static traefik.Static, staticFile string) []traefik.Router {
	if !static.APIInsecure {
		return nil
	}
	routers := []traefik.Router{{
		Name:        "api@internal",
		Rule:        "PathPrefix(`/api`)",
		EntryPoints: []string{traefik.InternalEntryPoint},
		Service:     "api@internal",
		Priority:    1<<63 - 2,
		File:        staticFile,
	}}
	if static.APIDashboard {
		routers = append(routers, traefik.Router{
			Name:        "dashboard@internal",
			Rule:        "PathPrefix(`/`)",
			EntryPoints: []string{traefik.InternalEntryPoint},
			Service:     "dashboard@internal",
			Priority:    1<<63 - 3,
			File:        staticFile,
		})
	}
	return routers
}

// traefikSite is a site of one entry point while its routers are read.
type traefikSite struct {
	name    string
	target  string
	tls     bool
	file    string
	decided bool
}

// traefikWebsiteEntries turns Traefik's entry points and routers into one
// entry per host name a router's rule names on each entry point the router
// listens on, highest priority first, and one unnamed entry for the requests
// no host rule claims. A name's requests for `/` go to the service of the
// highest-priority router that tests nothing but the host; a router that also
// tests a path names the site without deciding `/`, which then goes where a
// router for every host sends it. An entry point that redirects every request
// to another one serves only the redirect.
func traefikWebsiteEntries(static traefik.Static, routers []traefik.Router, staticFile string, certs *traefikCerts) []websiteEntry {
	defaults := static.DefaultEntryPoints()
	var entries []websiteEntry
	for _, ep := range static.EntryPoints {
		add := func(s traefikSite, isDefault bool) {
			e := websiteEntry{
				name:        s.name,
				address:     websiteAddress(ep.Address),
				port:        ep.Port,
				tls:         s.tls,
				source:      "traefik",
				file:        s.file,
				proxyTarget: s.target,
				isDefault:   isDefault,
			}
			if s.tls && certs != nil {
				name := s.name
				e.certs = func() ([]any, error) { return certs.forName(name) }
			}
			entries = append(entries, e)
		}
		if ep.RedirectTo != "" {
			add(traefikSite{tls: ep.TLS, file: staticFile}, true)
			continue
		}

		var on []traefik.Router
		for _, r := range routers {
			if slices.Contains(r.EntryPoints, ep.Name) || (len(r.EntryPoints) == 0 && slices.Contains(defaults, ep.Name)) {
				on = append(on, r)
			}
		}
		slices.SortStableFunc(on, func(a, b traefik.Router) int {
			switch {
			case a.Priority > b.Priority:
				return -1
			case a.Priority < b.Priority:
				return 1
			}
			return strings.Compare(a.Name, b.Name)
		})

		var named []*traefikSite
		var fallback *traefikSite
		for _, r := range on {
			alts, err := traefik.RuleAlternatives(r.Rule)
			if err != nil {
				continue
			}
			tls := r.TLS || ep.TLS
			for _, a := range alts {
				if a.Hosts == nil {
					if a.HostOnly && fallback == nil {
						fallback = &traefikSite{target: r.Service, tls: tls, file: r.File}
					}
					continue
				}
				for _, h := range a.Hosts {
					i := slices.IndexFunc(named, func(s *traefikSite) bool { return s.name == h })
					if i < 0 {
						named = append(named, &traefikSite{name: h, tls: tls, file: r.File})
						i = len(named) - 1
					}
					if s := named[i]; a.HostOnly && !s.decided {
						s.target, s.tls, s.file, s.decided = r.Service, tls, r.File, true
					}
				}
			}
		}

		for _, s := range named {
			if !s.decided && fallback != nil {
				s.target = fallback.target
			}
			add(*s, false)
		}
		switch {
		case fallback != nil:
			add(*fallback, true)
		case len(named) == 0:
			add(traefikSite{tls: ep.TLS, file: staticFile}, true)
		}
	}
	return entries
}

// traefikCerts are the certificates of Traefik's default TLS store, read
// once, on first use, for every site: the file provider's certificates, the
// certificates its ACME resolvers stored, and the default certificate.
type traefikCerts struct {
	runtime     *plugin.Runtime
	afs         *afero.Afero
	files       []string
	acme        []string
	defaultFile string

	once       sync.Once
	certs      []siteCertificate
	defaultIdx int
	err        error
}

// forName returns the certificates Traefik presents for a site name. Without
// a configured default certificate, Traefik presents one it generates, which
// no file holds.
func (c *traefikCerts) forName(name string) ([]any, error) {
	c.once.Do(c.load)
	if c.err != nil {
		return nil, c.err
	}
	return siteCertificatesFor(name, c.certs, c.defaultIdx), nil
}

func (c *traefikCerts) load() {
	c.defaultIdx = -1
	add := func(p string) bool {
		if err := traefikCheckFile(c.afs, p); errors.Is(err, errTraefikNotFile) || errors.Is(err, errTraefikTooLarge) {
			log.Debug().Err(err).Msg("websites> not reading traefik certificate")
			return false
		}
		cert, ok, err := readSiteCertificate(c.runtime, p, nil, nil)
		if err != nil {
			c.err = err
			return false
		}
		if ok {
			c.certs = append(c.certs, cert)
		}
		return ok
	}
	for _, p := range c.files {
		add(p)
		if c.err != nil {
			return
		}
	}
	for _, p := range c.acme {
		if c.err = c.loadACME(p); c.err != nil {
			return
		}
	}
	if c.defaultFile != "" && add(c.defaultFile) {
		c.defaultIdx = len(c.certs) - 1
	}
}

// traefikACMEStore is the part of an ACME resolver's storage file websites
// reads: per resolver, the certificates it obtained and the domains each is
// for. The file also holds the account's and each certificate's private key,
// which are not read.
type traefikACMEStore map[string]*struct {
	Certificates []struct {
		Domain struct {
			Main string   `json:"main"`
			SANs []string `json:"sans"`
		} `json:"domain"`
		Certificate string `json:"certificate"`
	} `json:"Certificates"`
}

// loadACME reads the certificates of an ACME storage file. A file that does
// not exist yet holds none.
func (c *traefikCerts) loadACME(p string) error {
	data, err := traefikReadFile(c.afs, p)
	if err != nil {
		return certificateReadError(err)
	}
	for _, e := range parseTraefikACMEStore(data) {
		cert, ok, err := newSiteCertificate(c.runtime, e.pem, e.names, nil)
		if err != nil {
			return err
		}
		if ok {
			c.certs = append(c.certs, cert)
		}
	}
	return nil
}

// traefikACMECertificate is a certificate an ACME resolver stored.
type traefikACMECertificate struct {
	names []string
	pem   string
}

// parseTraefikACMEStore reads an ACME storage file into its certificates, in
// resolver name order: each certificate's PEM, and the domains it is for.
// A storage file that cannot be parsed holds none.
func parseTraefikACMEStore(data []byte) []traefikACMECertificate {
	var store traefikACMEStore
	if err := json.Unmarshal(data, &store); err != nil {
		return nil
	}
	resolvers := make([]string, 0, len(store))
	for r := range store {
		resolvers = append(resolvers, r)
	}
	slices.Sort(resolvers)

	var res []traefikACMECertificate
	for _, r := range resolvers {
		if store[r] == nil {
			continue
		}
		for _, cert := range store[r].Certificates {
			pem, err := base64.StdEncoding.DecodeString(cert.Certificate)
			if err != nil || len(pem) == 0 {
				continue
			}
			var names []string
			for _, n := range append([]string{cert.Domain.Main}, cert.Domain.SANs...) {
				if n = websiteName(n); n != "" {
					names = appendUnique(names, n)
				}
			}
			res = append(res, traefikACMECertificate{names: names, pem: string(pem)})
		}
	}
	return res
}
