// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/users"
)

// dockerdPlatform holds what dockerd uses on one OS when nothing configures
// it otherwise.
type dockerdPlatform struct {
	// configFile is where dockerd reads its configuration from unless
	// --config-file names another file.
	configFile string
	// host is the address dockerd listens on when no host is configured.
	host string
	// dataRoot is the default root directory of the daemon's state.
	dataRoot string
	// binaries are where Docker's packages and installers put dockerd.
	binaries []string
}

var (
	dockerdLinux = dockerdPlatform{
		configFile: "/etc/docker/daemon.json",
		host:       "unix:///var/run/docker.sock",
		dataRoot:   "/var/lib/docker",
		binaries: []string{
			"/usr/bin/dockerd",
			"/usr/sbin/dockerd",
			"/usr/local/bin/dockerd",
			"/usr/local/sbin/dockerd",
			"/bin/dockerd",
			"/snap/docker/current/bin/dockerd",
		},
	}
	// Docker Engine on Windows (docs.docker.com/engine/daemon and Microsoft's
	// "Configure Docker in Windows"): the configuration file and the state
	// live under %ProgramData%\docker, and the Engine API listens on the
	// docker_engine named pipe.
	dockerdWindows = dockerdPlatform{
		configFile: `C:\ProgramData\docker\config\daemon.json`,
		host:       "npipe:////./pipe/docker_engine",
		dataRoot:   `C:\ProgramData\docker`,
		binaries: []string{
			// Docker Engine installed on its own (Microsoft's install script, static binaries)
			`C:\Program Files\Docker\dockerd.exe`,
			// Docker Desktop, which runs it in Windows containers mode
			`C:\Program Files\Docker\Docker\resources\dockerd.exe`,
		},
	}
)

// Docker Desktop for Mac runs dockerd inside its Linux VM, so dockerd keeps
// its Linux defaults for the listener and the data root. Its configuration
// is the per-user file Settings > Docker Engine edits,
// ~/.docker/daemon.json, which Docker Desktop hands to the VM's dockerd
// (docs.docker.com/engine/daemon: "Docker Desktop: $HOME/.docker/daemon.json").
// /etc/docker/daemon.json on the Mac is not read by anything.
const (
	dockerDesktopConfigFile = ".docker/daemon.json"
	dockerDesktopMacBackend = "/Applications/Docker.app/Contents/MacOS/com.docker.backend"
)

func dockerdPlatformFor(osFamily string) dockerdPlatform {
	if osFamily == "windows" {
		return dockerdWindows
	}
	return dockerdLinux
}

// dockerdDarwin is Docker Desktop for Mac's layout for a user whose
// configuration file is configFile.
func dockerdDarwin(configFile string) dockerdPlatform {
	p := dockerdLinux
	p.configFile = configFile
	p.binaries = []string{dockerDesktopMacBackend}
	return p
}

// dockerDesktopUserCommand lists who runs which program and who is logged in
// to the desktop, the two ways to tell whose Docker Desktop this is.
const dockerDesktopUserCommand = "ps -axo uid=,comm= && echo --- && stat -f %u /dev/console"

// parseDockerDesktopUser returns the user Docker Desktop's configuration
// belongs to, from the output of dockerDesktopUserCommand and the users'
// homes by uid. That is the user logged in to the desktop, who starts Docker
// Desktop. A running Docker Desktop backend only confirms it: only the
// backend at its installed path counts (/Applications/Docker.app, or
// ~/Applications/Docker.app in its own user's home), since anyone can run a
// program of that name. Without a console user, the backend's owner is
// used. It reports false rather than guess when backends run for more than
// one user, when the backend's owner is not the console user, or when
// neither is known.
func parseDockerDesktopUser(out string, homes map[int64]string) (int64, bool) {
	ps, consoleOut, _ := strings.Cut(out, "---")
	backends := map[int64]struct{}{}
	for line := range strings.SplitSeq(ps, "\n") {
		uidStr, comm, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		uid, err := strconv.ParseInt(uidStr, 10, 64)
		if err != nil {
			continue
		}
		comm = strings.TrimSpace(comm)
		home, hasHome := homes[uid]
		if comm == dockerDesktopMacBackend || (hasHome && comm == path.Join(home, dockerDesktopMacBackend)) {
			backends[uid] = struct{}{}
		}
	}
	if len(backends) > 1 {
		return -1, false
	}
	console, err := strconv.ParseInt(strings.TrimSpace(consoleOut), 10, 64)
	if err == nil && console > 0 {
		if _, ok := backends[console]; len(backends) == 1 && !ok {
			return -1, false
		}
		return console, true
	}
	for uid := range backends {
		return uid, true
	}
	return -1, false
}

// dockerDesktopConfigPath returns the Docker Desktop configuration file on a
// Mac: ~/.docker/daemon.json of the user parseDockerDesktopUser names. Other
// users' files are never used, since any user can write one. It returns ""
// when that user cannot be determined, as on a mounted disk where no command
// runs.
func (d *mqlDockerDaemon) dockerDesktopConfigPath() string {
	out, ok := runCommandQuiet(d.MqlRuntime, dockerDesktopUserCommand)
	if !ok {
		return ""
	}
	users, err := targetUserHomes(d.MqlRuntime)
	if err != nil {
		log.Debug().Err(err).Msg("docker.daemon> cannot list user homes")
		return ""
	}
	homes := make(map[int64]string, len(users))
	for _, u := range users {
		homes[u.uid] = u.home
	}
	uid, ok := parseDockerDesktopUser(out, homes)
	if !ok {
		return ""
	}
	if home, ok := homes[uid]; ok {
		return path.Join(home, dockerDesktopConfigFile)
	}
	return ""
}

type mqlDockerDaemonInternal struct {
	lock   sync.Mutex
	loaded bool
	// platform holds dockerd's defaults on the target's OS
	platform dockerdPlatform
	// installed is whether the target has a dockerd: a running one, its
	// configuration file, or its binary
	installed bool
	// proc is the running dockerd, nil when there is none
	proc *mqlProcess
	// cmdline is what its command line sets
	cmdline dockerdCommandLine
}

// initDockerDaemon makes `docker.daemon` the same resource whether it is
// reached through the docker field or by its own name: every field reads the
// target on demand, so neither needs anything from the other.
func initDockerDaemon(_ *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return args, nil, nil
}

func (d *mqlDocker) daemon() (*mqlDockerDaemon, error) {
	r, err := NewResource(d.MqlRuntime, "docker.daemon", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return r.(*mqlDockerDaemon), nil
}

// load finds the running dockerd and parses its command line, once.
func (d *mqlDockerDaemon) load() {
	d.lock.Lock()
	defer d.lock.Unlock()
	if d.loaded {
		return
	}
	d.loaded = true
	d.cmdline = dockerdCommandLine{settings: map[string]any{}}
	osFamily := runtimeOSFamily(d.MqlRuntime)
	d.platform = dockerdPlatformFor(osFamily)
	if osFamily == "darwin" {
		d.platform = dockerdDarwin(d.dockerDesktopConfigPath())
	}

	if proc := findDockerdProcess(d.MqlRuntime); proc != nil {
		d.installed = true
		command := proc.GetCommand()
		if command.Error != nil {
			log.Debug().Err(command.Error).Msg("docker.daemon> cannot read the dockerd command line")
		} else {
			d.proc = proc
			d.cmdline = parseDockerdCommandLine(command.Data)
		}
	}
	if !d.installed {
		afs := connectionAfs(d.MqlRuntime)
		for _, p := range append([]string{d.configFilePath()}, d.platform.binaries...) {
			if p == "" {
				continue
			}
			if ok, _ := afs.Exists(p); ok {
				d.installed = true
				break
			}
		}
	}
}

// configFilePath is the configuration file dockerd reads. The caller holds
// the lock or has called load.
func (d *mqlDockerDaemon) configFilePath() string {
	if d.cmdline.configFile != "" {
		return d.cmdline.configFile
	}
	return d.platform.configFile
}

// isDockerdExecutable reports whether a process executable is dockerd:
// dockerd on Unix, dockerd.exe on Windows, whichever separator the path uses.
func isDockerdExecutable(exe string) bool {
	name := exe[strings.LastIndexAny(exe, `\/`)+1:]
	return name == "dockerd" || strings.EqualFold(name, "dockerd.exe")
}

// findDockerdProcess returns the running dockerd, or nil when there is none or
// the process list cannot be read, as on an image or a mounted filesystem.
func findDockerdProcess(runtime *plugin.Runtime) *mqlProcess {
	obj, err := CreateResource(runtime, "processes", nil)
	if err != nil {
		return nil
	}
	list := obj.(*mqlProcesses).GetList()
	if list.Error != nil {
		log.Debug().Err(list.Error).Msg("docker.daemon> cannot list processes")
		return nil
	}
	for _, p := range list.Data {
		proc := p.(*mqlProcess)
		exe := proc.GetExecutable()
		if exe.Error != nil || !isDockerdExecutable(exe.Data) {
			continue
		}
		// any user can start a process named dockerd, with a --config-file of
		// their choosing, so the same admission rules as for the kubelet apply
		if kubeletProcessAllowed(runtime, proc) {
			return proc
		}
	}
	return nil
}

func (d *mqlDockerDaemon) process() (*mqlProcess, error) {
	d.load()
	if d.proc == nil {
		d.Process.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d.proc, nil
}

func (d *mqlDockerDaemon) configFile() (*mqlFile, error) {
	d.load()
	if d.configFilePath() == "" {
		// Docker Desktop on a Mac whose user cannot be determined
		d.ConfigFile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(d.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(d.configFilePath()),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (d *mqlDockerDaemon) configuration() (map[string]any, error) {
	d.load()
	if d.configFilePath() == "" {
		if !d.installed {
			return map[string]any{}, nil
		}
		// Reading some user's file instead would let any user decide what
		// this reports.
		return nil, errors.New("cannot determine which user's Docker Desktop configuration applies: nobody is logged in to the desktop and no single user runs Docker Desktop, or the user running it is not the one logged in")
	}
	f := d.GetConfigFile()
	if f.Error != nil {
		return nil, f.Error
	}
	content := f.Data.GetContent()
	if content.Error != nil {
		return nil, content.Error
	}
	file, err := parseDockerDaemonJSON(content.Data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse %s: %w", f.Data.Path.Data, err))
	}
	return redactDockerSettings(mergeDockerDaemonConfig(file, d.cmdline.settings)), nil
}

// redactDockerSettings returns a copy of the daemon's settings without the
// credentials they can hold: logging driver options such as splunk-token and
// logentries-token, and passwords in the URL of a proxy, a registry mirror or
// a logging endpoint.
func redactDockerSettings(cfg map[string]any) map[string]any {
	res := redactSettings(cfg)

	// syslog-tls-key names a key file, it does not hold the key.
	if raw, ok := cfg["log-opts"].(map[string]any); ok {
		if keyFile, ok := raw["syslog-tls-key"]; ok {
			res["log-opts"].(map[string]any)["syslog-tls-key"] = keyFile
		}
	}

	// daemon.json has the proxies under "proxies", the --http-proxy and
	// --https-proxy flags set them at the top level.
	redactDockerProxies(res)
	if proxies, ok := res["proxies"].(map[string]any); ok {
		redactDockerProxies(proxies)
	}
	return res
}

// redactDockerProxies redacts the proxies written without a scheme, which
// dockerd takes as http://. Parsed as they are, the user in
// "user:password@proxy:3128" would be the scheme.
func redactDockerProxies(m map[string]any) {
	for _, key := range []string{"http-proxy", "https-proxy"} {
		if s, ok := m[key].(string); ok && !strings.Contains(s, "://") {
			m[key] = strings.TrimPrefix(redactURL("http://"+s), "http://")
		}
	}
}

// parseDockerDaemonJSON decodes a daemon.json. An empty file sets nothing.
func parseDockerDaemonJSON(content string) (map[string]any, error) {
	res := map[string]any{}
	if strings.TrimSpace(content) == "" {
		return res, nil
	}
	if err := json.Unmarshal([]byte(content), &res); err != nil {
		return nil, err
	}
	return res, nil
}

// mergeDockerDaemonConfig fills in what the configuration file leaves out
// with what the command line sets. dockerd refuses to start when both set the
// same setting, so the two never disagree on a running daemon. The one
// exception is `runtimes`: dockerd registers the runtimes of both, which is
// how a distribution's unit adds one with --add-runtime (SUSE adds `oci`)
// next to those an administrator configures in daemon.json.
func mergeDockerDaemonConfig(file map[string]any, flags map[string]any) map[string]any {
	res := make(map[string]any, len(file)+len(flags))
	maps.Copy(res, flags)
	maps.Copy(res, file)
	flagRuntimes, _ := flags["runtimes"].(map[string]any)
	fileRuntimes, _ := file["runtimes"].(map[string]any)
	if len(flagRuntimes) > 0 && len(fileRuntimes) > 0 {
		runtimes := make(map[string]any, len(flagRuntimes)+len(fileRuntimes))
		maps.Copy(runtimes, flagRuntimes)
		maps.Copy(runtimes, fileRuntimes)
		res["runtimes"] = runtimes
	}
	return res
}

func (d *mqlDockerDaemon) settings() (map[string]any, error) {
	cfg := d.GetConfiguration()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	m, _ := cfg.Data.(map[string]any)
	return m, nil
}

// notInstalled reports whether the target has no dockerd, and if so marks
// field null: a setting dockerd would default to says nothing about a host
// that does not run it.
func notInstalled[T any](d *mqlDockerDaemon, field *plugin.TValue[T]) bool {
	d.load()
	if d.installed {
		return false
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return true
}

func (d *mqlDockerDaemon) boolSetting(field *plugin.TValue[bool], key string, def bool) (bool, error) {
	if notInstalled(d, field) {
		return false, nil
	}
	cfg, err := d.settings()
	if err != nil {
		return false, err
	}
	return dockerBool(cfg, key, def), nil
}

func (d *mqlDockerDaemon) stringSetting(field *plugin.TValue[string], key string, def string) (string, error) {
	if notInstalled(d, field) {
		return "", nil
	}
	cfg, err := d.settings()
	if err != nil {
		return "", err
	}
	return dockerString(cfg, key, def), nil
}

func (d *mqlDockerDaemon) listSetting(key string) ([]any, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	return dockerStringList(cfg[key]), nil
}

// dockerBool returns a boolean setting, or def when it is not set.
func dockerBool(cfg map[string]any, key string, def bool) bool {
	if b, ok := cfg[key].(bool); ok {
		return b
	}
	return def
}

// dockerString returns a string setting, or def when it is not set or empty,
// which dockerd treats as not set.
func dockerString(cfg map[string]any, key string, def string) string {
	if s, ok := cfg[key].(string); ok && s != "" {
		return s
	}
	return def
}

func dockerStringList(v any) []any {
	res := []any{}
	list, _ := v.([]any)
	for _, e := range list {
		if s, ok := e.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

func (d *mqlDockerDaemon) icc() (bool, error) {
	return d.boolSetting(&d.Icc, "icc", true)
}

func (d *mqlDockerDaemon) usernsRemap() (string, error) {
	return d.stringSetting(&d.UsernsRemap, "userns-remap", "")
}

func (d *mqlDockerDaemon) liveRestore() (bool, error) {
	return d.boolSetting(&d.LiveRestore, "live-restore", false)
}

func (d *mqlDockerDaemon) noNewPrivileges() (bool, error) {
	return d.boolSetting(&d.NoNewPrivileges, "no-new-privileges", false)
}

func (d *mqlDockerDaemon) userlandProxy() (bool, error) {
	return d.boolSetting(&d.UserlandProxy, "userland-proxy", true)
}

func (d *mqlDockerDaemon) logDriver() (string, error) {
	return d.stringSetting(&d.LogDriver, "log-driver", "json-file")
}

func (d *mqlDockerDaemon) logLevel() (string, error) {
	return d.stringSetting(&d.LogLevel, "log-level", "info")
}

func (d *mqlDockerDaemon) logOpts() (map[string]any, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	res := map[string]any{}
	opts, _ := cfg["log-opts"].(map[string]any)
	for k, v := range opts {
		if s, ok := v.(string); ok {
			res[k] = s
		}
	}
	return res, nil
}

func (d *mqlDockerDaemon) insecureRegistries() ([]any, error) {
	return d.listSetting("insecure-registries")
}

func (d *mqlDockerDaemon) registryMirrors() ([]any, error) {
	return d.listSetting("registry-mirrors")
}

func (d *mqlDockerDaemon) authorizationPlugins() ([]any, error) {
	return d.listSetting("authorization-plugins")
}

func (d *mqlDockerDaemon) hosts() ([]any, error) {
	if notInstalled(d, &d.Hosts) {
		return nil, nil
	}
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	if d.proc == nil && len(dockerStringList(cfg["hosts"])) == 0 {
		// no command line to read: what docker.service starts dockerd with
		// says where it listens once it runs, and which socket systemd holds
		// open for it meanwhile
		if hosts := d.serviceUnitHosts(); len(hosts) > 0 {
			return hosts, nil
		}
	}
	return dockerHosts(cfg, d.platform.host), nil
}

// dockerServiceUnit is the systemd unit Docker's packages run dockerd from.
const dockerServiceUnit = "docker.service"

// serviceUnitHosts returns the --host flags of the dockerd command line in
// docker.service's ExecStart, with the unit's drop-ins and environment
// applied. It returns nil when the target has no such unit or the unit does
// not start dockerd.
func (d *mqlDockerDaemon) serviceUnitHosts() []any {
	if runtimeOSFamily(d.MqlRuntime) == "windows" {
		return nil
	}
	afs := connectionAfs(d.MqlRuntime)
	argv := systemdServiceArgv(afs, systemdDropInDirs(d.MqlRuntime, afs), dockerServiceUnit)
	if len(argv) == 0 || !isDockerdExecutable(argv[0]) {
		return nil
	}
	return dockerStringList(parseDockerdCommandLine(strings.Join(argv, " ")).settings["hosts"])
}

func (d *mqlDockerDaemon) sockets() ([]any, error) {
	if notInstalled(d, &d.Sockets) {
		return nil, nil
	}
	if runtimeOSFamily(d.MqlRuntime) == "windows" {
		// dockerd listens on a named pipe and TCP there, neither of them a file
		return []any{}, nil
	}
	hosts := d.GetHosts()
	if hosts.Error != nil {
		return nil, hosts.Error
	}
	paths, err := dockerSocketPaths(hosts.Data, func() ([]string, error) {
		return systemdActivationSocketPaths(d.MqlRuntime, dockerServiceUnit)
	})
	if err != nil {
		return nil, err
	}
	files, err := socketFiles(d.MqlRuntime, paths)
	if err != nil {
		return nil, err
	}
	res := make([]any, len(files))
	for i, f := range files {
		res[i] = f
	}
	return res, nil
}

// dockerSocketPaths returns the unix socket paths of the addresses dockerd
// listens on: the path of a unix:// address (dockerd's default socket for a
// bare "unix://"), and for fd://, the sockets systemd passes in, which
// unitPaths reads. Other addresses (tcp://, ssh://, npipe://) are not files.
func dockerSocketPaths(hosts []any, unitPaths func() ([]string, error)) ([]string, error) {
	defaultSocket := strings.TrimPrefix(dockerdLinux.host, "unix://")
	res := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			res = append(res, p)
		}
	}
	fdDone := false
	for _, h := range hosts {
		host, _ := h.(string)
		switch {
		case strings.HasPrefix(host, "unix://"):
			p := strings.TrimPrefix(host, "unix://")
			if p == "" {
				p = defaultSocket
			}
			add(p)
		case strings.HasPrefix(host, "fd://"):
			if fdDone {
				continue
			}
			fdDone = true
			paths, err := unitPaths()
			if err != nil {
				return nil, err
			}
			for _, p := range paths {
				add(p)
			}
		}
	}
	return res, nil
}

// systemdActivationSocketPaths returns the file system paths the socket units
// that activate a service listen on: the sockets systemd holds open and
// passes to the service, whether it runs or not. Every socket unit counts,
// since any of them may name the service in Service=. Ports, IP addresses and
// abstract sockets are not files and are left out. It is an error when no
// socket unit activates the service, since the sockets a daemon listening on
// fd:// gets are unknown then.
func systemdActivationSocketPaths(runtime *plugin.Runtime, service string) ([]string, error) {
	all, err := sharedSystemdSockets(runtime)
	if err != nil {
		return nil, err
	}
	list := all.GetList()
	if list.Error != nil {
		return nil, list.Error
	}
	paths := []string{}
	found := false
	for _, e := range list.Data {
		socket := e.(*mqlSystemdSocket)
		activates := socket.GetActivates()
		if activates.Error != nil {
			return nil, activates.Error
		}
		if !slices.Contains(strings.Fields(activates.Data), service) {
			continue
		}
		found = true
		addrs := socket.GetListenAddresses()
		if addrs.Error != nil {
			return nil, addrs.Error
		}
		for _, a := range addrs.Data {
			if p, _ := a.(string); strings.HasPrefix(p, "/") {
				paths = append(paths, p)
			}
		}
	}
	if !found {
		return nil, llx.NotFound(errors.New("no systemd socket unit activates " + service + ", which is configured to take its sockets from systemd (fd://)"))
	}
	return paths, nil
}

// socketFiles returns the sockets at the given paths, once each: paths that
// name the same file through a symlink (/var/run/docker.sock and
// /run/docker.sock) give one entry, under the path with every link resolved.
func socketFiles(runtime *plugin.Runtime, paths []string) ([]*mqlFile, error) {
	real := resolveTruststorePaths(runtime.Connection.(shared.Connection), paths)
	res := []*mqlFile{}
	seen := map[string]bool{}
	for _, p := range paths {
		if r, ok := real[p]; ok && strings.HasPrefix(r, "/") {
			p = r
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		f, err := socketFile(runtime, p)
		if err != nil {
			return nil, err
		}
		if f != nil {
			res = append(res, f)
		}
	}
	return res, nil
}

// socketFile returns the unix socket at a path a runtime's configuration
// names, or nil when no socket is there: nothing at all, as when the runtime
// is not running, or a file of another type, which nothing listens on. A
// path that cannot be checked is an error, so that an unprivileged scan does
// not read as a runtime without a socket.
func socketFile(runtime *plugin.Runtime, p string) (*mqlFile, error) {
	if !strings.HasPrefix(p, "/") {
		return nil, llx.MalformedData(fmt.Errorf("socket path %q is not absolute", p))
	}
	info, err := connectionAfs(runtime).Stat(p)
	if err != nil {
		if isAbsentPath(err) {
			return nil, nil
		}
		return nil, classifyFsError(fmt.Errorf("cannot stat %s: %w", p, err))
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, nil
	}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// singleSocketFile returns the socket at one path, with its symlinks
// resolved, or nil when no socket is there.
func singleSocketFile(runtime *plugin.Runtime, p string) (*mqlFile, error) {
	files, err := socketFiles(runtime, []string{p})
	if err != nil || len(files) == 0 {
		return nil, err
	}
	return files[0], nil
}

// dockerHosts returns the addresses dockerd listens on: the configured ones,
// or the platform's default listener when none is configured.
func dockerHosts(cfg map[string]any, defaultHost string) []any {
	hosts := dockerStringList(cfg["hosts"])
	if len(hosts) == 0 {
		return []any{defaultHost}
	}
	return hosts
}

// dockerTLS returns whether the Engine API serves TLS and whether it verifies
// client certificates, the way dockerd decides them: any tlsverify setting,
// true or false, turns TLS on; without one, verification follows tls.
func dockerTLS(cfg map[string]any) (bool, bool) {
	verify, verifySet := cfg["tlsverify"].(bool)
	tls, tlsSet := cfg["tls"].(bool)
	if verifySet {
		return true, verify
	}
	if tlsSet && tls {
		return true, true
	}
	return false, false
}

func (d *mqlDockerDaemon) tls() (bool, error) {
	if notInstalled(d, &d.Tls) {
		return false, nil
	}
	cfg, err := d.settings()
	if err != nil {
		return false, err
	}
	tls, _ := dockerTLS(cfg)
	return tls, nil
}

func (d *mqlDockerDaemon) tlsVerify() (bool, error) {
	if notInstalled(d, &d.TlsVerify) {
		return false, nil
	}
	cfg, err := d.settings()
	if err != nil {
		return false, err
	}
	_, verify := dockerTLS(cfg)
	return verify, nil
}

func (d *mqlDockerDaemon) settingFile(field *plugin.TValue[*mqlFile], key string) (*mqlFile, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	p := dockerString(cfg, key, "")
	if p == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(d.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (d *mqlDockerDaemon) tlsCaCert() (*mqlFile, error) {
	return d.settingFile(&d.TlsCaCert, "tlscacert")
}

func (d *mqlDockerDaemon) tlsCert() (*mqlFile, error) {
	return d.settingFile(&d.TlsCert, "tlscert")
}

func (d *mqlDockerDaemon) tlsKey() (*mqlFile, error) {
	return d.settingFile(&d.TlsKey, "tlskey")
}

func (d *mqlDockerDaemon) seccompProfile() (string, error) {
	return d.stringSetting(&d.SeccompProfile, "seccomp-profile", "builtin")
}

// selinuxEnabled reports whether dockerd labels containers. With
// selinux-enabled on, dockerd still turns labeling off when go-selinux finds
// SELinux disabled in the kernel: it only logs "Docker could not enable
// SELinux on the host system" (configureKernelSecuritySupport in moby's
// daemon/daemon_unix.go). SLES ships selinux-enabled true on AppArmor hosts.
func (d *mqlDockerDaemon) selinuxEnabled() (bool, error) {
	on, err := d.boolSetting(&d.SelinuxEnabled, "selinux-enabled", false)
	if err != nil || !on {
		return false, err
	}
	obj, err := CreateResource(d.MqlRuntime, "selinux", nil)
	if err != nil {
		return false, err
	}
	mode := obj.(*mqlSelinux).GetMode()
	if mode.Error != nil {
		return false, mode.Error
	}
	return selinuxLabelsContainers(mode.Data)
}

// selinuxLabelsContainers reports whether SELinux labels apply in a kernel
// running in the given selinux.mode. go-selinux's GetEnabled is true while
// selinuxfs is mounted, which it is in permissive mode as well as enforcing.
// An empty mode is a scanned disk or image without /etc/selinux/config,
// which has no SELinux.
func selinuxLabelsContainers(mode string) (bool, error) {
	switch mode {
	case "enforcing", "permissive":
		return true, nil
	case "disabled", "":
		return false, nil
	}
	return false, fmt.Errorf("unexpected SELinux mode %q", mode)
}

func (d *mqlDockerDaemon) cgroupParent() (string, error) {
	return d.stringSetting(&d.CgroupParent, "cgroup-parent", "")
}

func (d *mqlDockerDaemon) dataRoot() (string, error) {
	if notInstalled(d, &d.DataRoot) {
		return "", nil
	}
	cfg, err := d.settings()
	if err != nil {
		return "", err
	}
	root := dockerString(cfg, "data-root", d.platform.dataRoot)
	remap := dockerString(cfg, "userns-remap", "")
	// dockerd refuses userns-remap anywhere but Linux
	if remap == "" || runtimeOSFamily(d.MqlRuntime) == "windows" {
		return root, nil
	}

	afs := connectionAfs(d.MqlRuntime)
	var files [3][]byte
	for i, p := range []string{"/etc/passwd", "/etc/subuid", "/etc/subgid"} {
		data, err := afs.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		files[i] = data
	}
	effective, ok := dockerRemappedRoot(root, remap, files[0], files[1], files[2])
	if !ok {
		// dockerd cannot start with this remap, or the account it remaps to
		// is not in the local files; either way the directory is unknown
		d.DataRoot.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return effective, nil
}

// dockerRemapDefaultUser is the account dockerd remaps to, and creates if it
// is missing, for "userns-remap": "default".
const dockerRemapDefaultUser = "dockremap"

// dockerRemappedRoot returns the directory dockerd keeps its state in when
// userns-remap is set, the way moby's daemon/daemon_unix.go derives it:
// parseRemappedRoot resolves the user part of the setting to an account
// ("default" is dockremap, a number is a UID), setupRemappedRoot loads that
// account's ranges from /etc/subuid and /etc/subgid (LoadIdentityMapping,
// which matches lines by user name or UID, for subgid too), and
// setupDaemonRoot puts the state in <data-root>/<uid>.<gid>, the host IDs
// that container root maps to. Container ID 0 falls in the first range that
// holds any ID. The group part of the setting only has to exist, it picks no
// range. Remapping to root leaves IDs unmapped, so root becomes 0.0. It
// reports false when dockerd would refuse the setting: an unknown account,
// or one without subordinate ranges.
func dockerRemappedRoot(dataRoot, remap string, passwd, subuid, subgid []byte) (string, bool) {
	parts := strings.Split(remap, ":")
	if len(parts) > 2 || parts[0] == "" {
		return "", false
	}

	accounts, err := users.ParseEtcPasswd(bytes.NewReader(passwd))
	if err != nil {
		return "", false
	}
	name, uid, found := parts[0], int64(-1), false
	if n, err := strconv.ParseInt(name, 10, 32); err == nil {
		for _, a := range accounts {
			if a.Uid == n {
				name, uid, found = a.Name, a.Uid, true
				break
			}
		}
	} else {
		if name == "default" {
			name = dockerRemapDefaultUser
		}
		for _, a := range accounts {
			if a.Name == name {
				uid, found = a.Uid, true
				break
			}
		}
	}
	// dockerd creates dockremap when it is missing; any other account must exist
	if !found && parts[0] != "default" {
		return "", false
	}
	if found && name == "root" {
		return path.Join(dataRoot, "0.0"), true
	}

	hostUID, ok := firstSubordinateID(subuid, name, uid)
	if !ok {
		return "", false
	}
	hostGID, ok := firstSubordinateID(subgid, name, uid)
	if !ok {
		return "", false
	}
	return path.Join(dataRoot, fmt.Sprintf("%d.%d", hostUID, hostGID)), true
}

// firstSubordinateID returns the first ID of the first range an /etc/subuid
// or /etc/subgid file grants the account, matched by name or by UID (-1 for
// none). Lines that are not name:start:count are skipped, as moby/sys/user's
// ParseSubIDFilter does.
func firstSubordinateID(content []byte, name string, uid int64) (int64, bool) {
	uidStr := strconv.FormatInt(uid, 10)
	for line := range strings.SplitSeq(string(content), "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) != 3 {
			continue
		}
		if fields[0] != name && (uid < 0 || fields[0] != uidStr) {
			continue
		}
		start, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || start < 0 {
			continue
		}
		count, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || count < 1 {
			continue
		}
		return start, true
	}
	return 0, false
}

func (d *mqlDockerDaemon) storageDriver() (string, error) {
	return d.stringSetting(&d.StorageDriver, "storage-driver", "")
}

func (d *mqlDockerDaemon) experimental() (bool, error) {
	return d.boolSetting(&d.Experimental, "experimental", false)
}

func (d *mqlDockerDaemon) iptables() (bool, error) {
	return d.boolSetting(&d.Iptables, "iptables", true)
}

func (d *mqlDockerDaemon) ipForward() (bool, error) {
	return d.boolSetting(&d.IpForward, "ip-forward", true)
}

func (d *mqlDockerDaemon) defaultRuntime() (string, error) {
	return d.stringSetting(&d.DefaultRuntime, "default-runtime", "runc")
}

func (d *mqlDockerDaemon) runtimes() (map[string]any, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	return dockerRuntimes(cfg), nil
}

// dockerRuntimes maps each registered runtime to its binary, or to its
// runtimeType when it has a containerd shim of its own.
func dockerRuntimes(cfg map[string]any) map[string]any {
	res := map[string]any{}
	runtimes, _ := cfg["runtimes"].(map[string]any)
	for name, v := range runtimes {
		rt, _ := v.(map[string]any)
		target := dockerJSONString(rt, "path")
		if target == "" {
			target = dockerJSONString(rt, "runtimeType")
		}
		res[name] = target
	}
	return res
}

func (d *mqlDockerDaemon) features() (map[string]any, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	res := map[string]any{}
	features, _ := cfg["features"].(map[string]any)
	for k, v := range features {
		if b, ok := v.(bool); ok {
			res[k] = b
		}
	}
	return res, nil
}

type dockerUlimit struct {
	name       string
	soft, hard int64
}

// dockerUlimits returns the default-ulimits setting in name order. dockerd
// decodes it with Go's encoding/json, which matches keys regardless of case,
// so "soft" works as well as the documented "Soft".
func dockerUlimits(cfg map[string]any) []dockerUlimit {
	ulimits, _ := cfg["default-ulimits"].(map[string]any)
	res := make([]dockerUlimit, 0, len(ulimits))
	for name, v := range ulimits {
		u, _ := v.(map[string]any)
		res = append(res, dockerUlimit{
			name: name,
			soft: dockerJSONInt(u, "soft"),
			hard: dockerJSONInt(u, "hard"),
		})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].name < res[j].name })
	return res
}

func (d *mqlDockerDaemon) defaultUlimits() ([]any, error) {
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, u := range dockerUlimits(cfg) {
		r, err := CreateResource(d.MqlRuntime, "docker.daemon.ulimit", map[string]*llx.RawData{
			"__id": llx.StringData(u.name),
			"name": llx.StringData(u.name),
			"soft": llx.IntData(u.soft),
			"hard": llx.IntData(u.hard),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// dockerJSONValue looks a key up the way Go's encoding/json does: an exact
// match first, then one that differs only in case.
func dockerJSONValue(m map[string]any, key string) any {
	if v, ok := m[key]; ok {
		return v
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return nil
}

func dockerJSONString(m map[string]any, key string) string {
	s, _ := dockerJSONValue(m, key).(string)
	return s
}

func dockerJSONInt(m map[string]any, key string) int64 {
	switch v := dockerJSONValue(m, key).(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	}
	return 0
}

// dockerdCommandLine is what a dockerd command line sets: the configuration
// file it names, and its settings keyed as in daemon.json.
type dockerdCommandLine struct {
	configFile string
	settings   map[string]any
}

type dockerdFlagKind int

const (
	dockerdString dockerdFlagKind = iota
	dockerdBool
	dockerdInt
	// a flag that may repeat, collected in a list
	dockerdList
	// a flag that may repeat and holds a comma-separated list
	dockerdCommaList
	// key=value, collected in a map
	dockerdMap
	// name=soft[:hard]
	dockerdUlimitFlag
	// name=path
	dockerdRuntimeFlag
	// name or name=bool
	dockerdFeatureFlag
	// driver=key=value
	dockerdNetworkOptFlag
	// not a daemon setting
	dockerdIgnored
)

type dockerdFlag struct {
	// key is the setting's key in daemon.json
	key  string
	kind dockerdFlagKind
}

// dockerdShortFlags maps dockerd's one-letter flags to their long names.
var dockerdShortFlags = map[byte]string{
	'b': "bridge",
	'D': "debug",
	'G': "group",
	'H': "host",
	'h': "help",
	'l': "log-level",
	'p': "pidfile",
	'r': "restart",
	's': "storage-driver",
	'v': "version",
}

// dockerdFlags lists the dockerd flags whose daemon.json key differs from the
// flag's name, or whose value is not a single string. Any other flag is a
// string setting under its own name.
var dockerdFlags = map[string]dockerdFlag{
	"host":                             {"hosts", dockerdList},
	"registry-mirror":                  {"registry-mirrors", dockerdList},
	"insecure-registry":                {"insecure-registries", dockerdList},
	"authorization-plugin":             {"authorization-plugins", dockerdList},
	"storage-opt":                      {"storage-opts", dockerdList},
	"exec-opt":                         {"exec-opts", dockerdList},
	"label":                            {"labels", dockerdList},
	"dns":                              {"dns", dockerdCommaList},
	"dns-opt":                          {"dns-opts", dockerdList},
	"dns-search":                       {"dns-search", dockerdList},
	"cdi-spec-dir":                     {"cdi-spec-dirs", dockerdList},
	"host-gateway-ip":                  {"host-gateway-ips", dockerdList},
	"node-generic-resource":            {"node-generic-resources", dockerdList},
	"default-address-pool":             {"default-address-pools", dockerdList},
	"log-opt":                          {"log-opts", dockerdMap},
	"default-ulimit":                   {"default-ulimits", dockerdUlimitFlag},
	"add-runtime":                      {"runtimes", dockerdRuntimeFlag},
	"feature":                          {"features", dockerdFeatureFlag},
	"default-network-opt":              {"default-network-opts", dockerdNetworkOptFlag},
	"allow-nondistributable-artifacts": {"allow-nondistributable-artifacts", dockerdList},
	"debug":                            {"debug", dockerdBool},
	"tls":                              {"tls", dockerdBool},
	"tlsverify":                        {"tlsverify", dockerdBool},
	"raw-logs":                         {"raw-logs", dockerdBool},
	"experimental":                     {"experimental", dockerdBool},
	"cri-containerd":                   {"cri-containerd", dockerdBool},
	"selinux-enabled":                  {"selinux-enabled", dockerdBool},
	"iptables":                         {"iptables", dockerdBool},
	"ip6tables":                        {"ip6tables", dockerdBool},
	"ip-forward":                       {"ip-forward", dockerdBool},
	"ip-forward-no-drop":               {"ip-forward-no-drop", dockerdBool},
	"ip-masq":                          {"ip-masq", dockerdBool},
	"ipv6":                             {"ipv6", dockerdBool},
	"icc":                              {"icc", dockerdBool},
	"userland-proxy":                   {"userland-proxy", dockerdBool},
	"allow-direct-routing":             {"allow-direct-routing", dockerdBool},
	"live-restore":                     {"live-restore", dockerdBool},
	"init":                             {"init", dockerdBool},
	"no-new-privileges":                {"no-new-privileges", dockerdBool},
	"rootless":                         {"rootless", dockerdBool},
	"mtu":                              {"mtu", dockerdInt},
	"network-control-plane-mtu":        {"network-control-plane-mtu", dockerdInt},
	"network-diagnostic-port":          {"network-diagnostic-port", dockerdInt},
	"max-concurrent-downloads":         {"max-concurrent-downloads", dockerdInt},
	"max-concurrent-uploads":           {"max-concurrent-uploads", dockerdInt},
	"max-download-attempts":            {"max-download-attempts", dockerdInt},
	"shutdown-timeout":                 {"shutdown-timeout", dockerdInt},
	"cpu-rt-period":                    {"cpu-rt-period", dockerdInt},
	"cpu-rt-runtime":                   {"cpu-rt-runtime", dockerdInt},
	"restart":                          {"", dockerdIgnored},
	"validate":                         {"", dockerdIgnored},
	"version":                          {"", dockerdIgnored},
	"help":                             {"", dockerdIgnored},
}

// dockerdIsBool reports whether a flag takes no value of its own: dockerd's
// boolean flags accept only --flag or --flag=value.
func dockerdIsBool(name string) bool {
	switch name {
	case "restart", "validate", "version", "help":
		return true
	}
	return dockerdFlags[name].kind == dockerdBool
}

// parseDockerdCommandLine reads the flags of a dockerd command line, as the
// process list reports it, with the arguments separated by spaces. dockerd
// takes no arguments besides flags, so a word that is not a flag is the value
// of the flag before it.
func parseDockerdCommandLine(command string) dockerdCommandLine {
	res := dockerdCommandLine{settings: map[string]any{}}
	words := strings.Fields(command)
	if len(words) == 0 {
		return res
	}
	words = words[1:]
	for i := 0; i < len(words); i++ {
		word := words[i]
		if word == "--" {
			break
		}
		var names []string
		value, hasValue := "", false
		switch {
		case strings.HasPrefix(word, "--"):
			name := word[2:]
			if n, v, ok := strings.Cut(name, "="); ok {
				name, value, hasValue = n, v, true
			}
			names = []string{name}
		case strings.HasPrefix(word, "-") && len(word) > 1:
			// one-letter flags may be combined (-Dr); the first that takes
			// a value takes the rest of the word, or the next word
			short := word[1:]
			for j := 0; j < len(short); j++ {
				name, ok := dockerdShortFlags[short[j]]
				if !ok {
					break
				}
				names = append(names, name)
				if dockerdIsBool(name) {
					continue
				}
				if rest := short[j+1:]; rest != "" {
					value, hasValue = strings.TrimPrefix(rest, "="), true
				}
				break
			}
		default:
			continue
		}
		for k, name := range names {
			last := k == len(names)-1
			if dockerdIsBool(name) {
				b := true
				if last && hasValue {
					parsed, err := strconv.ParseBool(value)
					if err != nil {
						continue
					}
					b = parsed
				}
				res.set(name, strconv.FormatBool(b))
				continue
			}
			if !hasValue {
				if i+1 >= len(words) || strings.HasPrefix(words[i+1], "-") {
					continue
				}
				i++
				value = words[i]
			}
			res.set(name, value)
		}
	}
	return res
}

func (c *dockerdCommandLine) set(name string, value string) {
	if name == "config-file" {
		c.configFile = value
		return
	}
	flag, ok := dockerdFlags[name]
	if !ok {
		flag = dockerdFlag{key: name, kind: dockerdString}
	}
	switch flag.kind {
	case dockerdIgnored:
	case dockerdString:
		c.settings[flag.key] = value
	case dockerdBool:
		c.settings[flag.key] = value == "true"
	case dockerdInt:
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			c.settings[flag.key] = value
			return
		}
		c.settings[flag.key] = float64(n)
	case dockerdList:
		list, _ := c.settings[flag.key].([]any)
		c.settings[flag.key] = append(list, value)
	case dockerdCommaList:
		list, _ := c.settings[flag.key].([]any)
		for v := range strings.SplitSeq(value, ",") {
			if v != "" {
				list = append(list, v)
			}
		}
		c.settings[flag.key] = list
	case dockerdMap:
		k, v, _ := strings.Cut(value, "=")
		c.subMap(flag.key)[k] = v
	case dockerdUlimitFlag:
		name, limits, ok := strings.Cut(value, "=")
		if !ok {
			return
		}
		softStr, hardStr, hasHard := strings.Cut(limits, ":")
		soft, err := strconv.ParseInt(softStr, 10, 64)
		if err != nil {
			return
		}
		hard := soft
		if hasHard {
			if hard, err = strconv.ParseInt(hardStr, 10, 64); err != nil {
				return
			}
		}
		c.subMap(flag.key)[name] = map[string]any{
			"Name": name,
			"Soft": float64(soft),
			"Hard": float64(hard),
		}
	case dockerdRuntimeFlag:
		name, p, ok := strings.Cut(value, "=")
		if !ok {
			return
		}
		c.subMap(flag.key)[name] = map[string]any{"path": p}
	case dockerdFeatureFlag:
		name, v, hasValue := strings.Cut(value, "=")
		enabled := true
		if hasValue {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return
			}
			enabled = b
		}
		c.subMap(flag.key)[name] = enabled
	case dockerdNetworkOptFlag:
		driver, opt, ok := strings.Cut(value, "=")
		if !ok {
			return
		}
		k, v, _ := strings.Cut(opt, "=")
		opts := c.subMap(flag.key)
		driverOpts, _ := opts[driver].(map[string]any)
		if driverOpts == nil {
			driverOpts = map[string]any{}
			opts[driver] = driverOpts
		}
		driverOpts[k] = v
	}
}

func (c *dockerdCommandLine) subMap(key string) map[string]any {
	m, _ := c.settings[key].(map[string]any)
	if m == nil {
		m = map[string]any{}
		c.settings[key] = m
	}
	return m
}

func (d *mqlDockerDaemon) tlsCertificates() ([]any, error) {
	return d.settingCertificates(&d.TlsCertificates, "tlscert")
}

func (d *mqlDockerDaemon) tlsCaCertificates() ([]any, error) {
	return d.settingCertificates(&d.TlsCaCertificates, "tlscacert")
}

// settingCertificates parses the certificate file a setting names. Null when
// dockerd is not installed, empty when the setting is unset or its file does
// not exist.
func (d *mqlDockerDaemon) settingCertificates(field *plugin.TValue[[]any], key string) ([]any, error) {
	if notInstalled(d, field) {
		return nil, nil
	}
	cfg, err := d.settings()
	if err != nil {
		return nil, err
	}
	p := dockerString(cfg, key, "")
	if p == "" {
		return []any{}, nil
	}
	return readCertificatesFromPath(d.MqlRuntime, p)
}
