// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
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
	"go.mondoo.com/mql/providers/os/resources/aimodel"
	"go.mondoo.com/mql/providers/os/resources/ollama"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/plist"
	"go.mondoo.com/mql/providers/os/resources/systemd"
	"go.mondoo.com/mql/types"
)

// ollamaBinaryPaths are the locations an Ollama server is installed to when the
// unit does not name one: the path the official install script uses, the one
// distribution packages use, the Homebrew prefixes, and the macOS application
// bundle. The unit's ExecStart= is preferred over all of them, because it is the
// host stating where its own binary is rather than us guessing.
var ollamaBinaryPaths = []string{
	"/usr/local/bin/ollama",
	"/usr/bin/ollama",
	"/bin/ollama",
	"/opt/homebrew/bin/ollama",
	"/usr/local/opt/ollama/bin/ollama",
	"/Applications/Ollama.app/Contents/Resources/ollama",
}

type mqlOllamaConfigInternal struct {
	lock     sync.Mutex
	resolved bool

	// cfg is the effective configuration, nil when no Ollama server is present.
	cfg *ollama.Config
	// unit is the resolved systemd unit, nil when the host has none.
	unit *systemd.UnitEnv

	// vars and sources are the server's environment and where each
	// variable came from: the running server's own environment or the
	// image's when one is known, otherwise the unit's.
	vars    map[string]string
	sources map[string]string

	// launchd is the launchd job that starts the server on macOS, nil when
	// none was found; launchdPath is its property list.
	launchd     *ollama.LaunchdServer
	launchdPath string
	// app is the Ollama app for macOS when it starts the server, nil
	// otherwise.
	app *ollamaApp

	isInstalled  bool
	serverBinary string
	// ollamaDir is the server account's Ollama directory, the location of
	// server.json and of the default model store.
	ollamaDir string
}

func (c *mqlOllamaConfig) id() (string, error) {
	return "ollama.config", nil
}

// resolve reads the host once and caches the result. Every field goes through
// it, so a query touching twenty settings still walks the filesystem once.
func (c *mqlOllamaConfig) resolve() (*ollama.Config, error) {
	if c.resolved {
		return c.cfg, nil
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.resolved {
		return c.cfg, nil
	}

	afs := connectionAfs(c.MqlRuntime)

	unit, hasUnit := systemd.ResolveUnitEnv(afs, ollama.UnitName)
	if hasUnit {
		// Which drop-in directories apply depends on the systemd release and
		// its distribution backports. Where systemd runs, it says which
		// drop-ins it applied. Otherwise (a mounted image, a container) the
		// release installed on disk decides. systemd is only asked once a unit
		// exists, so hosts without Ollama never run systemctl.
		if dropIns, ok := systemdDropIns(c.MqlRuntime, ollama.UnitName); ok {
			unit, _ = systemd.ResolveUnitEnvWithDropIns(afs, ollama.UnitName, dropIns)
		} else if dirs := systemd.DropInDirsForVersion(systemd.InstalledVersion(afs), typeLevelDropInBackport(c.MqlRuntime)); dirs != systemd.AllDropInDirs {
			unit, _ = systemd.ResolveUnitEnvWithDirs(afs, ollama.UnitName, dirs)
		}
		c.unit = unit
	}

	c.vars, c.sources = unit.Vars, unit.Sources
	launched, envFromProcess := false, false
	if launches := findServerLaunches(c.MqlRuntime, ollamaLaunch); len(launches) > 0 {
		launched = true
		l := launches[0]
		switch {
		case l.Env != nil:
			c.vars, c.sources = l.Env, ollamaEnvSources(l)
			envFromProcess = true
		case l.EnvErr != nil && errors.Is(l.EnvErr, fs.ErrPermission) && plugin.StructuredErrors():
			// The unit only says how the next start would run; the
			// running server may have been given anything.
			c.resolved = true
			return nil, llx.Forbidden(l.EnvErr)
		}
		if c.serverBinary = l.Argv[0]; !path.IsAbs(c.serverBinary) {
			c.serverBinary = ""
		}
	}

	// macOS has no systemd: launchd starts the server, with the environment
	// its job's property list declares.
	launchdHome := ""
	if !hasUnit && !envFromProcess && runtimeOSFamily(c.MqlRuntime) == "darwin" {
		if job, p, home := c.findLaunchdServer(afs); job != nil {
			c.launchd, c.launchdPath, launchdHome = job, p, home
			c.vars = job.Env
			c.sources = map[string]string{}
			for k := range job.Env {
				c.sources[k] = p
			}
			if c.serverBinary == "" && path.IsAbs(job.Binary) {
				if ok, err := afs.Exists(job.Binary); err == nil && ok {
					c.serverBinary = job.Binary
				}
			}
		} else if app := c.findOllamaApp(afs); app != nil {
			c.app, launchdHome = app, app.user.home
			c.vars, c.sources = app.vars, app.sources
		}
	}

	if c.serverBinary == "" {
		c.serverBinary = c.findBinary(unit)
	}
	c.isInstalled = hasUnit || launched || c.launchd != nil || c.app != nil || c.serverBinary != ""

	if !c.isInstalled {
		c.resolved = true
		return nil, nil
	}

	// The daemon's home decides where the default model store and server.json
	// sit. The server's environment states it outright on most installations;
	// failing that it is the home of the account named by User=, and failing
	// that the home of the user being scanned.
	home := c.vars["HOME"]
	if home == "" {
		home = launchdHome
	}
	if home == "" && unit.User != "" {
		home = c.homeOfUser(unit.User)
	}
	if home == "" {
		if h, err := targetHomeDir(c.MqlRuntime); err == nil {
			home = h
		}
	}
	if home != "" {
		c.ollamaDir = path.Join(home, ".ollama")
	}

	var settings *ollama.ServerSettings
	if c.ollamaDir != "" {
		if data, err := afs.ReadFile(path.Join(c.ollamaDir, "server.json")); err == nil {
			s, err := ollama.ParseServerSettings(data)
			if err != nil {
				log.Debug().Err(err).Str("path", path.Join(c.ollamaDir, "server.json")).
					Msg("mql[ollama.config]> cannot parse server.json")
			} else {
				settings = s
			}
		}
	}

	if c.app != nil && ollama.AppDisablesCloud(c.vars, settings) {
		c.vars["OLLAMA_NO_CLOUD"] = "1"
		c.sources["OLLAMA_NO_CLOUD"] = path.Join(c.ollamaDir, "server.json")
	}

	c.cfg = ollama.Resolve(c.vars, home, settings)
	c.cfg.Sources = c.sources
	c.cfg.Files = c.configFiles(unit)
	c.resolved = true
	return c.cfg, nil
}

// maxLaunchdJobSize bounds the launchd property lists read; a job is a few
// kilobytes.
const maxLaunchdJobSize = 1 << 20

// findLaunchdServer looks for the launchd job that starts the server: the
// system-wide daemons and agents first, then each user's agents. It returns
// the job, its property list and the home of the account it runs as, or nil
// when no job starts the server. A directory or job that cannot be read is
// skipped: a scan without root cannot list other users' agents.
func (c *mqlOllamaConfig) findLaunchdServer(afs *afero.Afero) (*ollama.LaunchdServer, string, string) {
	type dir struct{ path, home string }
	var dirs []dir
	for _, d := range ollama.LaunchdDirs {
		dirs = append(dirs, dir{path: d})
	}
	if users, err := targetUserHomes(c.MqlRuntime); err == nil {
		for _, u := range users {
			dirs = append(dirs, dir{path.Join(u.home, ollama.UserLaunchAgentsDir), u.home})
		}
	}
	for _, d := range dirs {
		entries, err := afs.ReadDir(d.path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Debug().Err(err).Str("path", d.path).Msg("mql[ollama.config]> cannot list launchd jobs")
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			p := path.Join(d.path, e.Name())
			data, err := readBoundedRegularFile(afs, p, maxLaunchdJobSize)
			if err != nil {
				log.Debug().Err(err).Str("path", p).Msg("mql[ollama.config]> cannot read launchd job")
				continue
			}
			job, err := plist.Decode(bytes.NewReader(data))
			if err != nil {
				log.Debug().Err(err).Str("path", p).Msg("mql[ollama.config]> cannot parse launchd job")
				continue
			}
			srv, ok := ollama.ParseLaunchdServer(job)
			if !ok {
				continue
			}
			home := d.home
			if home == "" {
				// A daemon runs as root unless it names an account.
				home = "/var/root"
				if srv.UserName != "" {
					home = c.homeOfUser(srv.UserName)
				}
			}
			return srv, p, home
		}
	}
	return nil, "", ""
}

// ollamaLaunch recognizes the Ollama server: `ollama serve`. The model
// runners it starts (`ollama runner ...`) and CLI clients are other
// subcommands.
var ollamaLaunch = serverLaunchSpec{
	Names: []string{"ollama"},
	IsServer: func(argv []string) bool {
		return path.Base(argv[0]) == "ollama" && len(argv) > 1 && argv[1] == "serve"
	},
	Env: true,
}

// ollamaEnvSources says where each variable of a server's environment was
// read from: /proc/<pid>/environ for a running server, the image
// configuration for a scanned image.
func ollamaEnvSources(l serverLaunch) map[string]string {
	src := "image configuration"
	if l.Source == serverLaunchProcess {
		src = path.Join("/proc", strconv.Itoa(l.Pid), "environ")
	}
	out := make(map[string]string, len(l.Env))
	for k := range l.Env {
		out[k] = src
	}
	return out
}

// systemdDropIns asks the target's systemd which drop-ins it applied to a
// unit. It reports false when systemctl cannot run or systemd has not loaded
// the unit.
func systemdDropIns(runtime *plugin.Runtime, unitName string) ([]string, bool) {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, false
	}
	cmd, err := conn.RunCommand("systemctl show " + unitName + " -p LoadState -p DropInPaths")
	if err != nil || cmd.ExitStatus != 0 {
		return nil, false
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, false
	}
	return systemd.ParseDropInPaths(string(out))
}

// typeLevelDropInBackport reports a distribution whose systemd 239 reads
// type-level drop-ins: RHEL 8 and its rebuilds (Alma, Rocky, Oracle Linux,
// CentOS Stream 8) backported them. Fedora is in the same family but took
// them with upstream 244.
func typeLevelDropInBackport(runtime *plugin.Runtime) bool {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return false
	}
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return false
	}
	return asset.Platform.IsFamily("redhat") && asset.Platform.Name != "fedora"
}

// findBinary locates the server binary, preferring the path the unit itself
// names over the well-known installation paths.
func (c *mqlOllamaConfig) findBinary(unit *systemd.UnitEnv) string {
	afs := connectionAfs(c.MqlRuntime)

	if unit != nil && unit.ExecStart != "" {
		candidate := strings.Fields(unit.ExecStart)[0]
		if ok, err := afs.Exists(candidate); err == nil && ok {
			return candidate
		}
	}

	for _, p := range ollamaBinaryPaths {
		if ok, err := afs.Exists(p); err == nil && ok {
			return p
		}
	}
	return ""
}

// homeOfUser resolves a system account's home directory. targetUserHomes filters
// system accounts out by design, and the Ollama daemon runs as one, so the user
// list is consulted directly here.
func (c *mqlOllamaConfig) homeOfUser(name string) string {
	res, err := CreateResource(c.MqlRuntime, "users", map[string]*llx.RawData{})
	if err != nil {
		return ""
	}
	list := res.(*mqlUsers).GetList()
	if list.Error != nil {
		return ""
	}
	for _, u := range list.Data {
		user, ok := u.(*mqlUser)
		if !ok {
			continue
		}
		if user.GetName().Data == name {
			return user.GetHome().Data
		}
	}
	return ""
}

// --- shared accessor plumbing ---
//
// Every setting is null when no Ollama server is installed. Reporting Ollama's
// defaults on a host that does not run it would let a check like
// `listensOnAllInterfaces == false` pass everywhere, which is worse than not
// answering: the check would look satisfied without anything having been read.

func (c *mqlOllamaConfig) str(f *plugin.TValue[string], pick func(*ollama.Config) string) (string, error) {
	cfg, err := c.resolve()
	if err != nil {
		return "", err
	}
	if cfg == nil {
		f.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return pick(cfg), nil
}

func (c *mqlOllamaConfig) bl(f *plugin.TValue[bool], pick func(*ollama.Config) bool) (bool, error) {
	cfg, err := c.resolve()
	if err != nil {
		return false, err
	}
	if cfg == nil {
		f.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return pick(cfg), nil
}

func (c *mqlOllamaConfig) num(f *plugin.TValue[int64], pick func(*ollama.Config) int64) (int64, error) {
	cfg, err := c.resolve()
	if err != nil {
		return 0, err
	}
	if cfg == nil {
		f.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return pick(cfg), nil
}

func (c *mqlOllamaConfig) strList(f *plugin.TValue[[]any], pick func(*ollama.Config) []string) ([]any, error) {
	cfg, err := c.resolve()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		f.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return toAnySlice(pick(cfg)), nil
}

// --- install and provenance ---

func (c *mqlOllamaConfig) installed() (bool, error) {
	if _, err := c.resolve(); err != nil {
		return false, err
	}
	return c.isInstalled, nil
}

func (c *mqlOllamaConfig) binaryPath() (string, error) {
	if _, err := c.resolve(); err != nil {
		return "", err
	}
	if c.serverBinary == "" {
		c.BinaryPath.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.serverBinary, nil
}

func (c *mqlOllamaConfig) user() (string, error) {
	if _, err := c.resolve(); err != nil {
		return "", err
	}
	if c.launchd != nil && c.launchd.UserName != "" {
		return c.launchd.UserName, nil
	}
	if c.unit == nil || c.unit.User == "" {
		c.User.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.unit.User, nil
}

func (c *mqlOllamaConfig) files() ([]any, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}
	return toAnySlice(c.configFiles(c.unit)), nil
}

// configFiles lists the files the server's configuration was read from.
func (c *mqlOllamaConfig) configFiles(unit *systemd.UnitEnv) []string {
	switch {
	case c.launchd != nil:
		return []string{c.launchdPath}
	case c.app != nil && c.app.dbPath != "":
		return []string{c.app.dbPath}
	case unit == nil:
		return []string{}
	}
	return unit.Files()
}

// variables reports the declared Ollama settings. The filter is a reduction
// pending secret flagging in MQL; see the TODO on ollama.IsConfigVar.
func (c *mqlOllamaConfig) variables() (map[string]any, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}
	return toAnyMap(ollama.ConfigVars(c.vars)), nil
}

func (c *mqlOllamaConfig) variableSources() (map[string]any, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}
	return toAnyMap(ollama.ConfigVars(c.sources)), nil
}

func (c *mqlOllamaConfig) service() (*mqlService, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}
	if c.unit == nil {
		// Nothing on this host declares a service for the server, so there is
		// no unit to report the state of.
		c.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	name := strings.TrimSuffix(ollama.UnitName, ".service")
	res, err := NewResource(c.MqlRuntime, "service", map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlService), nil
}

func (c *mqlOllamaConfig) compute_package() (*mqlPackage, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}
	spec := toolPackageSpecs["ollama"]
	if bin := c.serverBinary; bin != "" {
		// The binary the unit runs, or the one found at a well-known path, is
		// the one to ask: the scan's PATH may not reach it. It is run only when
		// no other account can replace it, since the scan may run as root.
		spec.inferVersion = func(runtime *plugin.Runtime, _ string) (string, error) {
			conn, ok := runtime.Connection.(shared.Connection)
			if !ok {
				return "", nil
			}
			if _, trusted := packages.ResolveTrustedExecutable(conn, bin); !trusted {
				return "", nil
			}
			return runVersionCommand(runtime, versionCommand(bin), parseOllamaVersion), nil
		}
	}
	return resolveToolPackage(c.MqlRuntime, c.ollamaDir, spec)
}

func (c *mqlOllamaConfig) version() (string, error) {
	pkg := c.GetPackage()
	if pkg.Error != nil {
		return "", pkg.Error
	}
	if pkg.Data == nil {
		c.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	v := pkg.Data.GetVersion()
	if v.Error != nil || v.Data == "" {
		c.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v.Data, nil
}

// --- exposure ---

func (c *mqlOllamaConfig) host() (string, error) {
	return c.str(&c.Host, func(cfg *ollama.Config) string { return cfg.Host })
}

func (c *mqlOllamaConfig) bindAddress() (string, error) {
	return c.str(&c.BindAddress, func(cfg *ollama.Config) string { return cfg.BindAddress })
}

func (c *mqlOllamaConfig) port() (int64, error) {
	return c.num(&c.Port, func(cfg *ollama.Config) int64 { return cfg.Port })
}

func (c *mqlOllamaConfig) listensOnAllInterfaces() (bool, error) {
	return c.bl(&c.ListensOnAllInterfaces, func(cfg *ollama.Config) bool { return cfg.ListensOnAllInterfaces })
}

func (c *mqlOllamaConfig) tls() (bool, error) {
	return c.bl(&c.Tls, func(cfg *ollama.Config) bool { return cfg.TLS })
}

func (c *mqlOllamaConfig) origins() ([]any, error) {
	return c.strList(&c.Origins, func(cfg *ollama.Config) []string { return cfg.Origins })
}

func (c *mqlOllamaConfig) allowsAnyOrigin() (bool, error) {
	return c.bl(&c.AllowsAnyOrigin, func(cfg *ollama.Config) bool { return cfg.AllowsAnyOrigin })
}

func (c *mqlOllamaConfig) authEnabled() (bool, error) {
	return c.bl(&c.AuthEnabled, func(cfg *ollama.Config) bool { return cfg.AuthEnabled })
}

// --- egress ---

func (c *mqlOllamaConfig) cloudEnabled() (bool, error) {
	return c.bl(&c.CloudEnabled, func(cfg *ollama.Config) bool { return cfg.CloudEnabled })
}

func (c *mqlOllamaConfig) cloudDisabledSource() (string, error) {
	return c.str(&c.CloudDisabledSource, func(cfg *ollama.Config) string { return cfg.CloudDisabledSource })
}

func (c *mqlOllamaConfig) remotes() ([]any, error) {
	return c.strList(&c.Remotes, func(cfg *ollama.Config) []string { return cfg.Remotes })
}

func (c *mqlOllamaConfig) httpProxy() (string, error) {
	return c.str(&c.HttpProxy, func(cfg *ollama.Config) string { return cfg.HTTPProxy })
}

func (c *mqlOllamaConfig) httpsProxy() (string, error) {
	return c.str(&c.HttpsProxy, func(cfg *ollama.Config) string { return cfg.HTTPSProxy })
}

func (c *mqlOllamaConfig) noProxy() (string, error) {
	return c.str(&c.NoProxy, func(cfg *ollama.Config) string { return cfg.NoProxy })
}

// --- data handling ---

func (c *mqlOllamaConfig) debugLogRequests() (bool, error) {
	return c.bl(&c.DebugLogRequests, func(cfg *ollama.Config) bool { return cfg.DebugLogRequests })
}

func (c *mqlOllamaConfig) historyEnabled() (bool, error) {
	return c.bl(&c.HistoryEnabled, func(cfg *ollama.Config) bool { return cfg.HistoryEnabled })
}

func (c *mqlOllamaConfig) logLevel() (string, error) {
	return c.str(&c.LogLevel, func(cfg *ollama.Config) string { return cfg.LogLevel })
}

func (c *mqlOllamaConfig) noPrune() (bool, error) {
	return c.bl(&c.NoPrune, func(cfg *ollama.Config) bool { return cfg.NoPrune })
}

// --- capacity and tuning ---

func (c *mqlOllamaConfig) keepAliveSeconds() (int64, error) {
	return c.num(&c.KeepAliveSeconds, func(cfg *ollama.Config) int64 { return cfg.KeepAliveSeconds })
}

func (c *mqlOllamaConfig) loadTimeoutSeconds() (int64, error) {
	return c.num(&c.LoadTimeoutSeconds, func(cfg *ollama.Config) int64 { return cfg.LoadTimeoutSeconds })
}

func (c *mqlOllamaConfig) contextLength() (int64, error) {
	return c.num(&c.ContextLength, func(cfg *ollama.Config) int64 { return cfg.ContextLength })
}

func (c *mqlOllamaConfig) numParallel() (int64, error) {
	return c.num(&c.NumParallel, func(cfg *ollama.Config) int64 { return cfg.NumParallel })
}

func (c *mqlOllamaConfig) maxLoadedModels() (int64, error) {
	return c.num(&c.MaxLoadedModels, func(cfg *ollama.Config) int64 { return cfg.MaxLoadedModels })
}

func (c *mqlOllamaConfig) maxQueue() (int64, error) {
	return c.num(&c.MaxQueue, func(cfg *ollama.Config) int64 { return cfg.MaxQueue })
}

func (c *mqlOllamaConfig) gpuOverhead() (int64, error) {
	return c.num(&c.GpuOverhead, func(cfg *ollama.Config) int64 { return cfg.GpuOverhead })
}

func (c *mqlOllamaConfig) flashAttention() (bool, error) {
	return c.bl(&c.FlashAttention, func(cfg *ollama.Config) bool { return cfg.FlashAttention })
}

func (c *mqlOllamaConfig) schedSpread() (bool, error) {
	return c.bl(&c.SchedSpread, func(cfg *ollama.Config) bool { return cfg.SchedSpread })
}

func (c *mqlOllamaConfig) kvCacheType() (string, error) {
	return c.str(&c.KvCacheType, func(cfg *ollama.Config) string { return cfg.KvCacheType })
}

func (c *mqlOllamaConfig) llmLibrary() (string, error) {
	return c.str(&c.LlmLibrary, func(cfg *ollama.Config) string { return cfg.LlmLibrary })
}

// --- model store ---

func (c *mqlOllamaConfig) modelsPath() (string, error) {
	return c.str(&c.ModelsPath, func(cfg *ollama.Config) string { return cfg.ModelsPath })
}

func (c *mqlOllamaConfig) models() ([]any, error) {
	cfg, err := c.resolve()
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.ModelsPath == "" {
		c.Models.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	afs := connectionAfs(c.MqlRuntime)
	var out []any
	for _, m := range aimodel.DetectOllamaModels(afs, cfg.ModelsPath) {
		res, err := newAiModelResource(c.MqlRuntime, m)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- integrations ---

func (c *mqlOllamaConfig) integrations() ([]any, error) {
	if _, err := c.resolve(); err != nil {
		return nil, err
	}

	users, err := targetUserHomes(c.MqlRuntime)
	if err != nil {
		return nil, err
	}

	afs := connectionAfs(c.MqlRuntime)
	var out []any
	for _, u := range users {
		configPath := path.Join(u.home, ".ollama", "config.json")
		data, err := afs.ReadFile(configPath)
		if err != nil {
			continue
		}

		entries, err := ollama.ParseIntegrations(data)
		if err != nil {
			// One user's unreadable file must not take the other users' entries
			// down with it.
			log.Debug().Err(err).Str("path", configPath).
				Msg("mql[ollama.config]> cannot parse Ollama integration config")
			continue
		}

		for _, e := range entries {
			res, err := CreateResource(c.MqlRuntime, "ollama.config.integration", map[string]*llx.RawData{
				"name":       llx.StringData(e.Name),
				"user":       llx.StringData(u.name),
				"modelNames": llx.ArrayData(toAnySlice(e.Models), types.String),
				"aliases":    llx.MapData(toAnyMap(e.Aliases), types.String),
				"onboarded":  llx.BoolData(e.Onboarded),
			})
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
	}
	return out, nil
}

func (i *mqlOllamaConfigIntegration) models() ([]any, error) {
	names := i.GetModelNames()
	if names.Error != nil {
		return nil, names.Error
	}
	if len(names.Data) == 0 {
		return []any{}, nil
	}

	res, err := CreateResource(i.MqlRuntime, "ollama.config", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cfg, ok := res.(*mqlOllamaConfig)
	if !ok {
		return nil, errors.New("cannot resolve ollama.config for integration models")
	}

	store := cfg.GetModels()
	if store.Error != nil {
		return nil, store.Error
	}

	// Resolve against the store that is already fetched rather than creating a
	// model resource per name: the store is one walk, and a name the host does
	// not have must resolve to nothing rather than to an empty model.
	byName := map[string]any{}
	for _, m := range store.Data {
		model, ok := m.(*mqlAiModel)
		if !ok {
			continue
		}
		byName[model.GetName().Data] = m
	}

	var out []any
	for _, n := range names.Data {
		name, ok := n.(string)
		if !ok {
			continue
		}
		if m, ok := matchOllamaModel(byName, name); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// matchOllamaModel resolves a configured model name against the model store.
//
// Ollama treats an untagged name as implicitly :latest - `ollama run qwen3.5`
// and `ollama run qwen3.5:latest` are the same model - but the store reports
// the fully qualified name. An integration that records the bare name found
// nothing, so `models` came back empty on a host that had the model pulled.
func matchOllamaModel(byName map[string]any, name string) (any, bool) {
	if m, ok := byName[name]; ok {
		return m, true
	}
	if !strings.Contains(name, ":") {
		if m, ok := byName[name+":latest"]; ok {
			return m, true
		}
	}
	// The reverse also happens: a config pinned to :latest against a store
	// entry that reports the bare name.
	if base, tag, found := strings.Cut(name, ":"); found && tag == "latest" {
		if m, ok := byName[base]; ok {
			return m, true
		}
	}
	return nil, false
}

// id carries the user as well as the tool name: the integrations are per-user,
// so two accounts may both configure "claude", and keying on the name alone
// would cache the first one and report it again for the second.
func (i *mqlOllamaConfigIntegration) id() (string, error) {
	return "ollama.config.integration/" + i.User.Data + "/" + i.Name.Data, nil
}

// ollamaModelDirs returns every Ollama model store on the host: the one the
// server is configured with, plus each user's own. A user who runs `ollama
// serve` themselves keeps models under their home, while the packaged service
// keeps them wherever its unit says, so neither location alone is enough.
func ollamaModelDirs(runtime *plugin.Runtime) ([]string, error) {
	seen := map[string]struct{}{}
	var dirs []string
	add := func(d string) {
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		dirs = append(dirs, d)
	}

	if res, err := CreateResource(runtime, "ollama.config", map[string]*llx.RawData{}); err == nil {
		if cfg, ok := res.(*mqlOllamaConfig); ok {
			if p := cfg.GetModelsPath(); p.Error == nil {
				add(p.Data)
			}
		}
	}

	users, err := targetUserHomes(runtime)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		add(path.Join(u.home, ".ollama", "models"))
	}
	return dirs, nil
}
