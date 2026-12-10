// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/sshclient"
	"go.mondoo.com/mql/types"
)

const (
	defaultSshClientConfig        = "/etc/ssh/ssh_config"
	windowsDefaultSshClientConfig = windowsSshdDir + `\ssh_config`
	defaultSshKnownHosts          = "/etc/ssh/ssh_known_hosts"
	windowsDefaultSshKnownHosts   = windowsSshdDir + `\ssh_known_hosts`
)

// initSshPathArg turns an optional `path` argument into the `file` the
// resource reads.
func initSshPathArg(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path', it must be a string")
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

func sshDefaultFile(runtime *plugin.Runtime, unixPath, windowsPath string) (*mqlFile, error) {
	path := unixPath
	if conn, ok := runtime.Connection.(shared.Connection); ok && conn.Asset() != nil && conn.Asset().Platform != nil &&
		conn.Asset().Platform.IsFamily(inventory.FAMILY_WINDOWS) {
		path = windowsPath
	}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// fileContext is the file.context of a line range in a file.
func fileContext(runtime *plugin.Runtime, path string, r llx.Range) (plugin.Resource, error) {
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return CreateResource(runtime, "file.context", map[string]*llx.RawData{
		"file":  llx.ResourceData(f, "file"),
		"range": llx.RangeData(r),
	})
}

type mqlSshConfigInternal struct {
	lock sync.Mutex
	// Parsed once: every field comes from the same read.
	parsed   bool
	parseErr error
	// cfg is the parsed configuration, nil when ssh runs without one.
	cfg *sshclient.Config

	effectiveLock    sync.Mutex
	effectiveFetched bool
	effectiveCache   map[string]string
	effectiveErr     error
}

func initSshConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initSshPathArg(runtime, args)
}

func (s *mqlSshConfig) id() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	return "ssh.config/" + file.Data.Path.Data, nil
}

func (s *mqlSshConfig) file() (*mqlFile, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if ok && (conn.Asset() == nil || conn.Asset().Platform == nil || !conn.Asset().Platform.IsFamily(inventory.FAMILY_WINDOWS)) {
		// SUSE Linux Enterprise 16 and openSUSE Leap 16 ship the file only
		// at /usr/etc/ssh/ssh_config; ssh reads it when /etc has none.
		path := resolveVendorConfigPath(conn.FileSystem(), defaultSshClientConfig)
		f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, err
		}
		return f.(*mqlFile), nil
	}
	return sshDefaultFile(s.MqlRuntime, defaultSshClientConfig, windowsDefaultSshClientConfig)
}

// isSystemSshClientConfig reports whether p is a location of the system-wide
// client configuration, which ssh treats as optional: without it, ssh runs on
// its defaults.
func isSystemSshClientConfig(p string) bool {
	if p == windowsDefaultSshClientConfig {
		return true
	}
	for _, c := range vendorConfigCandidates(defaultSshClientConfig) {
		if p == c {
			return true
		}
	}
	return false
}

func (s *mqlSshConfig) parse(file *mqlFile) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.parsed {
		return s.parseErr
	}
	s.parsed = true
	s.parseErr = s.parseLocked(file)
	return s.parseErr
}

func (s *mqlSshConfig) parseLocked(file *mqlFile) error {
	if file == nil {
		return errors.New("no ssh client config file to read")
	}

	if isSystemSshClientConfig(file.Path.Data) {
		exists := file.GetExists()
		if exists.Error != nil {
			return exists.Error
		}
		if !exists.Data {
			s.Files = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
			s.Params = plugin.TValue[map[string]any]{Data: map[string]any{}, State: plugin.StateIsSet}
			s.Blocks = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
			s.Hosts = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
			return nil
		}
	}

	files := map[string]*mqlFile{file.Path.Data: file}
	content := func(path string) (string, error) {
		f, ok := files[path]
		if !ok {
			raw, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
				"path": llx.StringData(path),
			})
			if err != nil {
				return "", err
			}
			f = raw.(*mqlFile)
			files[path] = f
		}
		c, err := fileRequiredContent(f)
		if err != nil {
			return "", sshdIncludeReadError(path, err)
		}
		return c, nil
	}
	glob := func(pattern string) ([]string, error) {
		conn, ok := s.MqlRuntime.Connection.(shared.Connection)
		if !ok {
			return []string{pattern}, nil
		}
		afs := &afero.Afero{Fs: conn.FileSystem()}
		expand := expandSshdGlob
		if sshclient.IsWindowsPath(pattern) {
			expand = expandWindowsSshdGlob
		}
		paths, err := expand(afs, pattern)
		if err != nil {
			return nil, sshdIncludeReadError(pattern, err)
		}
		return paths, nil
	}

	cfg, err := sshclient.Parse(file.Path.Data, sshclient.HomeOf(file.Path.Data), content, glob)
	s.cfg = cfg
	if err != nil {
		s.Files = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.Params = plugin.TValue[map[string]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.Blocks = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.Hosts = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		return err
	}

	fileList := make([]any, 0, len(cfg.Files))
	for _, p := range cfg.Files {
		if f, ok := files[p]; ok {
			fileList = append(fileList, f)
		}
	}

	blocks := []any{}
	for _, b := range cfg.Blocks {
		if b.Kind == "" {
			continue
		}
		ctx, err := fileContext(s.MqlRuntime, b.Path, b.Range)
		if err != nil {
			return err
		}
		patterns := make([]any, len(b.Patterns))
		for i, p := range b.Patterns {
			patterns[i] = p
		}
		// File and line: the same Host can be declared more than once, and
		// each declaration is a separate block.
		obj, err := CreateResource(s.MqlRuntime, "ssh.config.block", map[string]*llx.RawData{
			"__id":     llx.StringData(s.__id + "/" + b.Path + ":" + strconv.Itoa(b.Line)),
			"kind":     llx.StringData(b.Kind),
			"criteria": llx.StringData(b.Criteria),
			"patterns": llx.ArrayData(patterns, types.String),
			"params":   llx.MapData(stringMap(b.Params), types.String),
			"context":  llx.ResourceData(ctx, "file.context"),
		})
		if err != nil {
			return err
		}
		blocks = append(blocks, obj)
	}

	hosts := []any{}
	for _, h := range cfg.LiteralHosts() {
		hosts = append(hosts, h)
	}

	s.Files = plugin.TValue[[]any]{Data: fileList, State: plugin.StateIsSet}
	s.Params = plugin.TValue[map[string]any]{Data: stringMap(cfg.Global()), State: plugin.StateIsSet}
	s.Blocks = plugin.TValue[[]any]{Data: blocks, State: plugin.StateIsSet}
	s.Hosts = plugin.TValue[[]any]{Data: hosts, State: plugin.StateIsSet}
	return nil
}

func (s *mqlSshConfig) files(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshConfig) params(file *mqlFile) (map[string]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshConfig) blocks(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshConfig) hosts(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshConfig) kexs(params map[string]any) ([]any, error) {
	return s.algorithmList(&s.Kexs, params, "kexalgorithms")
}

func (s *mqlSshConfig) ciphers(params map[string]any) ([]any, error) {
	return s.algorithmList(&s.Ciphers, params, "ciphers")
}

func (s *mqlSshConfig) macs(params map[string]any) ([]any, error) {
	return s.algorithmList(&s.Macs, params, "macs")
}

func (s *mqlSshConfig) hostkeyalgorithms(params map[string]any) ([]any, error) {
	return s.algorithmList(&s.Hostkeyalgorithms, params, "hostkeyalgorithms")
}

func (s *mqlSshConfig) pubkeyAcceptedAlgorithms(params map[string]any) ([]any, error) {
	// OpenSSH before 8.5 names it PubkeyAcceptedKeyTypes, and later releases
	// still read that name.
	if _, ok := params["pubkeyacceptedalgorithms"]; !ok {
		if _, ok := params["pubkeyacceptedkeytypes"]; ok {
			return s.algorithmList(&s.PubkeyAcceptedAlgorithms, params, "pubkeyacceptedkeytypes")
		}
	}
	return s.algorithmList(&s.PubkeyAcceptedAlgorithms, params, "pubkeyacceptedalgorithms")
}

// algorithmList returns the algorithms an algorithm list setting outside any
// block selects. A value that only modifies ssh's built-in default list
// names part of the change, not the list, so the list comes from ssh -G.
// When ssh -G cannot answer, this is an error: the tokens alone would read
// as the complete list. A setting that is not there is null.
func (s *mqlSshConfig) algorithmList(field *plugin.TValue[[]any], params map[string]any, keyword string) ([]any, error) {
	raw, ok := params[keyword]
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	value, ok := raw.(string)
	if !ok || !modifiesSshdDefaultList(value) {
		return parseConfigEntrySlice(raw)
	}
	resolved, err := s.effectiveParams()
	if err != nil {
		return nil, fmt.Errorf("%s %q modifies the default list of ssh, which only ssh -G can resolve: %w", keyword, value, err)
	}
	list, err := effectiveAlgorithms(resolved, keyword)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return nil, fmt.Errorf("%s %q modifies the default list of ssh, which only ssh -G can resolve, and ssh -G did not report it", keyword, value)
	}
	return list, nil
}

// effectiveAlgorithms returns the list ssh -G printed for keyword. OpenSSH
// before 8.5 prints pubkeyacceptedkeytypes instead of
// pubkeyacceptedalgorithms.
func effectiveAlgorithms(params map[string]string, keyword string) ([]any, error) {
	if keyword == "pubkeyacceptedalgorithms" || keyword == "pubkeyacceptedkeytypes" {
		if _, ok := params["pubkeyacceptedalgorithms"]; ok {
			keyword = "pubkeyacceptedalgorithms"
		} else {
			keyword = "pubkeyacceptedkeytypes"
		}
	}
	return effectiveConfigEntrySlice(params, keyword)
}

// effectiveList returns the list ssh -G printed for keyword, null when it
// printed none.
func (s *mqlSshConfig) effectiveList(field *plugin.TValue[[]any], keyword string) ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	list, err := effectiveAlgorithms(params, keyword)
	if err == nil && list == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return list, err
}

func (s *mqlSshConfig) effectiveKexs() ([]any, error) {
	return s.effectiveList(&s.EffectiveKexs, "kexalgorithms")
}

func (s *mqlSshConfig) effectiveCiphers() ([]any, error) {
	return s.effectiveList(&s.EffectiveCiphers, "ciphers")
}

func (s *mqlSshConfig) effectiveMacs() ([]any, error) {
	return s.effectiveList(&s.EffectiveMacs, "macs")
}

func (s *mqlSshConfig) effectiveHostkeyalgorithms() ([]any, error) {
	return s.effectiveList(&s.EffectiveHostkeyalgorithms, "hostkeyalgorithms")
}

func (s *mqlSshConfig) effectivePubkeyAcceptedAlgorithms() ([]any, error) {
	return s.effectiveList(&s.EffectivePubkeyAcceptedAlgorithms, "pubkeyacceptedalgorithms")
}

// effectiveParams returns the configuration ssh -G prints for this file and
// sshclient.EffectiveHost, read once.
func (s *mqlSshConfig) effectiveParams() (map[string]string, error) {
	s.effectiveLock.Lock()
	defer s.effectiveLock.Unlock()
	if !s.effectiveFetched {
		s.effectiveCache, s.effectiveErr = s.fetchEffectiveParams()
		s.effectiveFetched = true
	}
	return s.effectiveCache, s.effectiveErr
}

func (s *mqlSshConfig) fetchEffectiveParams() (map[string]string, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		// The effective settings are what ssh -G answers, which an image or
		// a mounted disk cannot run.
		return nil, llx.NotApplicable(errors.New("the effective ssh client configuration needs a running system, and this connection cannot run commands"))
	}

	file := s.GetFile()
	if file.Error != nil {
		return nil, file.Error
	}
	if err := s.parse(file.Data); err != nil {
		return nil, err
	}

	path := file.Data.Path.Data
	var parsedFiles []string
	if s.cfg == nil {
		// A missing system configuration: ssh runs on its defaults.
		path = ""
	} else {
		if len(s.cfg.ExecLines) > 0 {
			l := s.cfg.ExecLines[0]
			return nil, fmt.Errorf("not running ssh -G, which could run a command for the Match exec at %s line %d", l.Path, l.Line)
		}
		parsedFiles = s.cfg.Files
	}

	win := sshclient.IsWindowsPath(path)
	if s.cfg != nil {
		if err := s.checkConfigOnlyWritableByScanner(conn, win); err != nil {
			return nil, fmt.Errorf("not running ssh -G: %w", err)
		}
	}
	command, err := sshclient.EffectiveCommand(path, win, shared.ShellEscape)
	if err != nil {
		return nil, err
	}
	cmd, err := conn.RunCommand(command)
	if err != nil {
		return nil, err
	}
	var stderr []byte
	if cmd.Stderr != nil {
		stderr, _ = io.ReadAll(cmd.Stderr)
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("%s failed (exit %d): %s", command, cmd.ExitStatus, lastLines(string(stderr), 3))
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, err
	}

	onlyRead, onlyParsed := sshclient.SameFiles(parsedFiles, sshclient.FilesRead(string(stderr)), win)
	if len(onlyRead) > 0 || len(onlyParsed) > 0 {
		var diff []string
		if len(onlyRead) > 0 {
			diff = append(diff, "read only by ssh: "+strings.Join(onlyRead, ", "))
		}
		if len(onlyParsed) > 0 {
			diff = append(diff, "not read by ssh: "+strings.Join(onlyParsed, ", "))
		}
		return nil, fmt.Errorf("ssh -G read other files than the configuration includes (%s); "+
			"ssh resolves relative and ~ Include paths against the home of the user it runs as", strings.Join(diff, "; "))
	}

	params := sshclient.ParseEffective(string(stdout))
	if len(params) == 0 {
		return nil, fmt.Errorf("%s printed no configuration", command)
	}
	return params, nil
}

// checkConfigOnlyWritableByScanner makes sure no one but root and the
// scanning user can change the configuration's files and include
// directories between the Match exec check and ssh -G reading them. On
// Windows only the system configuration in %ProgramData%\ssh, which only
// administrators can write, is run.
func (s *mqlSshConfig) checkConfigOnlyWritableByScanner(conn shared.Connection, win bool) error {
	paths := append(slices.Clone(s.cfg.Files), s.cfg.IncludeDirs...)
	if win {
		for _, p := range paths {
			if !strings.HasPrefix(strings.ToLower(strings.ReplaceAll(p, "/", `\`)), strings.ToLower(windowsSshdDir)+`\`) {
				return fmt.Errorf("%s is outside %s, and who can write it is not checked on Windows", p, windowsSshdDir)
			}
		}
		return nil
	}

	o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{"command": llx.StringData("id -u")})
	if err != nil {
		return err
	}
	cmd := o.(*mqlCommand)
	if exit := cmd.GetExitcode(); exit.Error != nil || exit.Data != 0 {
		return errors.New("cannot find the scanning user's uid with id -u")
	}
	uid, err := strconv.ParseInt(strings.TrimSpace(cmd.GetStdout().Data), 10, 64)
	if err != nil {
		return fmt.Errorf("cannot read the scanning user's uid from id -u: %w", err)
	}

	existing := make([]string, 0, len(paths))
	for _, p := range paths {
		// An include directory that does not exist yet can only be created
		// in its parent, which the check of the configuration file's own
		// directories or the next existing parent covers.
		for p != "/" {
			if _, err := conn.FileInfo(p); err == nil {
				break
			}
			p = pathpkg.Dir(p)
		}
		existing = append(existing, p)
	}
	return sshclient.CheckOnlyWritableBy(existing, uid, func(p string) (int64, fs.FileMode, error) {
		info, err := conn.FileInfo(p)
		if err != nil {
			return 0, 0, err
		}
		return info.Uid, info.Mode.FileMode, nil
	})
}

// lastLines returns the last n non-empty lines of s, joined with "; ". The
// debug lines of ssh -v come first, the error last.
func lastLines(s string, n int) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

type mqlSshKnownHostsInternal struct {
	lock     sync.Mutex
	parsed   bool
	parseErr error
}

func initSshKnownHosts(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initSshPathArg(runtime, args)
}

func (s *mqlSshKnownHosts) id() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	return "ssh.knownHosts/" + file.Data.Path.Data, nil
}

func (s *mqlSshKnownHosts) file() (*mqlFile, error) {
	return sshDefaultFile(s.MqlRuntime, defaultSshKnownHosts, windowsDefaultSshKnownHosts)
}

func (s *mqlSshKnownHosts) parse(file *mqlFile) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.parsed {
		return s.parseErr
	}
	s.parsed = true
	s.parseErr = s.parseLocked(file)
	return s.parseErr
}

func (s *mqlSshKnownHosts) parseLocked(file *mqlFile) error {
	if file == nil {
		return errors.New("no known_hosts file to read")
	}
	content, err := fileRequiredContent(file)
	if err != nil {
		s.Entries = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.UnreadableLines = plugin.TValue[int64]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		return err
	}
	res := sshclient.ParseKnownHosts(content)
	path := file.Path.Data

	entries := make([]any, 0, len(res.Entries))
	for _, e := range res.Entries {
		ctx, err := fileContext(s.MqlRuntime, path, llx.NewRange().AddLineRange(uint32(e.Line), uint32(e.Line)))
		if err != nil {
			return err
		}
		hosts := make([]any, len(e.Hosts))
		for i, h := range e.Hosts {
			hosts[i] = h
		}
		// The line: the same host and key may legitimately appear twice.
		obj, err := CreateResource(s.MqlRuntime, "ssh.knownHosts.entry", map[string]*llx.RawData{
			"__id":    llx.StringData(s.__id + ":" + strconv.Itoa(e.Line)),
			"hosts":   llx.ArrayData(hosts, types.String),
			"hashed":  llx.BoolData(e.Hashed),
			"marker":  llx.StringData(e.Marker),
			"keyType": llx.StringData(e.KeyType),
			"key":     llx.StringData(e.Key),
			"comment": llx.StringData(strings.TrimSpace(e.Comment)),
			"bits":    llx.IntData(knownHostKeyBits(e.KeyType, e.Key)),
			"context": llx.ResourceData(ctx, "file.context"),
		})
		if err != nil {
			return err
		}
		entries = append(entries, obj)
	}
	s.Entries = plugin.TValue[[]any]{Data: entries, State: plugin.StateIsSet}
	s.UnreadableLines = plugin.TValue[int64]{Data: int64(res.Unreadable), State: plugin.StateIsSet}
	return nil
}

func (s *mqlSshKnownHosts) entries(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshKnownHosts) unreadableLines(file *mqlFile) (int64, error) {
	return 0, s.parse(file)
}

// The context is always set when a block or entry is created.
func (s *mqlSshConfigBlock) context() (*mqlFileContext, error) {
	return nil, errors.New("context of an ssh config block is set when it is read")
}

func (s *mqlSshKnownHostsEntry) context() (*mqlFileContext, error) {
	return nil, errors.New("context of a known_hosts entry is set when it is read")
}

// knownHostKeyBits returns the size of a known_hosts key, 0 when its type has
// no known size.
func knownHostKeyBits(keyType, key string) int64 {
	k, ok := sshutil.ParsePublicKeyLine(keyType + " " + key)
	if !ok {
		return 0
	}
	return k.Bits
}
