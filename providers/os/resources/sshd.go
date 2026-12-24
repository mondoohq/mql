// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
//
// copyright: 2019, Dominik Richter and Christoph Hartmann
// author: Dominik Richter
// author: Christoph Hartmann

package resources

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/sshd"
	"go.mondoo.com/mql/types"
)

type mqlSshdConfigInternal struct {
	lock                 sync.Mutex
	effectiveLock        sync.Mutex
	effectiveFetched     bool
	effectiveParamsCache map[string]string
	effectiveParamsErr   error
	// fileParamsCache is what sshd -T reports for the configuration file,
	// before the options on the running daemon's command line apply.
	fileParamsCache map[string]string
}

func initSshdConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in sshd.config initialization, it must be a string")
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

const defaultSshdConfig = "/etc/ssh/sshd_config"

// On Windows, OpenSSH Server reads %ProgramData%\ssh\sshd_config and
// resolves relative Include paths against %ProgramData%\ssh. Win32-OpenSSH
// compiles SSHDIR as "__PROGRAMDATA__\\ssh" and substitutes the token with
// the ProgramData folder at runtime, so the same token may also appear as a
// path prefix inside the configuration itself.
// https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration
const (
	windowsProgramData            = `C:\ProgramData`
	windowsSshdDir                = windowsProgramData + `\ssh`
	windowsDefaultSshdConfig      = windowsSshdDir + `\sshd_config`
	windowsProgramDataPlaceholder = "__PROGRAMDATA__"
)

const sshdEffectiveConfigCommand = "sshd -T"

// defaultSshdPidFile is where sshd writes its pid unless PidFile says
// otherwise.
const defaultSshdPidFile = "/var/run/sshd.pid"

var sshdPidRegex = regexp.MustCompile(`^[0-9]+$`)

// Solaris and illumos install sshd in /usr/lib/ssh, which is on no user's
// PATH, not even root's.
const solarisSshdEffectiveConfigCommand = "/usr/lib/ssh/sshd -T"

func (s *mqlSshdConfig) id() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}

	return file.Data.Path.Data, nil
}

// isWindows reports whether the connected asset is a Windows system, where
// sshd uses a different configuration directory and commands run under cmd.exe
// (WinRM) or PowerShell (local) rather than a POSIX shell.
func (s *mqlSshdConfig) isWindows() bool {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || conn.Asset() == nil || conn.Asset().Platform == nil {
		return false
	}
	return conn.Asset().Platform.IsFamily(inventory.FAMILY_WINDOWS)
}

func (s *mqlSshdConfig) isSolaris() bool {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || conn.Asset() == nil || conn.Asset().Platform == nil {
		return false
	}
	return conn.Asset().Platform.Name == "solaris"
}

func (s *mqlSshdConfig) file() (*mqlFile, error) {
	path := defaultSshdConfig
	if s.isWindows() {
		path = windowsDefaultSshdConfig
	} else if conn, ok := s.MqlRuntime.Connection.(shared.Connection); ok {
		// Vendor defaults such as /usr/etc/ssh exist only on Linux.
		path = resolveVendorConfigPath(conn.FileSystem(), defaultSshdConfig)
	}

	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func matchBlocks2Resources(m sshd.MatchBlocks, runtime *plugin.Runtime, ownerID string) ([]any, error) {
	res := make([]any, len(m))
	for i := range m {
		cur := m[i]

		fobj, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(cur.Context.Path),
		})
		if err != nil {
			return nil, err
		}

		cobj, err := CreateResource(runtime, "file.context", map[string]*llx.RawData{
			"file":  llx.ResourceData(fobj, "file"),
			"range": llx.RangeData(cur.Context.Range),
		})
		if err != nil {
			return nil, err
		}

		obj, err := CreateResource(runtime, "sshd.config.matchBlock", map[string]*llx.RawData{
			"__id":     llx.StringData(ownerID + "/" + cur.Criteria),
			"criteria": llx.StringData(cur.Criteria),
			"params":   llx.MapData(cur.Params, types.String),
			"context":  llx.ResourceData(cobj, "file.context"),
		})
		if err != nil {
			return nil, err
		}
		res[i] = obj
	}
	return res, nil
}

var reGlob = regexp.MustCompile(`.*\*.*`)

func (s *mqlSshdConfig) expandGlob(glob string) ([]string, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}
	if s.isWindows() {
		return expandWindowsSshdGlob(afs, glob)
	}
	return expandSshdGlob(afs, glob)
}

// expandWindowsSshdGlob expands an sshd_config Include pattern the way
// Win32-OpenSSH does. A pattern is absolute when it starts with a slash, a
// backslash, a drive letter, or the __PROGRAMDATA__ token; anything else is
// resolved from %ProgramData%\ssh. Win32-OpenSSH converts the pattern to
// forward slashes before globbing, so both separators are accepted here.
// The returned paths use backslashes.
func expandWindowsSshdGlob(afs *afero.Afero, glob string) ([]string, error) {
	if len(glob) >= len(windowsProgramDataPlaceholder) && strings.EqualFold(glob[:len(windowsProgramDataPlaceholder)], windowsProgramDataPlaceholder) {
		glob = windowsProgramData + glob[len(windowsProgramDataPlaceholder):]
	}
	glob = strings.ReplaceAll(glob, `\`, "/")
	if !isWindowsAbsPath(glob) {
		glob = strings.ReplaceAll(windowsSshdDir, `\`, "/") + "/" + glob
	}

	var paths []string
	if !reGlob.MatchString(glob) {
		paths = []string{glob}
	} else {
		segments := strings.Split(glob, "/")
		// The first segment is the root: a drive ("C:") or empty for a
		// root-relative path ("/foo").
		paths = []string{segments[0] + "/"}
		for _, segment := range segments[1:] {
			if segment == "" {
				continue
			}
			if !reGlob.MatchString(segment) {
				for i := range paths {
					paths[i] = pathpkg.Join(paths[i], segment)
				}
				continue
			}

			var nuPaths []string
			for _, dir := range paths {
				files, err := afs.ReadDir(dir)
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					return nil, err
				}
				for _, file := range files {
					name := file.Name()
					// Win32-OpenSSH uses the OpenBSD glob, which compares
					// names case-sensitively even on NTFS.
					match, err := filepath.Match(segment, name)
					if err != nil {
						return nil, err
					}
					if match {
						nuPaths = append(nuPaths, pathpkg.Join(dir, name))
					}
				}
			}
			paths = nuPaths
		}
	}

	for i := range paths {
		paths[i] = strings.ReplaceAll(paths[i], "/", `\`)
	}
	return paths, nil
}

// isWindowsAbsPath mirrors Win32-OpenSSH's is_absolute_path for a pattern
// already converted to forward slashes: "/abc" or "c:/abc".
func isWindowsAbsPath(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

// expandSshdGlob expands an sshd_config Include glob against afs. Relative
// patterns are resolved from /etc/ssh, matching sshd_config(5):
// https://man7.org/linux/man-pages/man5/sshd_config.5.html
func expandSshdGlob(afs *afero.Afero, glob string) ([]string, error) {
	if !reGlob.MatchString(glob) {
		if !filepath.IsAbs(glob) {
			glob = filepath.Join("/etc/ssh", glob)
		}
		return []string{glob}, nil
	}

	var paths []string
	segments := strings.Split(glob, "/")
	if segments[0] == "" {
		// Absolute pattern: the leading segment is the empty string before the
		// root "/", so start at root and consume the remaining segments.
		paths = []string{"/"}
		segments = segments[1:]
	} else {
		// Relative pattern: sshd expands it from /etc/ssh. Every segment is a
		// real path component here, so all of them must be consumed below.
		paths = []string{"/etc/ssh"}
	}

	for _, segment := range segments {
		if segment == "" {
			continue
		}

		if !reGlob.MatchString(segment) {
			for i := range paths {
				paths[i] = filepath.Join(paths[i], segment)
			}
			continue
		}

		var nuPaths []string
		for _, path := range paths {
			files, err := afs.ReadDir(path)
			if err != nil {
				// If the directory doesn't exist, treat it as "no matches" (empty result)
				// This is consistent with standard glob behavior where a non-existent directory
				// results in an empty match set, not an error
				if os.IsNotExist(err) {
					continue
				}
				return nil, err
			}

			for j := range files {
				file := files[j]
				name := file.Name()
				if match, err := filepath.Match(segment, name); err != nil {
					return nil, err
				} else if match {
					nuPaths = append(nuPaths, filepath.Join(path, name))
				}
			}
		}
		paths = nuPaths
	}

	return paths, nil
}

func (s *mqlSshdConfig) parse(file *mqlFile) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if file == nil {
		return errors.New("no base sshd config file to read")
	}

	filesIdx := map[string]*mqlFile{
		file.Path.Data: file,
	}
	// Function to get file content by path
	fileContent := func(path string) (string, error) {
		file, ok := filesIdx[path]
		if !ok {
			raw, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
				"path": llx.StringData(path),
			})
			if err != nil {
				return "", err
			}
			file = raw.(*mqlFile)
			filesIdx[path] = file
		}

		fileContent, err := fileRequiredContent(file)
		if err != nil {
			return "", sshdIncludeReadError(path, err)
		}

		return fileContent + "\n", nil
	}

	// Function to expand glob patterns
	globExpand := func(glob string) ([]string, error) {
		paths, err := s.expandGlob(glob)
		if err != nil {
			return nil, sshdIncludeReadError(glob, err)
		}
		return paths, nil
	}

	matchBlocks, err := sshd.ParseBlocksWithGlob(file.Path.Data, fileContent, globExpand)
	// TODO: check if not ready on I/O
	if err != nil {
		s.Params = plugin.TValue[map[string]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.Blocks = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		s.Files = plugin.TValue[[]any]{Error: err, State: plugin.StateIsSet | plugin.StateIsNull}

	} else {
		s.Params = plugin.TValue[map[string]any]{Data: matchBlocks.Flatten(), State: plugin.StateIsSet}

		blocks, err := matchBlocks2Resources(matchBlocks, s.MqlRuntime, s.__id)
		if err != nil {
			return err
		}
		s.Blocks = plugin.TValue[[]any]{Data: blocks, State: plugin.StateIsSet}

		files := make([]any, len(filesIdx))
		i := 0
		for _, v := range filesIdx {
			files[i] = v
			i++
		}
		s.Files = plugin.TValue[[]any]{Data: files, State: plugin.StateIsSet}
	}

	return err
}

// sshdIncludeReadError classifies a configuration file or Include directory
// that cannot be read for lack of permission as forbidden, which the parser
// returns instead of skipping the include. Debian 11 and later include
// /etc/ssh/sshd_config.d/*.conf, where a 0600 drop-in is unreadable to a
// non-root scan. v13 skipped such an include and reported the rest of the
// configuration as if it were complete.
// The path is added unless the error is a *fs.PathError for it already; an
// SSH transfer's "permission denied" names no file.
func sshdIncludeReadError(path string, err error) error {
	if !errors.Is(err, os.ErrPermission) || !plugin.StructuredErrors() {
		return err
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != path {
		err = fmt.Errorf("%s: %w", path, err)
	}
	return llx.Forbidden(err)
}

func (s *mqlSshdConfig) files(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshdConfig) params(file *mqlFile) (map[string]any, error) {
	return nil, s.parse(file)
}

func (s *mqlSshdConfig) blocks(file *mqlFile) ([]any, error) {
	return nil, s.parse(file)
}

func parseConfigEntrySlice(raw any) ([]any, error) {
	str, ok := raw.(string)
	if !ok {
		return nil, errors.New("value is not a valid string")
	}

	res := []any{}
	entries := strings.Split(str, ",")
	for i := range entries {
		val := strings.TrimSpace(entries[i])
		res = append(res, val)
	}

	return res, nil
}

func (s *mqlSshdConfig) ciphers(params map[string]any) ([]any, error) {
	return s.algorithmList(params, "Ciphers", "ciphers")
}

func (s *mqlSshdConfig) macs(params map[string]any) ([]any, error) {
	return s.algorithmList(params, "MACs", "macs")
}

func (s *mqlSshdConfig) kexs(params map[string]any) ([]any, error) {
	return s.algorithmList(params, "KexAlgorithms", "kexalgorithms")
}

// modifiesSshdDefaultList reports whether an algorithm list setting such as
// Ciphers changes sshd's built-in default list instead of replacing it: a
// leading + appends to the default, - removes from it and ^ puts the
// entries first (sshd_config(5)). macOS ships "MACs ^hmac-sha2-256-etm@...".
func modifiesSshdDefaultList(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && strings.ContainsAny(value[:1], "+-^")
}

// algorithmList returns the algorithms an algorithm list setting of the
// configuration file selects. A value that only modifies sshd's built-in
// default list names part of the change, not the list, and the default
// depends on the OpenSSH release and its build, so the list comes from
// sshd -T for this configuration file. When sshd -T cannot answer, this is
// an error: the tokens alone would read as the complete list, and a check
// against weak algorithms would pass on the few entries that are named.
func (s *mqlSshdConfig) algorithmList(params map[string]any, keyword string, effectiveKey string) ([]any, error) {
	raw, ok := params[keyword]
	if !ok {
		return nil, nil
	}
	value, ok := raw.(string)
	if !ok || !modifiesSshdDefaultList(value) {
		return parseConfigEntrySlice(raw)
	}

	resolved, err := s.fileEffectiveParams()
	if err != nil {
		return nil, fmt.Errorf("%s %q modifies the default list of sshd, which only sshd -T can resolve: %w", keyword, value, err)
	}
	list, ok := resolved[effectiveKey]
	if !ok || list == "" {
		return nil, fmt.Errorf("%s %q modifies the default list of sshd, which only sshd -T can resolve, and sshd -T did not report it", keyword, value)
	}
	return parseConfigEntrySlice(list)
}

// fileEffectiveParams returns what sshd -T reports for the configuration
// file alone, without the options on the running daemon's command line.
func (s *mqlSshdConfig) fileEffectiveParams() (map[string]string, error) {
	params, err := s.effectiveParams()
	s.effectiveLock.Lock()
	defer s.effectiveLock.Unlock()
	if s.fileParamsCache != nil {
		return s.fileParamsCache, nil
	}
	return params, err
}

// sshdRepeatedKeywords are the sshd -T keywords printed once per value
// (servconf.c dump_config: dump_cfg_strarray, plus the port, listenaddress
// and subsystem loops). Keywords printed on one line with all their values,
// such as authorizedkeysfile, permitopen, permitlisten, channeltimeout and
// authenticationmethods, are not listed: any other keyword printed twice
// keeps its last value.
var sshdRepeatedKeywords = map[string]bool{
	"acceptenv":       true,
	"allowgroups":     true,
	"allowusers":      true,
	"denygroups":      true,
	"denyusers":       true,
	"hostcertificate": true,
	"hostkey":         true,
	"listenaddress":   true,
	"port":            true,
	"setenv":          true,
	"subsystem":       true,
}

func parseEffectiveSshdConfig(input string) map[string]string {
	res := map[string]string{}
	lines := strings.Split(input, "\n")
	for i := range lines {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}

		key, value, _ := strings.Cut(line, " ")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		// sshd -T prints one line per value of a repeated keyword such as
		// hostkey or listenaddress; keep them all, comma-separated as the
		// sshd_config parser keeps them.
		if prev, seen := res[key]; seen && sshdRepeatedKeywords[key] && prev != "" && value != "" {
			value = prev + "," + value
		}
		res[key] = value
	}
	return res
}

func (s *mqlSshdConfig) effectiveParams() (map[string]string, error) {
	s.effectiveLock.Lock()
	defer s.effectiveLock.Unlock()
	if s.effectiveFetched {
		return s.effectiveParamsCache, s.effectiveParamsErr
	}
	defer func() {
		s.effectiveFetched = true
	}()

	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		// The effective settings are what `sshd -T` answers, which an image
		// or a mounted disk cannot run. An empty list read as "sshd accepts
		// no ciphers", and a check against weak ciphers passed on it.
		if plugin.StructuredErrors() {
			s.effectiveParamsErr = llx.NotApplicable(errors.New("the effective sshd configuration needs a running system, and this connection cannot run commands"))
			return nil, s.effectiveParamsErr
		}
		s.effectiveParamsCache = map[string]string{}
		return s.effectiveParamsCache, nil
	}

	command, err := s.effectiveConfigCommand()
	if err != nil {
		s.effectiveParamsErr = err
		return nil, err
	}

	runner := &sshdRunner{conn: conn, linux: isLinuxAsset(conn)}
	params, err := runner.effectiveConfig(command)
	if err != nil {
		s.effectiveParamsErr = err
		return nil, err
	}
	s.fileParamsCache = params

	// Options on the running daemon's command line override sshd_config.
	// RHEL 8 passes the system crypto policy that way, so ask sshd -T again
	// with the same options to report what the daemon accepts.
	if opts := s.daemonOptions(conn, params); len(opts) > 0 {
		params, err = runner.effectiveConfig(sshdCommandWithOptions(command, opts))
		if err != nil {
			s.effectiveParamsErr = err
			return nil, err
		}
	}

	s.effectiveParamsCache = params
	return s.effectiveParamsCache, nil
}

// sshdCommandWithOptions appends each option as a shell-quoted -o argument.
func sshdCommandWithOptions(command string, opts []string) string {
	var sb strings.Builder
	sb.WriteString(command)
	for _, opt := range opts {
		sb.WriteString(" -o ")
		sb.WriteString(shared.ShellEscape(opt))
	}
	return sb.String()
}

// sshdTestConnectionSpec is the connection passed to sshd -T -C when sshd
// refuses to run -T without one. The effective* fields only report
// Ciphers, MACs and KexAlgorithms, which a Match block cannot set, so the
// connection chosen here does not change any reported value.
const sshdTestConnectionSpec = "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"

// needsSshdConnectionSpec reports whether sshd -T failed only because the
// configuration has a Match block and no -C connection was given. OpenSSH
// 7.9 (Debian 10) exits 255 with, for example:
//
//	'Match User' in configuration but 'user' not in connection test specification.
//
// Other releases run -T without a connection and skip such Match blocks.
func needsSshdConnectionSpec(stderr string) bool {
	return strings.Contains(stderr, "not in connection test specification")
}

// sshdMissingPrivsepDirRegex matches the fatal error sshd -T prints when
// its privilege separation directory does not exist. On Debian and Ubuntu
// that is /run/sshd, which the service unit creates when ssh.service starts.
// With socket activation (Ubuntu 22.10 and later) the service only starts on
// the first SSH connection, so after a boot the directory is missing:
//
//	Missing privilege separation directory: /run/sshd
var sshdMissingPrivsepDirRegex = regexp.MustCompile(`Missing privilege separation directory: (\S+)`)

// sshdPrivsepDirRegex limits the retry to a plain directory right under
// /run, where a temporary tmpfs hides nothing sshd -T reads.
var sshdPrivsepDirRegex = regexp.MustCompile(`^/(var/)?run/[A-Za-z0-9._-]+$`)

// missingSshdPrivsepDir returns the privilege separation directory sshd -T
// reported missing, if the directory can be provided in a private mount
// namespace.
func missingSshdPrivsepDir(stderr string) (string, bool) {
	m := sshdMissingPrivsepDirRegex.FindStringSubmatch(stderr)
	if m == nil {
		return "", false
	}
	dir := m[1]
	if !sshdPrivsepDirRegex.MatchString(dir) || pathpkg.Clean(dir) != dir {
		return "", false
	}
	return dir, true
}

// sshdInPrivateRun wraps command so it runs in a private mount namespace
// with an empty tmpfs at the parent of dir and dir created in it. The mount
// and the directory disappear with the namespace when sshd exits, and
// nothing is written to the host's /run.
func sshdInPrivateRun(command string, dir string) string {
	script := "mount -t tmpfs -o mode=0755 tmpfs " + pathpkg.Dir(dir) +
		" && mkdir -m 0755 " + dir +
		" && exec " + command
	return "unshare --mount --propagation private sh -c " + shared.ShellEscape(script)
}

// sshdFatalExitStatus is the status sshd exits with on a fatal error. The
// wrapper's own failures exit with other statuses: 1 for unshare or mkdir,
// 32 for mount, 127 when unshare is not installed.
const sshdFatalExitStatus = 255

// sshdRunner runs sshd -T for one sshd.config resource. It remembers when
// sshd needed a private /run, so later runs go there directly.
type sshdRunner struct {
	conn       shared.Connection
	linux      bool
	privsepDir string
}

func isLinuxAsset(conn shared.Connection) bool {
	asset := conn.Asset()
	return asset != nil && asset.Platform != nil && asset.Platform.IsFamily(inventory.FAMILY_LINUX)
}

func (r *sshdRunner) run(command string) (string, string, int, error) {
	if r.privsepDir != "" {
		return runSshdCommand(r.conn, sshdInPrivateRun(command, r.privsepDir))
	}

	stdout, stderr, exit, err := runSshdCommand(r.conn, command)
	if err != nil || exit == 0 || !r.linux {
		return stdout, stderr, exit, err
	}
	dir, ok := missingSshdPrivsepDir(stderr)
	if !ok {
		return stdout, stderr, exit, err
	}

	log.Debug().Str("dir", dir).Msg("sshd> privilege separation directory is missing, running sshd -T in a private mount namespace")
	pStdout, pStderr, pExit, pErr := runSshdCommand(r.conn, sshdInPrivateRun(command, dir))
	if pErr == nil && (pExit == 0 || pExit == sshdFatalExitStatus) {
		if _, stillMissing := missingSshdPrivsepDir(pStderr); !stillMissing {
			r.privsepDir = dir
			return pStdout, pStderr, pExit, nil
		}
	}

	reason := strings.TrimSpace(pStderr)
	if pErr != nil {
		reason = pErr.Error()
	}
	if reason == "" {
		reason = fmt.Sprintf("exit %d", pExit)
	}
	stderr = strings.TrimSpace(stderr) + " (sshd creates this directory when the ssh service starts; " +
		"running sshd -T in a private mount namespace with a temporary " + pathpkg.Dir(dir) +
		" failed too: " + reason + ")"
	return stdout, stderr, exit, nil
}

// effectiveConfig runs command and parses the configuration it prints.
func (r *sshdRunner) effectiveConfig(command string) (map[string]string, error) {
	stdout, stderr, exit, err := r.run(command)
	if err != nil {
		return nil, err
	}
	if exit != 0 && needsSshdConnectionSpec(stderr) {
		command += " -C " + sshdTestConnectionSpec
		stdout, stderr, exit, err = r.run(command)
		if err != nil {
			return nil, err
		}
	}
	if exit != 0 {
		return nil, fmt.Errorf("%s failed (exit %d): %s", command, exit, strings.TrimSpace(stderr))
	}
	params := parseEffectiveSshdConfig(stdout)
	if len(params) == 0 {
		// A working sshd -T always prints the full configuration, so empty
		// output means sshd did not run. On Windows 10 22H2 the inbox
		// sshd.exe fails to load (STATUS_ENTRYPOINT_NOT_FOUND) and cmd.exe
		// still reports exit 0 with no output. Returning an empty map here
		// would report no ciphers, MACs or key exchanges at all.
		if msg := strings.TrimSpace(stderr); msg != "" {
			return nil, fmt.Errorf("%s printed no configuration: %s", command, msg)
		}
		return nil, fmt.Errorf("%s printed no configuration", command)
	}
	return params, nil
}

func runSshdCommand(conn shared.Connection, command string) (string, string, int, error) {
	cmd, err := conn.RunCommand(command)
	if err != nil {
		return "", "", 0, err
	}
	var stderr []byte
	if cmd.Stderr != nil {
		stderr, _ = io.ReadAll(cmd.Stderr)
	}
	if cmd.ExitStatus != 0 {
		return "", string(stderr), cmd.ExitStatus, nil
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", "", 0, err
	}
	return string(stdout), string(stderr), 0, nil
}

// daemonOptions returns the -o options of the running sshd when it reads the
// configuration file this resource describes. It finds the daemon through
// the PidFile sshd -T reported and reads its command line from /proc, so it
// only applies to Linux. No running daemon, or one that cannot be read,
// leaves the sshd_config view as it is.
func (s *mqlSshdConfig) daemonOptions(conn shared.Connection, params map[string]string) []string {
	if s.isWindows() || s.isSolaris() {
		return nil
	}
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil || !asset.Platform.IsFamily(inventory.FAMILY_LINUX) {
		return nil
	}

	configPath := defaultSshdConfig
	if file := s.GetFile(); file.Error == nil && file.Data != nil && file.Data.Path.Data != "" {
		configPath = file.Data.Path.Data
	}

	pidFile := params["pidfile"]
	if pidFile == "" {
		pidFile = defaultSshdPidFile
	}
	if strings.EqualFold(pidFile, "none") {
		return nil
	}

	afs := &afero.Afero{Fs: conn.FileSystem()}
	rawPid, err := afs.ReadFile(pidFile)
	if err != nil {
		log.Debug().Err(err).Str("pidfile", pidFile).Msg("sshd> cannot read the running daemon's pid file")
		return nil
	}
	pid := strings.TrimSpace(string(rawPid))
	if !sshdPidRegex.MatchString(pid) {
		return nil
	}

	// read through a command: /proc files report a size of 0 and some
	// file transfer backends cannot stat them
	cmd, err := conn.RunCommand("cat /proc/" + pid + "/cmdline")
	if err != nil {
		log.Debug().Err(err).Str("pid", pid).Msg("sshd> cannot read the running daemon's command line")
		return nil
	}
	if cmd.ExitStatus != 0 {
		return nil
	}
	cmdline, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		log.Debug().Err(err).Str("pid", pid).Msg("sshd> cannot read the running daemon's command line")
		return nil
	}
	daemon, ok := sshd.ParseDaemonCommandLine(cmdline)
	if !ok {
		return nil
	}
	daemonConfig := daemon.ConfigFile
	if daemonConfig == "" {
		daemonConfig = defaultSshdConfig
	}
	if pathpkg.Clean(daemonConfig) != pathpkg.Clean(configPath) {
		return nil
	}
	return daemon.Options
}

func (s *mqlSshdConfig) effectiveConfigCommand() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	command := sshdEffectiveConfigCommand
	if s.isSolaris() {
		command = solarisSshdEffectiveConfigCommand
	}
	if file.Data == nil || file.Data.Path.Data == "" {
		return command, nil
	}
	path := file.Data.Path.Data
	if s.isWindows() {
		// sshd.exe defaults to %ProgramData%\ssh\sshd_config, the same file
		// this resource reads, so -f is only needed for a custom path.
		// WinRM runs commands under cmd.exe and a local scan under
		// PowerShell. Both strip double quotes, cmd.exe does not strip single
		// quotes, and a Windows path cannot contain a double quote.
		if strings.EqualFold(path, windowsDefaultSshdConfig) {
			return command, nil
		}
		// Inside double quotes cmd.exe still expands %VAR% and PowerShell
		// expands $var, $(...) and backtick escapes; & | < > stay literal.
		// PowerShell also reads the typographic quotes U+201C to U+201E as
		// double quotes, and a line break ends the command for cmd.exe.
		if strings.ContainsAny(path, "\"%$`\r\n\u201c\u201d\u201e") {
			return "", fmt.Errorf("cannot run sshd -T for %q: the path contains a character the Windows shell would expand", path)
		}
		return command + ` -f "` + path + `"`, nil
	}
	if path == defaultSshdConfig {
		return command, nil
	}
	return command + " -f " + shared.ShellEscape(path), nil
}

func effectiveConfigEntrySlice(params map[string]string, key string) ([]any, error) {
	raw, ok := params[key]
	if !ok {
		return nil, nil
	}
	return parseConfigEntrySlice(raw)
}

func (s *mqlSshdConfig) effectiveCiphers() ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	return effectiveConfigEntrySlice(params, "ciphers")
}

func (s *mqlSshdConfig) effectiveMacs() ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	return effectiveConfigEntrySlice(params, "macs")
}

func (s *mqlSshdConfig) effectiveKexs() ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	return effectiveConfigEntrySlice(params, "kexalgorithms")
}

func (s *mqlSshdConfig) effectiveHostkeyalgorithms() ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	return effectiveConfigEntrySlice(params, "hostkeyalgorithms")
}

func (s *mqlSshdConfig) effectivePubkeyAcceptedAlgorithms() ([]any, error) {
	params, err := s.effectiveParams()
	if err != nil {
		return nil, err
	}
	// OpenSSH before 8.5 names it PubkeyAcceptedKeyTypes.
	if _, ok := params["pubkeyacceptedalgorithms"]; !ok {
		return effectiveConfigEntrySlice(params, "pubkeyacceptedkeytypes")
	}
	return effectiveConfigEntrySlice(params, "pubkeyacceptedalgorithms")
}

// defaultSshdHostKeys are the host key files sshd loads when no HostKey is
// set (servconf.c fill_default_server_options). OpenSSH 10.6 added the
// ML-DSA hybrid key; older releases have no such file.
var defaultSshdHostKeys = []string{
	"/etc/ssh/ssh_host_rsa_key",
	"/etc/ssh/ssh_host_ecdsa_key",
	"/etc/ssh/ssh_host_ed25519_key",
	"/etc/ssh/ssh_host_mldsa44_ed25519_key",
}

// hostKeyPaths returns the private key files sshd loads: the hostkey lines
// of sshd -T when it runs, which include the defaults and options on the
// daemon's command line. Without it, the HostKey settings of the
// configuration file, or OpenSSH's defaults when there are none.
func (s *mqlSshdConfig) hostKeyPaths(params map[string]any) []string {
	var raw string
	if effective, err := s.effectiveParams(); err == nil && effective["hostkey"] != "" {
		raw = effective["hostkey"]
	} else if configured, ok := params["HostKey"].(string); ok && configured != "" {
		raw = configured
	}

	var paths []string
	if raw == "" {
		paths = defaultSshdHostKeys
		if s.isWindows() {
			paths = make([]string, len(defaultSshdHostKeys))
			for i, p := range defaultSshdHostKeys {
				paths[i] = windowsSshdDir + `\` + pathpkg.Base(p)
			}
		}
	} else {
		for p := range strings.SplitSeq(raw, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if s.isWindows() && len(p) >= len(windowsProgramDataPlaceholder) && strings.EqualFold(p[:len(windowsProgramDataPlaceholder)], windowsProgramDataPlaceholder) {
				p = windowsProgramData + p[len(windowsProgramDataPlaceholder):]
			}
			paths = append(paths, p)
		}
	}
	return paths
}

func (s *mqlSshdConfig) hostPublicKeys(params map[string]any) ([]any, error) {
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("sshd.config host keys need an OS connection")
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}

	res := []any{}
	seen := map[string]bool{}
	for _, path := range s.hostKeyPaths(params) {
		if seen[path] {
			continue
		}
		seen[path] = true

		// The public half is world-readable, the private key only to root.
		content, err := afs.ReadFile(path + ".pub")
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				log.Debug().Str("path", path).Msg("sshd> host key has no public key file, skipping it")
				continue
			}
			return nil, err
		}
		key, ok := parseHostPublicKey(string(content))
		if !ok {
			log.Debug().Str("path", path).Msg("sshd> cannot read the host's public key file, skipping it")
			continue
		}

		r, err := CreateResource(s.MqlRuntime, ResourceSshdConfigHostKey, map[string]*llx.RawData{
			"__id":        llx.StringData(path),
			"path":        llx.StringData(path),
			"type":        llx.StringData(key.Algorithm),
			"bits":        sshKeyBitsData(key.Bits),
			"fingerprint": llx.StringData(key.Fingerprint),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// parseHostPublicKey reads the first key of a host key's .pub file.
func parseHostPublicKey(content string) (sshutil.PublicKey, bool) {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return sshutil.ParsePublicKeyLine(line)
	}
	return sshutil.PublicKey{}, false
}

func (s *mqlSshdConfig) hostkeys(params map[string]any) ([]any, error) {
	rawHostKeys, ok := params["HostKey"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawHostKeys)
}

func (s *mqlSshdConfig) hostkeyalgorithms(params map[string]any) ([]any, error) {
	return s.algorithmList(params, "HostKeyAlgorithms", "hostkeyalgorithms")
}

func (s *mqlSshdConfig) permitRootLogin(params map[string]any) ([]any, error) {
	rawPermitRootLogin, ok := params["PermitRootLogin"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawPermitRootLogin)
}

func (s *mqlSshdConfigMatchBlock) context() (*mqlFileContext, error) {
	return nil, errors.New("context was not provided for sshd.config match block")
}

func (s *mqlSshdConfigMatchBlock) ciphers(params map[string]any) ([]any, error) {
	rawCiphers, ok := params["Ciphers"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawCiphers)
}

func (s *mqlSshdConfigMatchBlock) macs(params map[string]any) ([]any, error) {
	rawMacs, ok := params["MACs"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawMacs)
}

func (s *mqlSshdConfigMatchBlock) kexs(params map[string]any) ([]any, error) {
	rawkexs, ok := params["KexAlgorithms"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawkexs)
}

func (s *mqlSshdConfigMatchBlock) hostkeys(params map[string]any) ([]any, error) {
	rawHostKeys, ok := params["HostKey"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawHostKeys)
}

func (s *mqlSshdConfigMatchBlock) hostkeyalgorithms(params map[string]any) ([]any, error) {
	rawHostKeyAlgorithms, ok := params["HostKeyAlgorithms"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawHostKeyAlgorithms)
}

func (s *mqlSshdConfigMatchBlock) permitRootLogin(params map[string]any) ([]any, error) {
	rawPermitRootLogin, ok := params["PermitRootLogin"]
	if !ok {
		return nil, nil
	}

	return parseConfigEntrySlice(rawPermitRootLogin)
}
