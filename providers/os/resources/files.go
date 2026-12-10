// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/fsutil"
	"go.mondoo.com/mql/providers/os/resources/filesfind"
	"go.mondoo.com/mql/providers/os/resources/mount"
)

func initFilesFind(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if args["permissions"] == nil {
		args["permissions"] = llx.IntData(int64(0o777))
	}
	// A local-only search covers every local filesystem below from, so it
	// crosses into local mounts unless xdev: false keeps it on one.
	if localOnly, ok := args["localOnly"]; ok && localOnly != nil && localOnly.Value == true && args["xdev"] == nil {
		args["xdev"] = llx.BoolData(true)
	}

	return args, nil, nil
}

func (l *mqlFilesFind) id() (string, error) {
	var id strings.Builder
	id.WriteString(l.From.Data)

	if !l.Xdev.Data {
		id.WriteString(" -xdev")
	}
	if l.LocalOnly.Data {
		id.WriteString(" localOnly")
	}
	if l.Type.Data != "" {
		id.WriteString(" type=" + l.Type.Data)
	}

	if l.Regex.Data != "" {
		id.WriteString(" regex=" + l.Regex.Data)
	}

	if l.Name.Data != "" {
		id.WriteString(" name=" + l.Name.Data)
	}

	// depth 0 is a search of from alone, not the unbounded search of no depth
	if l.Depth.IsSet() {
		id.WriteString(" depth=" + strconv.Itoa(int(l.Depth.Data)))
	}

	if l.Permissions.Data != 0o777 {
		id.WriteString(" permissions=" + filesfind.Octal2string(l.Permissions.Data))
	}

	return id.String(), nil
}

func (l *mqlFilesFind) list() ([]any, error) {
	var err error
	var foundFiles []string
	conn := l.MqlRuntime.Connection.(shared.Connection)
	pf := conn.Asset().Platform
	if pf == nil {
		return nil, errors.New("missing platform information")
	}
	// Without a start the target's find searched its working directory, and
	// the relative paths it printed became files under / that don't exist.
	if l.From.Data == "" {
		return nil, errors.New("files.find needs a directory to search: set from")
	}

	from := l.From.Data
	var prune []string
	if l.LocalOnly.Data {
		scope, err := l.localOnlyScope(conn)
		if err != nil {
			return nil, err
		}
		if scope.StartNonLocal {
			return []any{}, nil
		}
		from = path.Clean(from)
		prune = scope.Prune
	}

	if conn.Capabilities().Has(shared.Capability_FindFile) {
		foundFiles, err = l.fsFilesFind(conn, from, prune)
		if err != nil {
			return nil, err
		}
	} else if conn.Capabilities().Has(shared.Capability_RunCommand) && pf.IsFamily("unix") {
		foundFiles, err = l.unixFilesFindCmd(conn, from, prune)
		if err != nil {
			return nil, err
		}
	} else if conn.Capabilities().Has(shared.Capability_RunCommand) && pf.IsFamily("windows") {
		foundFiles, err = l.windowsPowershellCmd()
		if err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("find is not supported for your platform")
	}

	files := make([]any, len(foundFiles))
	var filepath string
	for i := range foundFiles {
		filepath = foundFiles[i]
		files[i], err = CreateResource(l.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(filepath),
		})
		if err != nil {
			return nil, err
		}
	}

	// return the packages as new entries
	return files, nil
}

// localOnlyScope returns the mount points that a localOnly search leaves out,
// read from the mount table of the running system.
func (l *mqlFilesFind) localOnlyScope(conn shared.Connection) (mount.LocalSearchScope, error) {
	pf := conn.Asset().Platform
	if pf.IsFamily("windows") {
		return mount.LocalSearchScope{}, errors.New("files.find localOnly is not supported on Windows")
	}
	if !path.IsAbs(l.From.Data) {
		return mount.LocalSearchScope{}, fmt.Errorf("files.find localOnly needs an absolute from path, not %q", l.From.Data)
	}
	// A filesystem, device, snapshot or image connection has nothing
	// mounted: what it reads is all on the scanned disk, so all of it is
	// searched. A mount table found on that disk is never used to leave
	// anything out.
	if !mount.HasLiveMountTable(conn) {
		return mount.LocalSearchScope{}, nil
	}

	mounts, err := mount.LiveMounts(conn)
	if err != nil {
		return mount.LocalSearchScope{}, fmt.Errorf("files.find localOnly cannot read the mount table: %w", err)
	}
	scope, err := mount.LocalSearch(mounts, path.Clean(l.From.Data))
	if err != nil {
		return mount.LocalSearchScope{}, fmt.Errorf("files.find localOnly: %w", err)
	}
	return scope, nil
}

func (l *mqlFilesFind) fsFilesFind(conn shared.Connection, from string, prune []string) ([]string, error) {
	log.Debug().Msgf("use native files find approach")
	fs := conn.FileSystem()
	fsSearch, ok := fs.(interface {
		FindWithOptions(string, *regexp.Regexp, string, *uint32, *int, fsutil.FindOptions) ([]string, error)
	})
	if !ok {
		fsSearch = walkFileSearch{fs: fs}
	}

	var perm *uint32
	if l.Permissions.Data != 0o777 {
		p := uint32(l.Permissions.Data)
		perm = &p
	}

	var depth *int
	if l.Depth.IsSet() {
		d := int(l.Depth.Data)
		depth = &d
	}

	var compiledRegexp *regexp.Regexp
	var err error
	if len(l.Regex.Data) > 0 {
		compiledRegexp, err = regexp.Compile(l.Regex.Data)
		if err != nil {
			return nil, err
		}
	}

	matchesName, err := findNameMatcher(l.Name.Data)
	if err != nil {
		return nil, err
	}

	found, err := fsSearch.FindWithOptions(from, compiledRegexp, l.Type.Data, perm, depth, fsutil.FindOptions{CrossFileSystems: l.Xdev.Data, Prune: prune})
	if err != nil || matchesName == nil {
		return found, err
	}
	res := found[:0]
	for _, p := range found {
		if matchesName(p) {
			res = append(res, p)
		}
	}
	return res, nil
}

// findNameMatcher returns a test for files.find's name filter, which is a
// `find -name` glob on the last path component. It returns nil when no name
// is set. The native search used to compile the name as a regular expression
// against the full path: "*.conf" was a regexp error and "in.conf" matched
// anywhere in a path (or, on the mounted filesystem, nowhere).
func findNameMatcher(name string) (func(string) bool, error) {
	if name == "" {
		return nil, nil
	}
	// fnmatch negates a bracket expression with "!", Go's path.Match with "^"
	pattern := strings.ReplaceAll(name, "[!", "[^")
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, fmt.Errorf("invalid files.find name pattern %q: %w", name, err)
	}
	return func(p string) bool {
		ok, _ := path.Match(pattern, path.Base(p))
		return ok
	}, nil
}

// walkFileSearch searches a file system that has no search of its own by
// walking it.
type walkFileSearch struct {
	fs afero.Fs
}

func (w walkFileSearch) FindWithOptions(from string, r *regexp.Regexp, typ string, perm *uint32, depth *int, options fsutil.FindOptions) ([]string, error) {
	return fsutil.FindFilesWithOptions(afero.NewIOFS(w.fs), from, r, typ, perm, depth, options)
}

func (l *mqlFilesFind) unixFilesFindCmd(conn shared.Connection, from string, prune []string) ([]string, error) {
	var depth *int64
	if l.Depth.IsSet() {
		depth = &l.Depth.Data
	}

	callCmd := filesfind.BuildFilesFindCmd(from, l.Xdev.Data, l.Type.Data, l.Regex.Data, l.Permissions.Data, l.Name.Data, depth, filesfind.FindFlavor{GNU: l.hasGNUFind(), NoMaxDepth: l.findLacksMaxDepth()}, prune)
	rawCmd, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(callCmd),
	})
	if err != nil {
		return nil, err
	}

	cmd := rawCmd.(*mqlCommand)
	out := cmd.GetStdout()
	if out.Error != nil {
		return nil, out.Error
	}
	// Minimal images such as Amazon Linux 2023 and UBI micro have no find.
	// Its output read as no files at all; the connection can still walk
	// the file system itself.
	if exit := cmd.GetExitcode(); exit.Error == nil && isCommandNotFound(exit.Data, cmd.GetStderr().Data) {
		log.Debug().Str("from", from).Msg("files.find> find is not installed, walking the file system instead")
		return l.fsFilesFind(conn, from, prune)
	}

	// find exits non-zero for every directory it could not read. One below
	// the start leaves a partial list, which is kept, as the native walk
	// does. When the start itself could not be read, the empty list says
	// nothing about what the directory holds.
	if exit := cmd.GetExitcode(); exit.Error == nil && exit.Data != 0 && plugin.StructuredErrors() {
		if findStartRefused(l.From.Data, cmd.GetStderr().Data) {
			return nil, llx.Forbidden(fmt.Errorf("files.find cannot read %s: permission denied", l.From.Data))
		}
	}

	var foundFiles []string
	lines := strings.TrimSpace(out.Data)
	if lines == "" {
		foundFiles = []string{}
	} else {
		foundFiles = strings.Split(lines, "\n")
	}
	return foundFiles, nil
}

// findStartRefused reports whether find's stderr says it was not permitted
// to read the start directory itself. Each find names the path its own way:
//
//	GNU:     find: '/root': Permission denied (‘/root’ in a UTF-8 locale)
//	BSD:     find: /var/root: Permission denied
//	AIX:     find: cannot chdir to </var/spool/cron/crontabs> : Permission denied
//	Solaris: find: cannot read dir /root: Permission denied
//	bfs:     bfs: error: /var/root: Permission denied. (macOS 27)
func findStartRefused(from, stderr string) bool {
	if from == "" {
		return false
	}
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.Contains(strings.ToLower(line), "permission denied") {
			continue
		}
		for i := 0; ; {
			j := strings.Index(line[i:], from)
			if j < 0 {
				break
			}
			start, end := i+j, i+j+len(from)
			before, _ := utf8.DecodeLastRuneInString(line[:start])
			after, _ := utf8.DecodeRuneInString(line[end:])
			if strings.ContainsRune(" '<\u2018\"", before) && strings.ContainsRune("'>:\u2019\" ", after) {
				return true
			}
			i = end
		}
	}
	return false
}

// hasGNUFind reports whether the target's find is GNU findutils, which has
// -xtype. Linux alone doesn't imply it: BusyBox find (Alpine and many
// containers) rejects -xtype, and because the find output is read from stdout
// only, the search would silently come back empty. The command resource is
// cached per connection, so the probe runs once per scan.
func (l *mqlFilesFind) hasGNUFind() bool {
	raw, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("find --version"),
	})
	if err != nil {
		return false
	}
	out := raw.(*mqlCommand).GetStdout()
	return out.Error == nil && strings.Contains(out.Data, "GNU findutils")
}

// findLacksMaxDepth reports whether the target's find rejects -maxdepth, as
// AIX and Oracle Solaris find do ("find: bad option -maxdepth").
func (l *mqlFilesFind) findLacksMaxDepth() bool {
	conn, ok := l.MqlRuntime.Connection.(shared.Connection)
	if !ok || conn.Asset() == nil || conn.Asset().Platform == nil {
		return false
	}
	switch conn.Asset().Platform.Name {
	case "aix", "solaris":
		return true
	}
	return false
}

func (l *mqlFilesFind) windowsPowershellCmd() ([]string, error) {
	var depth *int64
	if l.Depth.IsSet() {
		depth = &l.Depth.Data
	}

	pwshScript := filesfind.BuildPowershellCmd(l.From.Data, l.Xdev.Data, l.Type.Data, l.Regex.Data, l.Permissions.Data, l.Name.Data, depth)
	rawCmd, err := CreateResource(l.MqlRuntime, "powershell", map[string]*llx.RawData{
		"script": llx.StringData(pwshScript),
	})
	if err != nil {
		return nil, err
	}

	ps := rawCmd.(*mqlPowershell)
	out := ps.GetStdout()
	if out.Error != nil {
		return nil, out.Error
	}

	var foundFiles []string
	lines := strings.TrimSpace(out.Data)
	if lines == "" {
		foundFiles = []string{}
	} else {
		foundFiles = strings.Split(strings.ReplaceAll(lines, "\r\n", "\n"), "\n")
	}
	return foundFiles, nil
}
