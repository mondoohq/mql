// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	iofs "io/fs"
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

	if l.NoUser.Data {
		id.WriteString(" noUser")
	}
	if l.NoGroup.Data {
		id.WriteString(" noGroup")
	}
	if l.Xattr.Data {
		id.WriteString(" xattr")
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

	roots := []findRoot{{path: l.From.Data}}
	if l.Depth.IsSet() {
		d := l.Depth.Data
		roots[0].depth = &d
	}
	var prune []string
	if l.LocalOnly.Data {
		scope, err := l.localOnlyScope(conn)
		if err != nil {
			return nil, err
		}
		prune = scope.Prune
		roots = localOnlyRoots(path.Clean(l.From.Data), roots[0].depth, l.Xdev.Data, scope)
	}

	for _, root := range roots {
		var found []string
		if conn.Capabilities().Has(shared.Capability_FindFile) {
			found, err = l.fsFilesFind(conn, root.path, root.depth, prune)
		} else if conn.Capabilities().Has(shared.Capability_RunCommand) && pf.IsFamily("unix") {
			found, err = l.unixFilesFindCmd(conn, root.path, root.depth, prune)
		} else if conn.Capabilities().Has(shared.Capability_RunCommand) && pf.IsFamily("windows") {
			if l.NoUser.Data || l.NoGroup.Data || l.Xattr.Data || l.Type.Data == filesfind.TypeBrokenLink {
				return nil, errors.New("files.find noUser, noGroup, xattr and type brokenLink are not supported on Windows")
			}
			found, err = l.windowsPowershellCmd()
		} else {
			return nil, errors.New("find is not supported for your platform")
		}
		if err != nil {
			return nil, err
		}
		foundFiles = append(foundFiles, found...)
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

// findRoot is one directory a search walks, with the depth left below it.
type findRoot struct {
	path  string
	depth *int64
}

// localOnlyRoots returns the directories a localOnly search walks: from, unless
// it lies on a remote or pseudo filesystem, and, when the search crosses
// filesystems, each local mount that the walk from from cannot reach because
// it sits on a pruned mount (the tmpfs on /dev/shm below the devtmpfs on /dev).
// The depth of a search counts from from, so a mount point's depth below from
// is taken off its own, and a mount point deeper than the search is skipped.
func localOnlyRoots(from string, depth *int64, crossFS bool, scope mount.LocalSearchScope) []findRoot {
	roots := []findRoot{}
	if !scope.StartNonLocal {
		roots = append(roots, findRoot{path: from, depth: depth})
	}
	if !crossFS {
		return roots
	}
	for _, start := range scope.Starts {
		root := findRoot{path: start}
		if depth != nil {
			rel := strings.TrimPrefix(strings.TrimPrefix(start, from), "/")
			left := *depth - int64(strings.Count(rel, "/")+1)
			if left < 0 {
				continue
			}
			root.depth = &left
		}
		roots = append(roots, root)
	}
	return roots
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

func (l *mqlFilesFind) fsFilesFind(conn shared.Connection, from string, maxDepth *int64, prune []string) ([]string, error) {
	log.Debug().Msgf("use native files find approach")
	if l.Xattr.Data {
		return nil, errors.New("files.find xattr needs the find command of Oracle Solaris or macOS, and is not supported on this connection")
	}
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
	if maxDepth != nil {
		d := int(*maxDepth)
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

	// The native search knows no broken links: it finds every link, and a
	// link whose target cannot be read is kept below.
	typ := l.Type.Data
	if typ == filesfind.TypeBrokenLink {
		typ = "link"
	}

	found, err := fsSearch.FindWithOptions(from, compiledRegexp, typ, perm, depth, fsutil.FindOptions{CrossFileSystems: l.Xdev.Data, Prune: prune})
	if err != nil {
		return found, err
	}
	keep, err := l.nativeFileTests(conn)
	if err != nil {
		return nil, err
	}
	if matchesName == nil && keep == nil {
		return found, nil
	}
	res := found[:0]
	for _, p := range found {
		if matchesName != nil && !matchesName(p) {
			continue
		}
		if keep != nil {
			ok, err := keep(p)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		res = append(res, p)
	}
	return res, nil
}

// nativeFileTests returns the test of a native search for brokenLink, noUser
// and noGroup, nil when none is set. The native search runs on a disk, image
// or snapshot, so the accounts come from its own /etc/passwd and /etc/group.
func (l *mqlFilesFind) nativeFileTests(conn shared.Connection) (func(string) (bool, error), error) {
	brokenLink := l.Type.Data == filesfind.TypeBrokenLink
	if !brokenLink && !l.NoUser.Data && !l.NoGroup.Data {
		return nil, nil
	}
	fs := conn.FileSystem()
	var uids, gids map[int64]struct{}
	if l.NoUser.Data {
		ids, err := readAccountIDs(fs, "/etc/passwd")
		if err != nil {
			return nil, err
		}
		uids = idSet(ids)
	}
	if l.NoGroup.Data {
		ids, err := readAccountIDs(fs, "/etc/group")
		if err != nil {
			return nil, err
		}
		gids = idSet(ids)
	}

	return func(p string) (bool, error) {
		if brokenLink {
			_, err := fs.Stat(p)
			if err == nil {
				return false, nil
			}
			if !errors.Is(err, iofs.ErrNotExist) {
				// a link loop, which find -L reports as an error and skips
				return false, nil
			}
		}
		if uids == nil && gids == nil {
			return true, nil
		}
		info, err := conn.FileInfo(p)
		if err != nil {
			return false, nil
		}
		if uids != nil {
			if _, ok := uids[info.Uid]; ok {
				return false, nil
			}
		}
		if gids != nil {
			if _, ok := gids[info.Gid]; ok {
				return false, nil
			}
		}
		return true, nil
	}, nil
}

// readAccountIDs reads the IDs of an /etc/passwd or /etc/group file. A missing
// file has no accounts.
func readAccountIDs(fs afero.Fs, p string) ([]int64, error) {
	data, err := afero.ReadFile(fs, p)
	if err != nil {
		if errors.Is(err, iofs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("files.find cannot read %s: %w", p, err)
	}
	return filesfind.ParseAccountIDs(string(data)), nil
}

func idSet(ids []int64) map[int64]struct{} {
	set := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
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

func (l *mqlFilesFind) unixFilesFindCmd(conn shared.Connection, from string, depth *int64, prune []string) ([]string, error) {
	flavor := filesfind.FindFlavor{GNU: l.hasGNUFind(), NoMaxDepth: l.findLacksMaxDepth()}
	tests := filesfind.FileTests{NoUser: l.NoUser.Data, NoGroup: l.NoGroup.Data, Xattr: l.Xattr.Data}
	if tests.Xattr && (flavor.GNU || !findHasXattr(conn)) {
		return nil, errors.New("files.find xattr needs the find command of Oracle Solaris or macOS")
	}
	if (tests.NoUser || tests.NoGroup) && !flavor.GNU && l.findLacksOwnerTests() {
		// BusyBox find has no -nouser and -nogroup, but has -user and -group
		// with a numeric ID, so every ID that an account has is excluded.
		flavor.NoOwnerTests = true
		var err error
		if tests.NoUser {
			if tests.KnownUIDs, err = readAccountIDs(conn.FileSystem(), "/etc/passwd"); err != nil {
				return nil, err
			}
		}
		if tests.NoGroup {
			if tests.KnownGIDs, err = readAccountIDs(conn.FileSystem(), "/etc/group"); err != nil {
				return nil, err
			}
		}
	}
	callCmd, from := l.unixFindCommand(from, depth, flavor, prune, tests)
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
		return l.fsFilesFind(conn, from, depth, prune)
	}

	// find exits non-zero for every directory it could not read. One below
	// the start leaves a partial list, which is kept, as the native walk
	// does. When the start itself could not be read, the empty list says
	// nothing about what the directory holds.
	if exit := cmd.GetExitcode(); exit.Error == nil && exit.Data != 0 && plugin.StructuredErrors() {
		// A localOnly search starts at the cleaned path.
		stderr := cmd.GetStderr().Data
		if findStartRefused(l.From.Data, stderr) || findStartRefused(path.Clean(l.From.Data), stderr) {
			return nil, llx.Forbidden(fmt.Errorf("files.find cannot read %s: permission denied", l.From.Data))
		}
	}

	return splitFindOutput(out.Data, from), nil
}

// splitFindOutput returns the paths that find printed for a search of from.
// Every path starts with from, so a line that does not is the rest of a name
// that contains a line break.
func splitFindOutput(out, from string) []string {
	files := []string{}
	out = strings.Trim(out, "\r\n")
	if strings.TrimSpace(out) == "" {
		return files
	}
	for line := range strings.SplitSeq(out, "\n") {
		if n := len(files); n > 0 && !strings.HasPrefix(line, from) {
			files[n-1] += "\n" + line
			continue
		}
		files = append(files, line)
	}
	return files
}

// findStartRefused reports whether find's stderr says it was not permitted
// to read the start directory itself. Each find names the path its own way:
//
//	GNU:     find: '/root': Permission denied (‘/root’ in a UTF-8 locale)
//	BSD:     find: /var/root: Permission denied
//	AIX:     find: cannot chdir to </var/spool/cron/crontabs> : Permission denied
//	Solaris: find: cannot read dir /root: Permission denied
//	bfs:     bfs: error: /var/root: Permission denied. (macOS 27)
//
// macOS answers "Operation not permitted" for a directory its privacy controls
// protect from a process without Full Disk Access.
func findStartRefused(from, stderr string) bool {
	if from == "" {
		return false
	}
	for _, line := range strings.Split(stderr, "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "permission denied") && !strings.Contains(lower, "operation not permitted") {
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

// findLacksOwnerTests reports whether the target's find rejects -nouser and
// -nogroup, as BusyBox find does ("find: unrecognized: -nouser"). The probe
// tests only the root directory.
func (l *mqlFilesFind) findLacksOwnerTests() bool {
	raw, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("find / -prune -nouser -nogroup"),
	})
	if err != nil {
		return false
	}
	exit := raw.(*mqlCommand).GetExitcode()
	return exit.Error == nil && exit.Data != 0
}

// findHasXattr reports whether the target's find has -xattr: Oracle Solaris
// and macOS find. GNU, BSD, BusyBox and AIX find reject it and print nothing.
func findHasXattr(conn shared.Connection) bool {
	if conn.Asset() == nil || conn.Asset().Platform == nil {
		return false
	}
	switch conn.Asset().Platform.Name {
	case "solaris", "macos":
		return true
	}
	return false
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

// unixFindCommand builds the find command line for the search of from. It also
// returns the start path as the command has it, which starts every path find
// prints.
func (l *mqlFilesFind) unixFindCommand(from string, depth *int64, flavor filesfind.FindFlavor, prune []string, tests filesfind.FileTests) (string, string) {
	if mounts, ok := l.subvolumeMountPrunes(from, flavor); ok {
		from = path.Clean(from)
		return filesfind.BuildFilesFindCmdPruningMounts(from, mounts, l.Type.Data, l.Regex.Data, l.Permissions.Data, l.Name.Data, depth, flavor, prune, tests), from
	}
	return filesfind.BuildFilesFindCmdWithTests(from, l.Xdev.Data, l.Type.Data, l.Regex.Data, l.Permissions.Data, l.Name.Data, depth, flavor, prune, tests), from
}

// subvolumeMountPrunes returns the mount points to prune for a search that
// stays on the filesystem holding from, and true, when that filesystem has
// subvolumes. -xdev would also skip every subvolume that is not mounted there.
// Every other search keeps -xdev. The prunes need the mount table, which is
// read on Linux only, and -path with -prune, which only GNU find is relied on
// for.
func (l *mqlFilesFind) subvolumeMountPrunes(from string, flavor filesfind.FindFlavor) ([]string, bool) {
	if l.Xdev.Data || !flavor.GNU {
		return nil, false
	}
	mounts, ok := filesfind.MountPrunes(from, l.linuxMounts())
	if !ok || !l.isRealPath(from) {
		return nil, false
	}
	return mounts, true
}

// isRealPath reports whether no component of from is a symlink on the target.
// find follows a link it starts at, but the mount table has real paths only:
// from a link, the mounts below its target would not be pruned.
func (l *mqlFilesFind) isRealPath(from string) bool {
	raw, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(realPathCmd(from)),
	})
	if err != nil {
		return false
	}
	out := raw.(*mqlCommand).GetStdout()
	return out.Error == nil && strings.TrimSuffix(out.Data, "\n") == path.Clean(from)
}

func realPathCmd(p string) string {
	return "readlink -f -- " + shellQuote(p)
}

// linuxMounts returns the mount table of a Linux target, or nothing when it
// cannot be read, which leaves the search on -xdev. It is read with the same
// command transport as the search itself, so it is the mount namespace find
// runs in, and the result is cached per connection.
func (l *mqlFilesFind) linuxMounts() []mount.MountPoint {
	conn, ok := l.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil
	}
	if asset := conn.Asset(); asset == nil || !asset.Platform.IsFamily("linux") {
		return nil
	}
	raw, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(procMountsCmd),
	})
	if err != nil {
		log.Debug().Err(err).Msg("files.find> cannot read the mount table, searching with -xdev")
		return nil
	}
	out := raw.(*mqlCommand).GetStdout()
	if out.Error != nil {
		log.Debug().Err(out.Error).Msg("files.find> cannot read the mount table, searching with -xdev")
		return nil
	}
	return mount.ParseLinuxProcMount(strings.NewReader(out.Data))
}

const procMountsCmd = "cat /proc/self/mounts"
