// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/crontab"
)

// System crontab paths (with user field)
var systemCrontabPaths = []string{
	"/etc/crontab",
}

// System cron.d directories (with user field)
var systemCronDirs = []string{
	"/etc/cron.d",
	"/usr/local/etc/cron.d", // FreeBSD, crontabs installed by packages
}

// linuxCronDirs are the systemCronDirs a Linux cron reads.
var linuxCronDirs = []string{"/etc/cron.d"}

// User crontab directories (without user field, filename is the user)
//
// SUSE keeps per-user crontabs one level below the RHEL location, in
// /var/spool/cron/tabs. Both are listed: the /var/spool/cron walk skips
// the tabs subdirectory (only regular files count as a user's crontab),
// so a SLES host contributes each crontab exactly once.
var userCrontabDirs = []string{
	"/var/spool/cron/crontabs", // Debian/Ubuntu
	"/var/spool/cron/tabs",     // SLES/openSUSE
	"/var/spool/cron",          // RHEL/CentOS/Fedora
	"/usr/lib/cron/tabs",       // macOS
	"/var/cron/tabs",           // FreeBSD, OpenBSD, NetBSD
}

// linuxUserCrontabDirs are the userCrontabDirs a Linux cron reads.
var linuxUserCrontabDirs = []string{
	"/var/spool/cron/crontabs",
	"/var/spool/cron/tabs",
	"/var/spool/cron",
}

// cronSearchDirs returns the cron.d and user crontab directories to read on
// the asset. On Linux the macOS and BSD locations are left out: every path is
// a probe of the target, a remote call on a container or SSH connection, and
// no Linux cron reads them. Other platforms, and an asset whose platform is
// not known, get every directory.
func cronSearchDirs(asset *inventory.Asset) (systemDirs []string, userDirs []string) {
	if asset != nil && asset.Platform != nil && asset.Platform.IsFamily(inventory.FAMILY_LINUX) {
		return linuxCronDirs, linuxUserCrontabDirs
	}
	return systemCronDirs, userCrontabDirs
}

func (c *mqlCrontab) id() (string, error) {
	return "crontab", nil
}

func (c *mqlCrontab) entries() ([]any, error) {
	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("wrong connection type")
	}

	fsys := conn.FileSystem()
	if fsys == nil {
		return nil, errors.New("filesystem not available")
	}
	afs := &afero.Afero{Fs: fsys}

	var allEntries []any
	var allFiles []any

	flavor := cronFlavorOf(conn.Asset())
	if flavor == cronFlavorDefault && crondIsBusybox(conn) {
		flavor = cronFlavorBusybox
	}

	// BusyBox crond and Solaris cron read only the per-user crontabs in their
	// spool directory
	systemDirs, userDirs := cronSearchDirs(conn.Asset())
	systemPaths := systemCrontabPaths
	if flavor == cronFlavorBusybox || flavor == cronFlavorSolaris {
		systemPaths, systemDirs = nil, nil
	}

	// Parse system crontabs (/etc/crontab)
	systemLabels := cronSELinuxTypes(conn, flavor, systemPaths)
	for _, path := range systemPaths {
		if cronRefusesFile(conn, path, flavor) {
			continue
		}
		if t, ok := systemLabels[path]; ok && cronieSELinuxRefuses(t) {
			continue
		}
		entries, fileRes, err := c.parseCrontabFile(afs, path, true, "", flavor)
		if err != nil {
			if refusal := cronReadRefusal(path, err); refusal != nil {
				return nil, refusal
			}
			continue // Skip files that don't exist
		}
		allEntries = append(allEntries, entries...)
		if fileRes != nil {
			allFiles = append(allFiles, fileRes)
		}
	}

	// Parse system cron.d directory
	for _, dir := range systemDirs {
		entries, files, err := c.parseCronDir(conn, afs, dir, true, flavor)
		if err != nil {
			// a file in the directory the scan may not read
			if errors.Is(err, llx.ErrForbidden) {
				return nil, err
			}
			if refusal := cronReadRefusal(dir, err); refusal != nil {
				return nil, refusal
			}
			continue
		}
		allEntries = append(allEntries, entries...)
		allFiles = append(allFiles, files...)
	}

	// Parse user crontabs. The filename is the user, so the entries carry
	// that name as their default user.
	userFiles, err := collectUserCrontabFiles(afs, userDirs, flavor)
	if err != nil {
		return nil, err
	}
	for _, uc := range userFiles {
		if flavor == cronFlavorBusybox && busyboxCrondRefusesFile(conn, uc.path) {
			continue
		}
		entries, fileRes, err := c.parseCrontabFile(afs, uc.path, false, uc.user, flavor)
		if err != nil {
			if refusal := cronReadRefusal(uc.path, err); refusal != nil {
				return nil, refusal
			}
			continue
		}
		allEntries = append(allEntries, entries...)
		if fileRes != nil {
			allFiles = append(allFiles, fileRes)
		}
	}

	// Store files for the files() method
	c.Files = plugin.TValue[[]any]{Data: allFiles, State: plugin.StateIsSet}

	return allEntries, nil
}

func (c *mqlCrontab) files() ([]any, error) {
	// Trigger entries() which populates Files
	result := c.GetEntries()
	if result.Error != nil {
		return nil, result.Error
	}
	return c.Files.Data, nil
}

// cronReadRefusal turns a crontab or cron directory the scan may not read
// into an error. Before structured errors (ADR 046 §9) such a file was
// skipped, which on SUSE (/etc/crontab is 0600) reported a non-root scan's
// system crontab as having no entries; that behaviour stays without the flag.
func cronReadRefusal(path string, err error) error {
	if !plugin.StructuredErrors() || !errors.Is(err, os.ErrPermission) {
		return nil
	}
	return llx.Forbidden(fmt.Errorf("cannot read %s: %w", path, err))
}

// parseCrontabFile parses a single crontab file
func (c *mqlCrontab) parseCrontabFile(afs *afero.Afero, path string, hasUserField bool, defaultUser string, flavor cronFlavor) ([]any, plugin.Resource, error) {
	data, err := afs.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	content, ok := cronFileContent(string(data), flavor)
	if !ok {
		// the daemon ignores the whole file
		return nil, nil, nil
	}
	if flavor == cronFlavorDebian && !crontab.DebianCronLoads(content, hasUserField) {
		// Debian's cron ignores the whole file for one line it cannot parse
		return nil, nil, nil
	}
	f := strings.NewReader(content)

	var entries []crontab.Entry
	if flavor == cronFlavorCronie {
		// a system crontab or root's own may use cronie's "-" (no syslog) prefix
		entries, err = crontab.ParseCronieCrontab(f, hasUserField, hasUserField || defaultUser == "root")
	} else {
		entries, err = crontab.ParseCrontab(f, hasUserField)
	}
	if err != nil {
		return nil, nil, err
	}

	// Create file resource
	fileRes, err := CreateResource(c.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, nil, err
	}

	var resources []any
	for _, entry := range entries {
		user := entry.User
		if user == "" && defaultUser != "" {
			user = defaultUser
		}

		entryRes, err := CreateResource(c.MqlRuntime, "crontab.entry", map[string]*llx.RawData{
			"lineNumber": llx.IntData(int64(entry.LineNumber)),
			"minute":     llx.StringData(entry.Minute),
			"hour":       llx.StringData(entry.Hour),
			"dayOfMonth": llx.StringData(entry.DayOfMonth),
			"month":      llx.StringData(entry.Month),
			"dayOfWeek":  llx.StringData(entry.DayOfWeek),
			"user":       llx.StringData(user),
			"command":    llx.StringData(entry.Command),
			"file":       llx.ResourceData(fileRes, "file"),
		})
		if err != nil {
			return nil, nil, err
		}
		if e, ok := entryRes.(*mqlCrontabEntry); ok {
			e.cronPath = entry.Path
		}
		resources = append(resources, entryRes)
	}

	return resources, fileRes, nil
}

// cronFlavor is the cron implementation whose rules decide which files in
// /etc/cron.d it runs.
type cronFlavor int

const (
	// cronFlavorDefault skips dotfiles and common backup and package-manager
	// leftovers, for platforms whose cron is not one of the two below.
	cronFlavorDefault cronFlavor = iota
	// cronFlavorDebian is Debian's cron, which runs a cron.d file only when
	// its name follows the run-parts convention.
	cronFlavorDebian
	// cronFlavorCronie is cronie (RHEL, Fedora, SUSE, Amazon Linux), which runs
	// every file except a few it names.
	cronFlavorCronie
	// cronFlavorBusybox is BusyBox crond (the default cron on Alpine), which
	// reads neither /etc/crontab nor /etc/cron.d, only the per-user crontabs
	// in its spool directory.
	cronFlavorBusybox
	// cronFlavorSolaris is Oracle Solaris cron, which reads only
	// /var/spool/cron/crontabs/<user>. Its /etc/cron.d holds cron's access
	// control and queue files (cron.deny, at.deny, queuedefs), not crontabs.
	cronFlavorSolaris
)

// crondPath is where BusyBox installs its crond applet, and where cronie and
// dcron install their daemon when one of them replaces it.
const crondPath = "/usr/sbin/crond"

// crondIsBusybox reports whether the host's crond is BusyBox's applet: a
// symlink to the busybox binary. On Alpine, installing cronie or dcron puts a
// real binary in its place, and that daemon reads its own files.
func crondIsBusybox(conn shared.Connection) bool {
	targets, err := readSymlinkTargets(conn, []string{crondPath})
	if err != nil {
		return false
	}
	target, ok := targets[crondPath]
	return ok && isBusyboxLinkTarget(target)
}

// isBusyboxLinkTarget reports whether a symlink target names the busybox
// binary, as an applet link does ("/bin/busybox", "../../bin/busybox").
func isBusyboxLinkTarget(target string) bool {
	return path.Base(target) == "busybox"
}

// busyboxCrondRefusesFile reports whether BusyBox crond skips the user
// crontab at path because root does not own it (load_crontab in its crond.c
// loads a file only when st_uid is 0). A file that cannot be stat'ed, or
// whose owner the connection cannot tell (-1), is left to the parser.
func busyboxCrondRefusesFile(conn shared.Connection, path string) bool {
	info, err := conn.FileInfo(path)
	if err != nil {
		return false
	}
	return info.Uid > 0
}

// userCrontabNameIsSkipped reports whether the cron daemon ignores the file
// with this name in a user crontab spool directory. BusyBox crond skips every
// name with a dot, which includes its cron.update signal file. On Solaris,
// <user>.au is the audit record crontab(1) writes beside the user's crontab.
func userCrontabNameIsSkipped(name string, flavor cronFlavor) bool {
	if strings.HasPrefix(name, ".") ||
		strings.HasSuffix(name, "~") ||
		strings.HasSuffix(name, ".bak") {
		return true
	}
	switch flavor {
	case cronFlavorBusybox:
		return strings.Contains(name, ".")
	case cronFlavorSolaris:
		return strings.HasSuffix(name, ".au")
	default:
		return false
	}
}

func cronFlavorOf(asset *inventory.Asset) cronFlavor {
	if asset == nil || asset.Platform == nil {
		return cronFlavorDefault
	}
	switch {
	case asset.Platform.Name == "solaris":
		return cronFlavorSolaris
	case asset.Platform.IsFamily("debian"):
		return cronFlavorDebian
	case asset.Platform.IsFamily("redhat"), asset.Platform.IsFamily("suse"),
		// Amazon Linux is not in the redhat family, but its cron is cronie
		asset.Platform.Name == "amazonlinux":
		return cronFlavorCronie
	default:
		return cronFlavorDefault
	}
}

// reDebianCronDName is the run-parts naming Debian's cron requires of a
// cron.d file; any other name (with a dot, a tilde, ...) is ignored.
var reDebianCronDName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// cronDFileIsSkipped reports whether the cron daemon ignores the cron.d file
// with this name.
//
// The rules differ by implementation, and applying the wrong one hides a job
// that runs. cronie (not_a_crontab in its database.c) skips only names that
// start with '.' or '#', end in '~', or end in .rpmsave, .rpmorig or .rpmnew:
// it runs x.bak, x.dpkg-old, x.swp and x.dotted. Debian's cron runs only
// names made of letters, digits, '_' and '-'.
func cronDFileIsSkipped(name string, flavor cronFlavor) bool {
	switch flavor {
	case cronFlavorDebian:
		return !reDebianCronDName.MatchString(name)
	case cronFlavorCronie:
		return strings.HasPrefix(name, ".") ||
			strings.HasPrefix(name, "#") ||
			strings.HasSuffix(name, "~") ||
			strings.HasSuffix(name, ".rpmsave") ||
			strings.HasSuffix(name, ".rpmorig") ||
			strings.HasSuffix(name, ".rpmnew")
	default:
		return strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, "~") ||
			strings.HasSuffix(name, ".bak") ||
			strings.HasSuffix(name, ".dpkg-old") ||
			strings.HasSuffix(name, ".dpkg-new") ||
			strings.HasSuffix(name, ".dpkg-dist") ||
			strings.HasSuffix(name, ".rpmsave") ||
			strings.HasSuffix(name, ".rpmnew")
	}
}

// cronRefusesFile reports whether the cron daemon refuses to load the system
// crontab (/etc/crontab or a cron.d file) at path because of its owner or
// mode. A file that cannot be stat'ed is left to the parser.
func cronRefusesFile(conn shared.Connection, path string, flavor cronFlavor) bool {
	var refuses func(shared.FileInfoDetails) bool
	switch flavor {
	case cronFlavorDebian:
		refuses = debianCronRefuses
	case cronFlavorCronie:
		refuses = cronieRefuses
	default:
		return false
	}
	info, err := conn.FileInfo(path)
	if err != nil {
		return false
	}
	return refuses(info)
}

// cronieRefuses applies cronie's checks on a system crontab (process_crontab
// in its database.c): it logs "BAD FILE MODE" and skips the file unless
// (mode & 07533) == 0400, so the owner must be able to read it and nobody may
// execute it, group and others may not write it, and no setuid, setgid or
// sticky bit is set. A 0755 file is refused as much as a 0664 one. It logs
// "WRONG FILE OWNER" when root does not own it. The file is opened following
// symlinks, so a symlink is judged by its target. An owner of -1 means the
// connection could not tell, and does not count as wrong.
//
// crond -p turns the mode check off; neither SUSE's nor RHEL's cron unit
// passes it.
func cronieRefuses(info shared.FileInfoDetails) bool {
	if info.Mode.UnixMode()&0o7533 != 0o400 {
		return true
	}
	return info.Uid > 0
}

// debianCronRefuses applies Debian cron's checks on a system crontab: it logs
// "INSECURE MODE (group/other writable)" and skips the file when its mode has
// any of the 022 bits, and "WRONG FILE OWNER" when root does not own it. For a
// symlink the checks apply to the file it points to. An owner of -1 means the
// connection could not tell, and does not count as wrong.
func debianCronRefuses(info shared.FileInfoDetails) bool {
	if info.Mode.Perm()&0o022 != 0 {
		return true
	}
	// Uid 0 is root and -1 is unknown; neither is a wrong owner
	return info.Uid > 0
}

// parseCronDir parses all files in a cron directory (like /etc/cron.d)
func (c *mqlCrontab) parseCronDir(conn shared.Connection, afs *afero.Afero, dir string, hasUserField bool, flavor cronFlavor) ([]any, []any, error) {
	files, err := afs.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}

	var allEntries []any
	var allFiles []any

	paths := []string{}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		name := file.Name()
		if cronDFileIsSkipped(name, flavor) {
			continue
		}

		path := filepath.Join(dir, name)
		if cronRefusesFile(conn, path, flavor) {
			continue
		}
		paths = append(paths, path)
	}

	labels := cronSELinuxTypes(conn, flavor, paths)
	for _, path := range paths {
		if t, ok := labels[path]; ok && cronieSELinuxRefuses(t) {
			continue
		}
		entries, fileRes, err := c.parseCrontabFile(afs, path, hasUserField, "", flavor)
		if err != nil {
			if refusal := cronReadRefusal(path, err); refusal != nil {
				return nil, nil, refusal
			}
			continue
		}
		allEntries = append(allEntries, entries...)
		if fileRes != nil {
			allFiles = append(allFiles, fileRes)
		}
	}

	return allEntries, allFiles, nil
}

// cronFileContent returns the part of a crontab the cron daemon reads, and
// false when it ignores the whole file. A file whose last line has no newline
// is ignored by Debian's cron ("Missing newline before EOF, this crontab file
// will be ignored"), while cronie skips only that last line ("missing newline
// before EOF"). Other crons are taken as they read.
func cronFileContent(content string, flavor cronFlavor) (string, bool) {
	if content == "" || strings.HasSuffix(content, "\n") {
		return content, true
	}
	switch flavor {
	case cronFlavorDebian:
		return "", false
	case cronFlavorCronie:
		if i := strings.LastIndexByte(content, '\n'); i >= 0 {
			return content[:i+1], true
		}
		return "", true
	default:
		return content, true
	}
}

// cronieSELinuxEntrypointTypes are the file types RHEL 9's targeted policy
// lets cronie's system_cronjob_t domain enter (`sesearch -A -s
// system_cronjob_t -c file -p entrypoint`). cifs_t and nfs_t depend on the
// cron_system_cronjob_use_shares boolean and are taken as allowed.
var cronieSELinuxEntrypointTypes = map[string]bool{
	"system_cron_spool_t": true,
	"anacron_exec_t":      true,
	"bin_t":               true,
	"shell_exec_t":        true,
	"usr_t":               true,
	"cifs_t":              true,
	"nfs_t":               true,
}

// cronieSELinuxRefuses reports whether cronie, with SELinux enforcing,
// refuses a system crontab of this file type: it logs "Unauthorized SELinux
// context=... file_context=..." and runs nothing from it.
func cronieSELinuxRefuses(fileType string) bool {
	return !cronieSELinuxEntrypointTypes[fileType]
}

// cronSELinuxTypes returns the SELinux type of each system crontab cronie
// would load, when cronie checks it: on a host with SELinux enforcing (in
// permissive mode cronie only logs). The label is the one of the file a
// symlink points to, which is what cronie opens. A path whose label cannot be
// read is left out, and the file is reported as before; nil means no check
// applies.
func cronSELinuxTypes(conn shared.Connection, flavor cronFlavor, paths []string) map[string]string {
	if flavor != cronFlavorCronie || len(paths) == 0 || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil
	}
	enforce, err := afero.ReadFile(conn.FileSystem(), "/sys/fs/selinux/enforce")
	if err != nil || strings.TrimSpace(string(enforce)) != "1" {
		return nil
	}
	args := make([]string, 0, len(paths))
	for _, p := range paths {
		args = append(args, shared.ShellEscape(p))
	}
	cmd, err := conn.RunCommand("stat -L -c '%C\t%n' -- " + strings.Join(args, " "))
	if err != nil || cmd.Stdout == nil {
		return nil
	}
	// stat exits 1 when one path fails and still prints the others
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	return parseCronSELinuxTypes(string(out))
}

// parseCronSELinuxTypes reads `stat -L -c '%C\t%n'` output into the type
// field of each file's context. A file without a context ("?") is left out.
func parseCronSELinuxTypes(out string) map[string]string {
	types := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		context, name, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		parts := strings.Split(strings.TrimSpace(context), ":")
		if len(parts) < 3 || parts[2] == "" {
			continue
		}
		types[name] = parts[2]
	}
	return types
}

// userCrontabFile is one per-user crontab found in a spool directory: the
// user it belongs to (the file name) and the path to read it from.
type userCrontabFile struct {
	user string
	path string
}

// collectUserCrontabFiles walks the given spool directories and returns the
// per-user crontabs they hold, in directory order. Missing directories are a
// normal state (every distro ships only its own layout) and are skipped.
//
// Only regular files are user crontabs. Subdirectories are skipped, which is
// what keeps SUSE's /var/spool/cron/tabs from being reported as a user named
// "tabs" when the RHEL path /var/spool/cron above it is walked.
//
// A spool directory that exists but cannot be listed (RHEL's /var/spool/cron
// is 0700, so any scan that is not root) is an error: skipping it reported the
// host's user crontabs as none.
func collectUserCrontabFiles(afs *afero.Afero, dirs []string, flavor cronFlavor) ([]userCrontabFile, error) {
	var out []userCrontabFile

	for _, dir := range dirs {
		files, err := afs.ReadDir(dir)
		if err != nil {
			// v13 skipped a spool directory it could not list
			if errors.Is(err, os.ErrPermission) && plugin.StructuredErrors() {
				return nil, llx.Forbidden(fmt.Errorf("cannot list user crontabs in %s: %w", dir, err))
			}
			continue
		}

		for _, file := range files {
			if file.IsDir() {
				continue
			}
			name := file.Name()
			if userCrontabNameIsSkipped(name, flavor) {
				continue
			}

			// The filename is the username for user crontabs
			out = append(out, userCrontabFile{
				user: name,
				path: filepath.Join(dir, name),
			})
		}
	}

	return out, nil
}

// mqlCrontabEntryInternal holds what commandFile needs from the crontab
// beyond the entry's own fields.
type mqlCrontabEntryInternal struct {
	// cronPath is the PATH the crontab sets before the entry, empty when it
	// sets none
	cronPath string
}

func (e *mqlCrontabEntry) id() (string, error) {
	file := e.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	if file.Data == nil {
		return "", errors.New("cannot determine crontab entry ID (missing file)")
	}

	path := file.Data.GetPath()
	if path.Error != nil {
		return "", path.Error
	}

	lineNum := e.GetLineNumber()
	if lineNum.Error != nil {
		return "", lineNum.Error
	}

	return fmt.Sprintf("%s:%d", path.Data, lineNum.Data), nil
}

// commandFile returns the executable the entry's command runs. It is null
// when the command does not name a file the way commandFile can follow
// without running a shell (see firstExecutable).
func (e *mqlCrontabEntry) commandFile() (*mqlFile, error) {
	conn, ok := e.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("crontab.entry.commandFile is not supported on this connection")
	}
	fsys := conn.FileSystem()
	if fsys == nil {
		return nil, errors.New("filesystem not available")
	}

	r := execResolver{
		path:   cronSearchPath(e.cronPath),
		lookup: executableLookup(fsys),
	}
	file, err := r.firstExecutable(cronShellCommand(e.Command.Data))
	if err != nil {
		return nil, err
	}
	if file == "" {
		e.CommandFile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(e.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(file),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFile), nil
}

// cronDefaultPath is the PATH Debian's cron and cronie run a command with
// when the crontab sets none.
var cronDefaultPath = []string{"/usr/bin", "/bin"}

// cronSearchPath splits the PATH a crontab sets, or returns the cron default
// when it sets none. An empty element stands for the current directory, as it
// does for the shell.
func cronSearchPath(value string) []string {
	if value == "" {
		return cronDefaultPath
	}
	dirs := strings.Split(value, ":")
	for i, d := range dirs {
		if d == "" {
			dirs[i] = "."
		}
	}
	return dirs
}

// cronShellCommand returns the part of a crontab command that cron hands to
// the shell: an unescaped "%" ends it (the rest is the command's standard
// input), and "\%" stands for a literal "%".
func cronShellCommand(command string) string {
	var b strings.Builder
	for i := 0; i < len(command); i++ {
		c := command[i]
		if c == '\\' && i+1 < len(command) && command[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		if c == '%' {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

// executableLookup reports whether a file the shell would run exists at a
// path: a file that is not a directory and has an execute bit set. A path
// that does not exist is not one; a path the scan may not look at is an
// error, since the file may be there.
func executableLookup(fsys afero.Fs) func(string) (bool, error) {
	return func(p string) (bool, error) {
		info, err := fsys.Stat(p)
		if err != nil {
			if isAbsentPath(err) {
				return false, nil
			}
			return false, classifyFsError(fmt.Errorf("cannot look up %s: %w", p, err))
		}
		return !info.IsDir() && info.Mode().Perm()&0o111 != 0, nil
	}
}

// execResolver finds the file a shell command line runs.
type execResolver struct {
	// path is the PATH a bare command name is looked up in
	path []string
	// lookup reports whether an executable file exists at a path
	lookup func(string) (bool, error)
}

// shellNoFileWords are words that start a command the shell runs itself:
// reserved words and builtins. A command starting with one runs no file of
// its own.
var shellNoFileWords = map[string]bool{
	"!": true, "{": true, "}": true, "[": true, "[[": true, "case": true,
	"do": true, "done": true, "elif": true, "else": true, "esac": true,
	"fi": true, "for": true, "function": true, "if": true, "in": true,
	"select": true, "then": true, "time": true, "until": true, "while": true,

	".": true, ":": true, "alias": true, "builtin": true, "cd": true,
	"command": true, "declare": true, "echo": true, "eval": true, "exec": true,
	"exit": true, "export": true, "false": true, "hash": true, "kill": true,
	"let": true, "local": true, "popd": true, "printf": true, "pushd": true,
	"read": true, "readonly": true, "return": true, "set": true, "shift": true,
	"source": true, "test": true, "trap": true, "true": true, "type": true,
	"typeset": true, "ulimit": true, "umask": true, "unset": true, "wait": true,
}

// shellNames are the shells whose `-c <command>` and `<script>` forms
// firstExecutable follows.
var shellNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "zsh": true,
}

// reShellAssignment matches the name part of a NAME=value word.
var reShellAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// firstExecutable returns the file a shell command line runs first, or ""
// when that cannot be told without running a shell. It is conservative: a
// command that starts with a variable, a command substitution, a subshell, a
// compound command, a builtin other than the guards below, or a relative path
// gives "", never a guess.
//
// It follows:
//   - leading NAME=value assignments, which only set the command's
//     environment (a PATH= assignment changes where the name is looked up);
//   - a `cd <absolute dir> &&` prefix, after which a relative path is taken
//     from that directory;
//   - a `test ...` or `[ ... ]` guard joined with `&&` or `||`, which runs
//     no file, to the command after it;
//   - `sh -c '<command>'` (any shell in shellNames) into the command, and
//     `sh <absolute script>` to the script;
//   - `run-parts [options] <dir>` to the directory whose files run.
//
// An absolute path is returned as written. A bare name is the first
// executable found in the PATH; a name found nowhere is reported in the first
// PATH directory, where the shell would look first.
func (r execResolver) firstExecutable(command string) (string, error) {
	return r.resolve(command, "", r.path, 0)
}

func (r execResolver) resolve(command string, cwd string, searchPath []string, depth int) (string, error) {
	// sh -c 'sh -c ...' nests; nothing real nests deeply
	if depth > 8 {
		return "", nil
	}
	words, op, rest, ok := firstSimpleCommand(command)
	if !ok {
		return "", nil
	}

	// NAME=value words before the command only set its environment
	for len(words) > 0 && reShellAssignment.MatchString(words[0].text) {
		if !words[0].literal {
			return "", nil
		}
		if v, isPath := strings.CutPrefix(words[0].text, "PATH="); isPath {
			searchPath = cronSearchPath(v)
		}
		words = words[1:]
	}
	if len(words) == 0 || !words[0].literal {
		return "", nil
	}

	name := words[0].text
	switch name {
	case "cd":
		// the next command runs in dir only when cd succeeded
		if op == "&&" && len(words) == 2 && words[1].literal && path.IsAbs(words[1].text) {
			return r.resolve(rest, path.Clean(words[1].text), r.path, depth+1)
		}
		return "", nil
	case "test", "[":
		// a guard runs no file; the command after it is the one that does
		if op == "&&" || op == "||" {
			return r.resolve(rest, cwd, r.path, depth+1)
		}
		return "", nil
	}
	if shellNoFileWords[name] {
		return "", nil
	}

	base := path.Base(name)
	switch {
	case base == "run-parts":
		return runPartsDir(words[1:], cwd), nil
	case shellNames[base]:
		return r.shellTarget(words[1:], cwd, depth)
	}
	return r.locate(name, cwd, searchPath)
}

// shellTarget follows the arguments of a shell: `-c <command>` into the
// command, and a script path to the script. Any other form gives "".
func (r execResolver) shellTarget(args []shellWord, cwd string, depth int) (string, error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.literal {
			return "", nil
		}
		if a.text == "--" {
			if i+1 < len(args) {
				return scriptPath(args[i+1], cwd), nil
			}
			return "", nil
		}
		if strings.HasPrefix(a.text, "-") && len(a.text) > 1 {
			flags := a.text[1:]
			// -o and -O take an argument, and +/- long forms are rare in a
			// crontab: not followed
			if strings.ContainsAny(flags, "oO-") {
				return "", nil
			}
			if strings.Contains(flags, "c") {
				if i+1 >= len(args) || !args[i+1].literal {
					return "", nil
				}
				return r.resolve(args[i+1].text, cwd, r.path, depth+1)
			}
			continue
		}
		return scriptPath(a, cwd), nil
	}
	return "", nil
}

// scriptPath returns the script a shell is given, when it is a literal path
// that is absolute or relative to a known directory.
func scriptPath(w shellWord, cwd string) string {
	if !w.literal || w.text == "" {
		return ""
	}
	if path.IsAbs(w.text) {
		return w.text
	}
	if cwd != "" && strings.Contains(w.text, "/") {
		return path.Join(cwd, w.text)
	}
	// a bare name is looked up in the current directory and, by bash, in
	// PATH: not followed
	return ""
}

// runPartsOptionsWithArgument are the run-parts options whose argument is a
// separate word.
var runPartsOptionsWithArgument = map[string]bool{
	"-a": true, "--arg": true, "-u": true, "--umask": true,
	"--regex": true, "--ignore-suffixes": true,
}

// runPartsDir returns the directory a run-parts command runs the files of,
// or "" when it runs none (--test, --list) or the directory is not a literal
// path that can be placed.
func runPartsDir(args []shellWord, cwd string) string {
	var dirs []shellWord
	options := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !options:
			dirs = append(dirs, a)
		case a.text == "--":
			options = false
		case a.text == "--test" || a.text == "--list":
			return ""
		case runPartsOptionsWithArgument[a.text]:
			i++
		case strings.HasPrefix(a.text, "-") && len(a.text) > 1:
		default:
			dirs = append(dirs, a)
		}
	}
	if len(dirs) != 1 {
		return ""
	}
	return scriptPath(dirs[0], cwd)
}

// locate returns the file a command name runs: an absolute path as written, a
// relative path from the known current directory, and a bare name from
// searchPath.
func (r execResolver) locate(name string, cwd string, searchPath []string) (string, error) {
	if path.IsAbs(name) {
		return name, nil
	}
	if strings.Contains(name, "/") {
		if cwd == "" {
			return "", nil
		}
		return path.Join(cwd, name), nil
	}

	first := ""
	for _, dir := range searchPath {
		if !path.IsAbs(dir) {
			// a relative PATH entry depends on the directory cron starts the
			// command in; the file it would find cannot be told
			return "", nil
		}
		candidate := path.Join(dir, name)
		if first == "" {
			first = candidate
		}
		ok, err := r.lookup(candidate)
		if err != nil {
			return "", err
		}
		if ok {
			return candidate, nil
		}
	}
	return first, nil
}

// shellWord is one word of a shell command after quote removal. literal is
// false when the shell would expand it: it holds a variable, a command
// substitution, a glob or a leading tilde outside single quotes.
type shellWord struct {
	text    string
	literal bool
}

// firstSimpleCommand splits off the first simple command of a shell command
// line: its words, the control operator that ends it ("&&", "||", ";", "|",
// "&" or "" at the end), and the rest of the line after the operator.
// Redirections are dropped. ok is false when the line starts with something
// that is not a simple command (a subshell or a redirection before the
// command), or when its quoting is not closed.
func firstSimpleCommand(s string) (words []shellWord, op string, rest string, ok bool) {
	var b strings.Builder
	literal, inWord, dropNext, bracket := true, false, false, false
	flush := func() {
		if inWord {
			text := b.String()
			// "[" alone is the test builtin, "x[ab]" a glob
			if bracket && strings.Contains(text, "]") {
				literal = false
			}
			if !dropNext {
				words = append(words, shellWord{text: text, literal: literal})
			}
			dropNext = false
		}
		b.Reset()
		literal, inWord, bracket = true, false, false
	}

	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case ' ', '\t':
			flush()
			i++
		case '\n', ';':
			flush()
			return words, ";", s[i+1:], true
		case '&', '|':
			flush()
			if i+1 < len(s) && s[i+1] == c {
				return words, string([]byte{c, c}), s[i+2:], true
			}
			return words, string(c), s[i+1:], true
		case '(', ')':
			return nil, "", "", false
		case '<', '>':
			// a file descriptor number before the operator is part of it
			if inWord && literal && isAllDigits(b.String()) {
				b.Reset()
				inWord = false
			}
			flush()
			if len(words) == 0 {
				return nil, "", "", false
			}
			for i < len(s) && (s[i] == '<' || s[i] == '>' || s[i] == '&' || s[i] == '|') {
				i++
			}
			// the next word is the redirection's target
			dropNext = true
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
		case '#':
			if !inWord {
				flush()
				return words, "", "", true
			}
			b.WriteByte(c)
			i++
		case '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return nil, "", "", false
			}
			b.WriteString(s[i+1 : i+1+end])
			inWord = true
			i += end + 2
		case '"':
			i++
			closed := false
			for i < len(s) {
				d := s[i]
				if d == '"' {
					closed = true
					i++
					break
				}
				if d == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
					if s[i+1] != '\n' {
						b.WriteByte(s[i+1])
					}
					i += 2
					continue
				}
				if d == '$' || d == '`' {
					literal = false
				}
				b.WriteByte(d)
				i++
			}
			if !closed {
				return nil, "", "", false
			}
			inWord = true
		case '\\':
			if i+1 < len(s) {
				if s[i+1] != '\n' {
					b.WriteByte(s[i+1])
					inWord = true
				}
				i += 2
			} else {
				i++
			}
		case '$', '`', '*', '?':
			literal = false
			b.WriteByte(c)
			inWord = true
			i++
		case '[':
			bracket = true
			b.WriteByte(c)
			inWord = true
			i++
		case '~':
			if !inWord {
				literal = false
			}
			b.WriteByte(c)
			inWord = true
			i++
		default:
			b.WriteByte(c)
			inWord = true
			i++
		}
	}
	flush()
	return words, "", "", true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
