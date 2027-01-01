// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type ConnectionType string

func (ct ConnectionType) String() string {
	return string(ct)
}

// Note: We generally prefer to have the types close with their connections,
// however the detectors would then have to pull in every connection as a
// dependency with all their code, just to check if the type is e.g. local
// or ssh. Keeping them in shared is more annoying (coding-wise), but
// keeps the dependency-graph very small.
const (
	Type_Local             ConnectionType = "local"
	Type_SSH               ConnectionType = "ssh"
	Type_Tar               ConnectionType = "tar"
	Type_FileSystem        ConnectionType = "filesystem"
	Type_Winrm             ConnectionType = "winrm"
	Type_Vagrant           ConnectionType = "vagrant"
	Type_DockerContainer   ConnectionType = "docker-container"
	Type_DockerImage       ConnectionType = "docker-image"
	Type_DockerFile        ConnectionType = "docker-file"
	Type_DockerRegistry    ConnectionType = "docker-registry"
	Type_DockerSnapshot    ConnectionType = "docker-snapshot"
	Type_ContainerRegistry ConnectionType = "container-registry"
	Type_RegistryImage     ConnectionType = "registry-image"
	Type_Device            ConnectionType = "device"

	ContainerProxyOption string = "container-proxy"
	// ImagePlatformOption selects the platform of a multi-platform image:
	// os/arch[/variant], or "all" for one asset per platform.
	ImagePlatformOption string = "platform"
	// ImageTargetOption marks a registry connection whose host is one image
	// reference rather than a registry or repository. It is set when
	// --platform all turns an image scan into a discovery of its platforms.
	ImageTargetOption string = "image-target"
)

type OSFamily string

const (
	OSFamily_Darwin  OSFamily = "darwin"
	OSFamily_Unix    OSFamily = "unix"
	OSFamily_Windows OSFamily = "windows"
	OSFamily_None    OSFamily = "none"
)

type Connection interface {
	plugin.Connection
	RunCommand(command string) (*Command, error)
	FileInfo(path string) (FileInfoDetails, error)
	FileSystem() afero.Fs
	Name() string
	Type() ConnectionType
	Asset() *inventory.Asset
	UpdateAsset(asset *inventory.Asset)
	Capabilities() Capabilities
}

type ConnectionWithOSFamily interface {
	OSFamily() OSFamily
}

// ConnectionWithMountPath is implemented by connections that read a directory
// tree mounted on the scanning host. The path is what such a target can be
// named by when it carries no identity of its own.
type ConnectionWithMountPath interface {
	MountPath() string
}

// CommandStream is a command running on the target whose standard input and
// output the caller reads and writes while it runs. Close ends the command.
type CommandStream interface {
	io.ReadWriteCloser
	// Stderr is what the command has written to standard error so far.
	Stderr() string
}

// ConnectionWithCommandStream is implemented by connections that can start a
// command on the target and talk to it over its standard input and output
// while it runs, such as SSH. The connection's privilege elevation applies to
// the command, as it does for RunCommand. The context bounds starting the
// command, not the stream's lifetime.
type ConnectionWithCommandStream interface {
	StreamCommand(ctx context.Context, command string) (CommandStream, error)
}

type SimpleConnection interface {
	plugin.Connection
	Name() string
	Type() ConnectionType
	Asset() *inventory.Asset
}

type Command struct {
	Command    string
	Stats      PerfStats
	Stdout     io.ReadWriter
	Stderr     io.ReadWriter
	ExitStatus int
}

type Capabilities byte

const (
	Capability_None       Capabilities = 0
	Capability_RunCommand Capabilities = 1 << iota
	Capability_File
	Capability_FindFile
	Capability_FileSearch
)

func (c Capabilities) Has(other Capabilities) bool {
	return c&other == other
}

func (c Capabilities) String() []string {
	res := []string{}
	if c.Has(Capability_RunCommand) {
		res = append(res, "run-command")
	}
	if c.Has(Capability_File) {
		res = append(res, "file")
	}
	if c.Has(Capability_FindFile) {
		res = append(res, "find-file")
	}
	return res
}

type FileSearch interface {
	Find(from string, r *regexp.Regexp, typ string, perm *uint32, depth *int) ([]string, error)
}

// FindTypes maps the file types files.find accepts to find's one-letter
// -type. The one-letter types themselves are accepted, and so are symlink,
// regular and dir, which the Windows search already took.
var FindTypes = map[string]string{
	"file":      "f",
	"regular":   "f",
	"directory": "d",
	"dir":       "d",
	"link":      "l",
	"symlink":   "l",
	"character": "c",
	"block":     "b",
	"socket":    "s",
	"fifo":      "p",
	"f":         "f",
	"d":         "d",
	"l":         "l",
	"c":         "c",
	"b":         "b",
	"s":         "s",
	"p":         "p",
}

// FindTypeBrokenLink is the files.find type of a symlink whose target does not
// exist. find has no letter for it, so each search tests for it itself.
const FindTypeBrokenLink = "brokenLink"

// ParseFindType returns find's one-letter type for a files.find type, "" for an
// empty one and FindTypeBrokenLink for that type.
//
// An unknown type is an error. The search used to ignore it, so a typo matched
// every file on one connection and none on another.
func ParseFindType(typ string) (string, error) {
	typ = strings.TrimSpace(typ)
	if typ == "" {
		return "", nil
	}
	if typ == FindTypeBrokenLink {
		return typ, nil
	}
	if t, ok := FindTypes[typ]; ok {
		return t, nil
	}
	return "", fmt.Errorf("unknown file type %q, use one of file, directory, link, brokenLink, character, block, socket or fifo", typ)
}

type PerfStats struct {
	Start    time.Time     `json:"start"`
	Duration time.Duration `json:"duration"`
}

type FileInfo struct {
	FName    string
	FSize    int64
	FIsDir   bool
	FModTime time.Time
	FMode    os.FileMode
	Uid      int64
	Gid      int64
	// Dev is the ID of the device holding the file, as stat reports it.
	// HasDev is false when the target did not report one.
	Dev    uint64
	HasDev bool
	// FAccessTime is the time of the last access, as stat reports it. It is
	// the zero time when the target did not report one.
	FAccessTime time.Time
}

// AccessTime returns the time of the last access to the file, and false when
// the target did not report one.
func (f *FileInfo) AccessTime() (time.Time, bool) {
	return f.FAccessTime, !f.FAccessTime.IsZero()
}

// DeviceID returns the ID of the device holding the file, which a file
// search compares to stay on one filesystem.
func (f *FileInfo) DeviceID() (uint64, bool) {
	return f.Dev, f.HasDev
}

func (f *FileInfo) Name() string {
	return f.FName
}

func (f *FileInfo) Size() int64 {
	return f.FSize
}

func (f *FileInfo) Mode() os.FileMode {
	return f.FMode
}

func (f *FileInfo) ModTime() time.Time {
	return f.FModTime
}

func (f *FileInfo) IsDir() bool {
	return f.FIsDir
}

func (f *FileInfo) Sys() any {
	return f
}

type FileInfoDetails struct {
	Size int64
	Mode FileModeDetails
	Uid  int64
	Gid  int64
	Path string
}

type FileModeDetails struct {
	os.FileMode
}

func (mode FileModeDetails) UserReadable() bool {
	return uint32(mode.FileMode)&0o0400 != 0
}

func (mode FileModeDetails) UserWriteable() bool {
	return uint32(mode.FileMode)&0o0200 != 0
}

func (mode FileModeDetails) UserExecutable() bool {
	return uint32(mode.FileMode)&0o0100 != 0
}

func (mode FileModeDetails) GroupReadable() bool {
	return uint32(mode.FileMode)&0o0040 != 0
}

func (mode FileModeDetails) GroupWriteable() bool {
	return uint32(mode.FileMode)&0o0020 != 0
}

func (mode FileModeDetails) GroupExecutable() bool {
	return uint32(mode.FileMode)&0o0010 != 0
}

func (mode FileModeDetails) OtherReadable() bool {
	return uint32(mode.FileMode)&0o0004 != 0
}

func (mode FileModeDetails) OtherWriteable() bool {
	return uint32(mode.FileMode)&0o0002 != 0
}

func (mode FileModeDetails) OtherExecutable() bool {
	return uint32(mode.FileMode)&0o0001 != 0
}

func (mode FileModeDetails) Suid() bool {
	return mode.FileMode&fs.ModeSetuid != 0
}

func (mode FileModeDetails) Sgid() bool {
	return mode.FileMode&fs.ModeSetgid != 0
}

func (mode FileModeDetails) Sticky() bool {
	return mode.FileMode&fs.ModeSticky != 0
}

func (mode FileModeDetails) UnixMode() uint32 {
	m := mode.FileMode & 0o777

	if (mode.FileMode & fs.ModeSetuid) != 0 {
		m |= 0o4000
	}

	if (mode.FileMode & fs.ModeSetgid) != 0 {
		m |= 0o2000
	}

	if (mode.FileMode & fs.ModeSticky) != 0 {
		m |= 0o1000
	}

	return uint32(m)
}

func ParseSudo(flags map[string]*llx.Primitive) *inventory.Sudo {
	sudo := flags["sudo"]
	if sudo == nil {
		return nil
	}

	active := sudo.RawData().Value.(bool)
	if !active {
		return nil
	}

	// The executable is left empty so the connection picks sudo or doas
	// from what the target has installed. An executable set in an
	// inventory file is kept as configured.
	return &inventory.Sudo{
		Active: true,
	}
}

// Privilege elevation executables that can be detected on a target. Both
// accept every argument BuildSudoCommand emits: an optional `-u <user>`
// followed by the command and its arguments.
const (
	ElevationSudo = "sudo"
	ElevationDoas = "doas"
)

const elevationProbeMarker = "mql-elevation-probe-done"

// ElevationProbeCommand lists the elevation executables installed on a
// POSIX target. It runs unelevated. The trailing marker shows that a POSIX
// shell ran the probe, which separates "neither executable is installed"
// from "the probe could not run", for example on a target without sh.
const ElevationProbeCommand = "sh -c 'command -v " + ElevationSudo + "; command -v " + ElevationDoas + "; echo " + elevationProbeMarker + "' < /dev/null"

// ParseElevationProbe reads the output of ElevationProbeCommand. It returns
// the executable to elevate with, preferring sudo when both are installed,
// and whether the probe ran to completion. An empty executable with
// probed == true means the target has neither sudo nor doas.
func ParseElevationProbe(stdout string) (executable string, probed bool) {
	var hasSudo, hasDoas bool
	for line := range strings.SplitSeq(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == elevationProbeMarker {
			probed = true
			continue
		}
		switch path.Base(line) {
		case ElevationSudo:
			hasSudo = true
		case ElevationDoas:
			hasDoas = true
		}
	}
	switch {
	case hasSudo:
		return ElevationSudo, probed
	case hasDoas:
		return ElevationDoas, probed
	default:
		return "", probed
	}
}

// ResolveElevation picks the executable used to elevate commands. An
// executable configured in the inventory is kept as is. Otherwise the target
// is probed for sudo, then doas. When the probe shows that neither is
// installed, it returns an error: every command and file read would be
// prefixed with a missing executable, so no query could return correct data.
// When the probe cannot run at all, sudo is used as before.
//
// run must execute the command without elevation.
func ResolveElevation(sudo *inventory.Sudo, run func(string) (*Command, error)) error {
	if sudo.Executable != "" {
		return nil
	}

	var stdout []byte
	out, err := run(ElevationProbeCommand)
	if err == nil && out != nil {
		stdout, _ = io.ReadAll(out.Stdout)
	}

	executable, probed := ParseElevationProbe(string(stdout))
	switch {
	case executable != "":
		sudo.Executable = executable
	case probed:
		return errors.New("cannot elevate privileges: neither sudo nor doas is installed on the target")
	default:
		log.Debug().Msg("could not probe the target for sudo or doas, using sudo")
		sudo.Executable = ElevationSudo
	}
	return nil
}

var envAssignmentRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

var shellEscapeRegex = regexp.MustCompile(`[^\w@%+=:,./-]`)

func ShellEscape(s string) string {
	if len(s) == 0 {
		return "''"
	}
	if shellEscapeRegex.MatchString(s) {
		return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
	}

	return s
}

// shellReservedWords are the words a shell treats as syntax when they open a
// command line. sudo would look for a program with that name.
var shellReservedWords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "fi": true,
	"for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "function": true, "select": true,
	"time": true, "{": true, "}": true, "!": true, "[[": true,
}

// needsShellForSudo reports whether cmd is a shell command line rather than a
// plain argv. sudo takes a command and its arguments, not a command line: for
// `a && b`, `a | b`, `a > f` or `if ...` the invoking shell acts on the
// operators first and only `a` runs elevated. Plain argvs return false and keep
// the bare `sudo <cmd>` form, so the command lines that recordings are keyed
// on do not change.
func needsShellForSudo(cmd string) bool {
	// Leading blanks are the shell's, not part of the first word. A leading
	// newline is a command separator and must reach the scan below.
	cmd = strings.TrimLeft(cmd, " \t")

	var single, double bool
	firstWordEnd := -1

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if single {
			if c == '\'' {
				single = false
			}
			continue
		}
		if double {
			switch c {
			case '\\':
				i++
			case '"':
				double = false
			case '`':
				// command substitution still runs inside double quotes
				return true
			case '$':
				if i+1 < len(cmd) && cmd[i+1] == '(' {
					return true
				}
			}
			continue
		}

		switch c {
		case '\'':
			single = true
		case '"':
			double = true
		case '\\':
			i++
		case ' ', '\t':
			if firstWordEnd < 0 {
				firstWordEnd = i
			}
		case '|', '&', ';', '<', '>', '(', ')', '\n', '`':
			// a control operator, redirection, subshell or substitution
			return true
		}
	}

	if single || double {
		// unbalanced quoting is not an argv; let the shell report it
		return true
	}

	first := cmd
	if firstWordEnd >= 0 {
		first = cmd[:firstWordEnd]
	}
	return shellReservedWords[first]
}

func BuildSudoCommand(sudo *inventory.Sudo, cmd string) string {
	var sb strings.Builder

	if sudo == nil || !sudo.Active {
		return cmd
	}

	executable := sudo.Executable
	if executable == "" {
		executable = ElevationSudo
	}
	sb.WriteString(executable)

	if len(sudo.User) > 0 {
		sb.WriteString(" -u " + sudo.User)
	}

	if len(sudo.Shell) > 0 {
		// The shell parses leading VAR=value words itself, so doas needs no env here.
		sb.WriteString(" " + sudo.Shell + " -c " + cmd)
	} else if needsShellForSudo(cmd) {
		// sudo elevates only the first command of a shell command line, so
		// hand the whole line to a shell that runs under sudo. The shell
		// applies leading VAR=value words itself, so doas needs no env here.
		sb.WriteString(" sh -c " + ShellEscape(cmd))
	} else {
		sb.WriteString(" ")
		// sudo treats leading VAR=value words as environment assignments;
		// doas would try to execute the first one as the command.
		if executable == ElevationDoas && envAssignmentRegex.MatchString(cmd) {
			sb.WriteString("env ")
		}
		sb.WriteString(cmd)
	}

	return sb.String()
}

type Wrapper interface {
	Build(cmd string) string
}
