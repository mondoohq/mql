// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package faillock reads the settings of pam_faillock the way the module does
// (Linux-PAM modules/pam_faillock): the built-in defaults, then one
// configuration file, then the arguments of the PAM line.
package faillock

import (
	"bufio"
	"io"
	"maps"
	"math"
	"strings"
)

const (
	// DefaultFile is the configuration pam_faillock reads unless its PAM line
	// names another one with conf=.
	DefaultFile = "/etc/security/faillock.conf"
	// VendorFile is read in place of DefaultFile when DefaultFile does not
	// exist, on distributions that build Linux-PAM with a vendor directory of
	// /usr/etc (openSUSE, SUSE Linux Micro).
	VendorFile = "/usr/etc/security/faillock.conf"
	// DefaultDir is the directory of the per-user tally files when dir is not
	// set (FAILLOCK_DEFAULT_TALLYDIR), as documented. Builds with a run state
	// directory of /run use /run/faillock.
	DefaultDir = "/var/run/faillock"

	// Defaults of args_parse.
	DefaultDeny         = 3
	DefaultFailInterval = 900
	DefaultUnlockTime   = 600

	// maxTimeInterval is the largest fail_interval, unlock_time and
	// root_unlock_time pam_faillock accepts (MAX_TIME_INTERVAL, 7 days).
	maxTimeInterval = 604800
)

// Settings are the options pam_faillock applies (struct options).
type Settings struct {
	// Params are the options as written, by name, the last accepted
	// assignment winning. A flag such as even_deny_root has the value written
	// after it, usually empty.
	Params map[string]string

	Deny           int64
	FailInterval   int64
	UnlockTime     int64
	Dir            string
	AdminGroup     string
	EvenDenyRoot   bool
	Audit          bool
	Silent         bool
	NoLogInfo      bool
	LocalUsersOnly bool
	NoDelay        bool

	rootUnlockTime    int64
	rootUnlockTimeSet bool
}

// New returns pam_faillock's built-in settings. dir is the tally directory
// compiled into the module, DefaultDir when empty.
func New(dir string) *Settings {
	if dir == "" {
		dir = DefaultDir
	}
	return &Settings{
		Params:       map[string]string{},
		Deny:         DefaultDeny,
		FailInterval: DefaultFailInterval,
		UnlockTime:   DefaultUnlockTime,
		Dir:          dir,
	}
}

// Clone copies the settings, so the arguments of a PAM line can be applied on
// top of the configuration file.
func (s *Settings) Clone() *Settings {
	res := *s
	res.Params = maps.Clone(s.Params)
	return &res
}

// RootUnlockTime is the unlock time for root and the admin group: the one set,
// or the unlock time.
func (s *Settings) RootUnlockTime() int64 {
	if s.rootUnlockTimeSet {
		return s.rootUnlockTime
	}
	return s.UnlockTime
}

// Apply reads one configuration file into s, as read_config_file does: a #
// starts a comment anywhere on a line, the name ends at whitespace or =, and
// whitespace and one = before the value are skipped. An unknown option or a
// malformed value is ignored, and reading goes on.
func (s *Settings) Apply(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimFunc(line, isSpace)
		if line == "" {
			continue
		}
		name, value := splitLine(line)
		s.set(name, value)
	}
	return scanner.Err()
}

// ApplyArgument applies one argument of a pam_faillock line, such as deny=5 or
// even_deny_root. The configuration file argument (conf=) and the mode
// arguments (preauth, authfail, authsucc) are not settings and are skipped.
func (s *Settings) ApplyArgument(arg string) {
	if strings.HasPrefix(arg, "conf=") {
		return
	}
	switch arg {
	case "preauth", "authfail", "authsucc":
		return
	}
	name, value, _ := strings.Cut(arg, "=")
	s.set(name, value)
}

// ConfFile returns the configuration file the arguments of a pam_faillock
// line name with conf=, the last one winning, and false when none does.
func ConfFile(args []string) (string, bool) {
	file, ok := "", false
	for _, a := range args {
		if v, found := strings.CutPrefix(a, "conf="); found {
			file, ok = v, true
		}
	}
	return file, ok
}

// splitLine separates a name from its value as read_config_file does.
func splitLine(line string) (string, string) {
	end := strings.IndexFunc(line, func(r rune) bool { return r == '=' || isSpace(r) })
	if end < 0 {
		return line, ""
	}
	name := line[:end]
	eq := line[end] == '='
	rest := line[end+1:]
	for rest != "" {
		c := rune(rest[0])
		if c == '=' && !eq {
			eq = true
		} else if !isSpace(c) {
			break
		}
		rest = rest[1:]
	}
	return name, rest
}

func isSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}

// set applies one option as set_conf_opt does. Names are case-sensitive.
func (s *Settings) set(name, value string) {
	switch name {
	case "dir":
		if !strings.HasPrefix(value, "/") {
			return
		}
		s.Dir = value
	case "deny":
		v, ok := scanUnsigned(value)
		if !ok {
			return
		}
		s.Deny = int64(uint16(v))
	case "fail_interval":
		v, ok := scanTime(value, false)
		if !ok {
			return
		}
		s.FailInterval = v
	case "unlock_time":
		v, ok := scanTime(value, true)
		if !ok {
			return
		}
		s.UnlockTime = v
	case "root_unlock_time":
		v, ok := scanTime(value, true)
		if !ok {
			return
		}
		s.rootUnlockTime = v
		s.rootUnlockTimeSet = true
	case "admin_group":
		s.AdminGroup = value
	case "even_deny_root":
		s.EvenDenyRoot = true
	case "audit":
		s.Audit = true
	case "silent":
		s.Silent = true
	case "no_log_info":
		s.NoLogInfo = true
	case "local_users_only":
		s.LocalUsersOnly = true
	case "nodelay":
		s.NoDelay = true
	default:
		return
	}
	s.Params[name] = value
}

// scanTime reads a time in seconds as sscanf("%u") does, rejecting values
// above 7 days. With never, "never" is 0.
func scanTime(value string, never bool) (int64, bool) {
	if never && value == "never" {
		return 0, true
	}
	v, ok := scanUnsigned(value)
	if !ok {
		return 0, false
	}
	v32 := uint32(v)
	if v32 > maxTimeInterval {
		return 0, false
	}
	return int64(v32), true
}

// scanUnsigned reads a decimal number the way glibc's sscanf %u and %hu do:
// leading whitespace and a sign are accepted, the number ends at the first
// non-digit, an overflow saturates, and a negative number wraps around. The
// caller truncates to the width of the conversion.
func scanUnsigned(value string) (uint64, bool) {
	value = strings.TrimLeftFunc(value, isSpace)
	neg := false
	if value != "" && (value[0] == '+' || value[0] == '-') {
		neg = value[0] == '-'
		value = value[1:]
	}
	var v uint64
	digits := 0
	for ; digits < len(value); digits++ {
		c := value[digits]
		if c < '0' || c > '9' {
			break
		}
		d := uint64(c - '0')
		if v > (math.MaxUint64-d)/10 {
			// strtoul saturates at ULONG_MAX, whatever the sign
			return math.MaxUint64, true
		}
		v = v*10 + d
	}
	if digits == 0 {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

// Build holds the paths compiled into a pam_faillock module.
type Build struct {
	// Dir is the default directory of the tally files, such as
	// /var/run/faillock or /run/faillock.
	Dir string
	// VendorFile is the configuration file read when DefaultFile does not
	// exist, empty when the module was built without a vendor directory.
	VendorFile string
}

// ReadBuild finds the paths compiled into a pam_faillock module binary: the
// tally directory (FAILLOCK_DEFAULT_TALLYDIR) and the vendor configuration
// file (VENDOR_FAILLOCK_DEFAULT_CONF). It reads the binary's strings rather
// than running anything, so it works on an image or a mounted file system.
func ReadBuild(binary []byte) Build {
	var b Build
	for _, str := range cStrings(binary) {
		switch {
		case b.Dir == "" && strings.HasPrefix(str, "/") && strings.HasSuffix(str, "/faillock") &&
			(strings.HasPrefix(str, "/run/") || strings.Contains(str, "/run/")):
			b.Dir = str
		case b.VendorFile == "" && strings.HasPrefix(str, "/") && strings.HasSuffix(str, "/security/faillock.conf") &&
			str != DefaultFile:
			b.VendorFile = str
		}
	}
	return b
}

// cStrings lists the NUL-terminated runs of printable characters of at least
// 4 bytes in data.
func cStrings(data []byte) []string {
	var res []string
	start := -1
	for i, c := range data {
		printable := c >= 0x20 && c < 0x7f
		switch {
		case printable && start < 0:
			start = i
		case !printable && start >= 0:
			if c == 0 && i-start >= 4 {
				res = append(res, string(data[start:i]))
			}
			start = -1
		}
	}
	return res
}
