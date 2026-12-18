// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package date

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kballard/go-shellquote"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// unixDateCmd gets the current UTC time. Used when RunCommand is available.
const unixDateCmd = `date -u +%Y-%m-%dT%H:%M:%SZ`

// unixOffsetCmd gets the current offset from UTC, DST included.
const unixOffsetCmd = `date +%z`

type Unix struct {
	conn shared.Connection
}

func (u *Unix) Name() string {
	return "Unix Date"
}

func (u *Unix) Get() (*Result, error) {
	canRunCmd := u.conn.Capabilities().Has(shared.Capability_RunCommand)

	// Get UTC time only if we can actually ask the remote system.
	// For static targets (EBS snapshots, Docker images) there is no
	// meaningful current time, so we leave it nil.
	var utcTime *time.Time
	var offset *int64
	if canRunCmd {
		cmd, err := u.conn.RunCommand(unixDateCmd)
		if err != nil {
			return nil, fmt.Errorf("failed to get system date: %w", err)
		}
		t, err := parseUTCTime(cmd.Stdout)
		if err != nil {
			return nil, err
		}
		utcTime = &t
		offset = u.utcOffsetFromCmd()
	}

	// Get timezone: try filesystem first (works on EBS snapshots, Docker images),
	// fall back to command if filesystem detection fails
	fs := u.conn.FileSystem()
	if canRunCmd {
		fs = withCommandReadlink(fs, u.conn)
	}
	tz, err := timezoneFromFS(fs)
	if err != nil && canRunCmd {
		tz, err = timezoneFromCmd(u.conn)
	}
	if err != nil {
		// No zone name could be detected. The offset is only reported when
		// the system itself said what it is.
		t, _ := localize(utcTime, "", offset)
		return &Result{
			Time:      t,
			Timezone:  fallbackTimezone(offset),
			UTCOffset: offset,
		}, nil
	}

	t, offset := localize(utcTime, tz, offset)
	return &Result{
		Time:      t,
		Timezone:  tz,
		UTCOffset: offset,
	}, nil
}

// commandRunner runs a command on the scanned system.
type commandRunner interface {
	RunCommand(command string) (*shared.Command, error)
}

// commandLinkFs reads links by running readlink on the scanned system, for a
// filesystem that cannot read them itself: SSH's sftp, scp and sudo cat
// filesystems.
type commandLinkFs struct {
	afero.Fs
	runner commandRunner
}

func (c commandLinkFs) ReadlinkIfPossible(name string) (string, error) {
	cmd, err := c.runner.RunCommand(shellquote.Join("readlink", name))
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	if cmd.ExitStatus != 0 {
		return "", &os.PathError{Op: "readlink", Path: name, Err: os.ErrInvalid}
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

// withCommandReadlink returns fs as it is when it reads links, and otherwise
// fs with links read by readlink on the scanned system. Without it, an SSH
// scan cannot read the /etc/localtime link and names the zone from the file's
// content, which two zone names can share: Etc/UTC reads as UTC.
func withCommandReadlink(fs afero.Fs, runner commandRunner) afero.Fs {
	if fs == nil || runner == nil {
		return fs
	}
	if _, ok := fs.(afero.LinkReader); ok {
		return fs
	}
	return commandLinkFs{Fs: fs, runner: runner}
}

// fallbackTimezone is the zone name reported when none could be detected:
// "UTC" unless the system reported a different offset, in which case the
// zone is unknown and left empty.
func fallbackTimezone(offset *int64) string {
	if offset != nil && *offset != 0 {
		return ""
	}
	return "UTC"
}

// utcOffsetFromCmd asks the system for its current offset from UTC. Nil when
// date does not support %z or prints something else.
func (u *Unix) utcOffsetFromCmd() *int64 {
	cmd, err := u.conn.RunCommand(unixOffsetCmd)
	if err != nil || cmd.ExitStatus != 0 {
		return nil
	}
	content, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	off, ok := parseUTCOffset(string(content))
	if !ok {
		return nil
	}
	return &off
}

const (
	minUTCOffsetMinutes = -12 * 60
	maxUTCOffsetMinutes = 14 * 60
)

// parseUTCOffset reads a numeric zone offset as `date +%z` prints it
// ("+0200", "-0330", also "+05:30") into seconds east of UTC.
func parseUTCOffset(s string) (int64, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), ":", "")
	if len(s) != 5 || (s[0] != '+' && s[0] != '-') {
		return 0, false
	}
	for _, c := range s[1:] {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	hours, _ := strconv.Atoi(s[1:3])
	minutes, _ := strconv.Atoi(s[3:5])
	if minutes >= 60 {
		return 0, false
	}
	total := hours*60 + minutes
	if s[0] == '-' {
		total = -total
	}
	// Zone offsets in use range from -12:00 (Etc/GMT+12) to +14:00
	// (Pacific/Kiritimati).
	if total < minUTCOffsetMinutes || total > maxUTCOffsetMinutes {
		return 0, false
	}
	return int64(total) * 60, true
}

// localize returns t in the zone tz and the offset from UTC in effect at t
// (or now, when there is no t). An offset the system already reported is
// kept. When tz is empty or not in the local zone database, t is shown at the
// reported offset, and no offset is made up.
func localize(t *time.Time, tz string, offset *int64) (*time.Time, *int64) {
	var loc *time.Location
	if tz != "" {
		loc, _ = time.LoadLocation(tz)
	}
	if loc == nil {
		if t != nil && offset != nil {
			name := tz
			if name == "" {
				name = formatUTCOffset(*offset)
			}
			lt := t.In(time.FixedZone(name, int(*offset)))
			t = &lt
		}
		return t, offset
	}

	if offset == nil {
		at := time.Now()
		if t != nil {
			at = *t
		}
		_, off := at.In(loc).Zone()
		o := int64(off)
		offset = &o
	}
	if t != nil {
		lt := t.In(loc)
		t = &lt
	}
	return t, offset
}

func formatUTCOffset(off int64) string {
	sign := '+'
	if off < 0 {
		sign = '-'
		off = -off
	}
	return fmt.Sprintf("%c%02d%02d", sign, off/3600, off%3600/60)
}

// timezoneFromFS detects the IANA timezone by reading filesystem artifacts.
// It tries these approaches in order:
//  1. readlink /etc/localtime → extract IANA name from symlink target
//  2. Read /etc/timezone (Debian/Ubuntu)
//  3. Parse TZ= from /etc/TIMEZONE (Solaris) or /etc/environment (AIX)
//  4. Match /etc/localtime contents against the system zoneinfo database
func timezoneFromFS(fs afero.Fs) (string, error) {
	// 1. Try readlink on /etc/localtime
	if lr, ok := fs.(afero.LinkReader); ok {
		if target, err := lr.ReadlinkIfPossible("/etc/localtime"); err == nil {
			if tz := extractTZFromPath(target); tz != "" {
				return tz, nil
			}
		}
	}

	// 2. Try /etc/timezone (Debian/Ubuntu). libc reads /etc/localtime, not
	// /etc/timezone, so when /etc/localtime is a TZif file (a copy rather
	// than a symlink) the name is accepted only if that zone's file is
	// byte-identical to it. A stale name falls through to step 4.
	if tz := readEtcTimezone(fs); tz != "" {
		localtime, err := afero.ReadFile(fs, "/etc/localtime")
		if err != nil || !isTZif(localtime) {
			return tz, nil
		}
		if zoneFileMatches(fs, tz, localtime) != zoneMismatch {
			return tz, nil
		}
	}

	// 3. Try TZ=<value> in /etc/TIMEZONE (Solaris) and /etc/environment
	// (AIX, which has neither /etc/localtime nor /etc/TIMEZONE; init reads
	// the file into every login's environment).
	for _, path := range []string{"/etc/TIMEZONE", "/etc/environment"} {
		if tz := readTZAssignment(fs, path); tz != "" {
			return tz, nil
		}
	}

	// 4. Try matching /etc/localtime binary content against zoneinfo database
	if tz, err := matchLocaltimeToZoneinfo(fs); err == nil {
		return tz, nil
	}

	return "", fmt.Errorf("could not detect timezone from filesystem")
}

// readTZAssignment returns the value of the TZ=<value> line in path, or ""
// when the file is missing or sets no TZ.
func readTZAssignment(fs afero.Fs, path string) string {
	f, err := fs.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if tz, ok := strings.CutPrefix(line, "TZ="); ok {
			if tz = strings.Trim(tz, `"'`); tz != "" {
				return tz
			}
		}
	}
	return ""
}

// readEtcTimezone returns the zone name in /etc/timezone, or "" when the file
// is missing, unreadable or empty.
func readEtcTimezone(fs afero.Fs) string {
	content, err := afero.ReadFile(fs, "/etc/timezone")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(content))
}

func isTZif(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == "TZif"
}

type zoneFileMatch int

const (
	// zoneUnknown: no zone file for the name could be read, so nothing
	// proves or disproves it.
	zoneUnknown zoneFileMatch = iota
	zoneMatch
	// zoneMismatch: the zone file differs from /etc/localtime, or the name
	// is not a path inside the zoneinfo tree.
	zoneMismatch
)

// zoneFileMatches compares the zoneinfo file for the IANA name tz with the
// contents of /etc/localtime.
func zoneFileMatches(fs afero.Fs, tz string, localtime []byte) zoneFileMatch {
	if path.IsAbs(tz) || path.Clean(tz) != tz || tz == ".." || strings.HasPrefix(tz, "../") {
		return zoneMismatch
	}
	result := zoneUnknown
	for _, base := range []string{"/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"} {
		candidate, err := afero.ReadFile(fs, base+"/"+tz)
		if err != nil {
			continue
		}
		if bytes.Equal(candidate, localtime) {
			return zoneMatch
		}
		result = zoneMismatch
	}
	return result
}

// extractTZFromPath extracts the IANA timezone name from a symlink target path.
// e.g., "/usr/share/zoneinfo/America/New_York" → "America/New_York"
func extractTZFromPath(path string) string {
	const marker = "zoneinfo/"
	if _, tz, ok := strings.CutLast(path, marker); ok {
		if tz == "" || tz == "localtime" {
			return ""
		}
		// Strip posix/ and right/ prefixes — these are alternate
		// representations of the same zones, not valid IANA names.
		tz = strings.TrimPrefix(tz, "posix/")
		tz = strings.TrimPrefix(tz, "right/")
		if tz == "" {
			return ""
		}
		return tz
	}
	return ""
}

// matchLocaltimeToZoneinfo reads /etc/localtime and tries to find a matching
// zoneinfo file. This handles cases where /etc/localtime is a regular file
// (copy, not symlink), common in Docker images.
func matchLocaltimeToZoneinfo(fs afero.Fs) (string, error) {
	localtime, err := afero.ReadFile(fs, "/etc/localtime")
	if err != nil {
		return "", err
	}
	if !isTZif(localtime) {
		return "", fmt.Errorf("/etc/localtime is not a valid TZif file")
	}

	// Fast path: parse the TZif v2/v3 footer for a POSIX TZ string.
	// This avoids walking the entire zoneinfo tree, which is extremely
	// expensive on tar-backed filesystems (Docker images, EBS snapshots).
	if tz, err := tzFromTZifFooter(localtime); err == nil {
		return tz, nil
	}

	// Slow path: compare file contents against known zoneinfo files.
	// Use direct reads of common timezone paths instead of walking the
	// entire directory tree, which would extract every file from a tar.
	if tz, err := matchLocaltimeByCommonPaths(fs, localtime); err == nil {
		return tz, nil
	}

	// Last resort: walk the zoneinfo tree with a file count cap.
	for _, base := range []string{"/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"} {
		tz, err := findMatchingZoneinfo(fs, base, localtime)
		if err == nil {
			return tz, nil
		}
	}
	return "", fmt.Errorf("no matching zoneinfo file found")
}

// tzFromTZifFooter extracts the POSIX TZ string from a TZif version 2 or 3
// file's footer and maps it to an IANA timezone name when possible.
func tzFromTZifFooter(data []byte) (string, error) {
	if len(data) < 5 {
		return "", fmt.Errorf("data too short")
	}

	version := data[4]
	if version != '2' && version != '3' && version != '4' {
		return "", fmt.Errorf("TZif version %c has no footer", version)
	}

	// The v2/v3 footer is at the very end: \n<posix-tz-string>\n
	// Search backwards for the pattern.
	end := len(data)
	if data[end-1] != '\n' {
		return "", fmt.Errorf("no trailing newline in TZif footer")
	}
	// Find the preceding newline
	start := end - 2
	for start >= 0 && data[start] != '\n' {
		start--
	}
	if start < 0 {
		return "", fmt.Errorf("no footer found")
	}

	posixTZ := strings.TrimSpace(string(data[start+1 : end-1]))
	if posixTZ == "" || posixTZ == "UTC" || posixTZ == "UTC0" || posixTZ == "UTC-0" {
		return "UTC", nil
	}

	// Try mapping common POSIX TZ strings to IANA names
	if iana, ok := posixToIANA[posixTZ]; ok {
		return iana, nil
	}

	return "", fmt.Errorf("unmapped POSIX TZ string: %s", posixTZ)
}

// posixToIANA maps common POSIX TZ strings (from TZif footers) to IANA names.
// This covers the most common timezones; the walk fallback handles the rest.
// Note: some mappings are ambiguous (e.g., "CST-8" matches Asia/Shanghai,
// Asia/Taipei, and Asia/Hong_Kong). We pick a representative zone for each
// POSIX string. This is a best-effort fast path — the walk fallback will
// find the exact match if the footer mapping is wrong for a given system.
var posixToIANA = map[string]string{
	"EST5EDT,M3.2.0,M11.1.0":       "America/New_York",
	"CST6CDT,M3.2.0,M11.1.0":       "America/Chicago",
	"MST7MDT,M3.2.0,M11.1.0":       "America/Denver",
	"PST8PDT,M3.2.0,M11.1.0":       "America/Los_Angeles",
	"MST7":                         "America/Phoenix",
	"HST10":                        "Pacific/Honolulu",
	"AKST9AKDT,M3.2.0,M11.1.0":     "America/Anchorage",
	"GMT0BST,M3.5.0/1,M10.5.0":     "Europe/London",
	"CET-1CEST,M3.5.0,M10.5.0/3":   "Europe/Berlin",
	"EET-2EEST,M3.5.0/3,M10.5.0/4": "Europe/Helsinki",
	"IST-5:30":                     "Asia/Kolkata",
	"JST-9":                        "Asia/Tokyo",
	"CST-8":                        "Asia/Shanghai",
	"KST-9":                        "Asia/Seoul",
	"AEST-10AEDT,M10.1.0,M4.1.0/3": "Australia/Sydney",
	"NZST-12NZDT,M9.5.0,M4.1.0/3":  "Pacific/Auckland",
	"<-03>3":                       "America/Sao_Paulo",
	"WET0WEST,M3.5.0/1,M10.5.0":    "Europe/Lisbon",
	"<+07>-7":                      "Asia/Bangkok",
	"<+05>-5":                      "Asia/Tashkent",
	"<+04>-4":                      "Asia/Dubai",
	"<+03>-3":                      "Europe/Moscow",
	"<+02>-2":                      "Africa/Cairo",
	"<+01>-1":                      "Africa/Lagos",
	"<-05>5":                       "America/Bogota",
	"<-06>6":                       "America/Mexico_City",
}

// commonTimezones is a list of frequently-used IANA timezone names, tried
// before falling back to a full directory walk.
var commonTimezones = []string{
	"UTC", "US/Eastern", "US/Central", "US/Mountain", "US/Pacific",
	"America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
	"America/Phoenix", "America/Anchorage", "Pacific/Honolulu",
	"Europe/London", "Europe/Berlin", "Europe/Paris", "Europe/Moscow",
	"Asia/Tokyo", "Asia/Shanghai", "Asia/Kolkata", "Asia/Dubai",
	"Australia/Sydney", "Pacific/Auckland",
	"America/Toronto", "America/Vancouver", "America/Sao_Paulo", "America/Mexico_City",
	"America/Argentina/Buenos_Aires", "America/Bogota", "America/Lima",
	"Europe/Rome", "Europe/Madrid", "Europe/Amsterdam", "Europe/Helsinki",
	"Europe/Istanbul", "Europe/Warsaw", "Europe/Zurich",
	"Asia/Seoul", "Asia/Singapore", "Asia/Hong_Kong", "Asia/Bangkok",
	"Asia/Jakarta", "Asia/Taipei", "Asia/Tashkent",
	"Africa/Cairo", "Africa/Lagos", "Africa/Johannesburg",
	"Australia/Melbourne", "Australia/Perth", "Australia/Brisbane",
	"Etc/UTC", "Etc/GMT",
}

// matchLocaltimeByCommonPaths checks /etc/localtime against a curated list of
// common timezone files by direct path, avoiding a full directory walk.
func matchLocaltimeByCommonPaths(fs afero.Fs, localtime []byte) (string, error) {
	for _, base := range []string{"/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"} {
		for _, tz := range commonTimezones {
			candidate, err := afero.ReadFile(fs, base+"/"+tz)
			if err != nil {
				continue
			}
			if bytes.Equal(candidate, localtime) {
				return tz, nil
			}
		}
	}
	return "", fmt.Errorf("no common timezone matched")
}

// errWalkDone is a sentinel error used to stop walking the zoneinfo tree
// early, either because a match was found or the file count limit was reached.
var errWalkDone = errors.New("walk done")

// maxZoneinfoFiles limits the number of files compared during a full zoneinfo
// tree walk. This prevents pathological performance on tar-backed filesystems
// where each file read requires extraction. 600 covers the ~350 real IANA
// zones plus overhead for legacy aliases and alternate directory layouts.
const maxZoneinfoFiles = 600

// findMatchingZoneinfo walks a zoneinfo directory tree comparing file contents
// to the given localtime data.
func findMatchingZoneinfo(fs afero.Fs, base string, localtime []byte) (string, error) {
	var match string
	var filesChecked int
	err := afero.Walk(fs, base, func(path string, info os.FileInfo, err error) error {
		if err != nil || match != "" {
			return err
		}
		if info.IsDir() {
			// Skip directories that aren't timezone data
			name := info.Name()
			if name == "posix" || name == "right" {
				return filepath.SkipDir
			}
			return nil
		}
		// Only compare regular files
		if !info.Mode().IsRegular() {
			return nil
		}

		filesChecked++
		if filesChecked > maxZoneinfoFiles {
			return errWalkDone // bail out, we've checked enough
		}

		candidate, err := afero.ReadFile(fs, path)
		if err != nil {
			return nil // skip unreadable files
		}
		if bytes.Equal(candidate, localtime) {
			// afero.Walk joins paths with backslashes when mql runs on Windows.
			rel := strings.TrimPrefix(filepath.ToSlash(path), base+"/")
			// Validate it looks like an IANA name (contains a slash, e.g. "America/New_York")
			if strings.Contains(rel, "/") {
				match = rel
				return errWalkDone
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errWalkDone) {
		return "", err
	}
	if match == "" {
		return "", fmt.Errorf("no match found in %s", base)
	}
	return match, nil
}

// timezoneFromCmd gets the abbreviated timezone name via `date +%Z`.
// This is a last resort — it only returns short names like "EST", not IANA names.
func timezoneFromCmd(conn shared.Connection) (string, error) {
	cmd, err := conn.RunCommand("date +%Z")
	if err != nil {
		return "", fmt.Errorf("failed to get system timezone: %w", err)
	}
	return parseTimezone(cmd.Stdout)
}

func parseUTCTime(r io.Reader) (time.Time, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to read date output: %w", err)
	}

	s := strings.TrimSpace(string(content))
	if s == "" {
		return time.Time{}, fmt.Errorf("empty date output")
	}

	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to parse date %q: %w", s, err)
	}
	return t, nil
}

func parseTimezone(r io.Reader) (string, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("failed to read timezone output: %w", err)
	}

	s := strings.TrimSpace(string(content))
	if s == "" {
		return "UTC", nil
	}
	return s, nil
}

// LocationFromFS resolves the asset's own timezone from its filesystem, so a
// timestamp a tool wrote without an offset can be read in the zone the asset
// keeps rather than the scanner's. It is filesystem-only, which means it also
// answers on a container image or a mounted snapshot.
//
// Returns nil when the filesystem carries no usable zone, leaving the caller to
// decide what to fall back to.
func LocationFromFS(fs afero.Fs) *time.Location {
	tz, err := timezoneFromFS(fs)
	if err != nil {
		return nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil
	}
	return loc
}
