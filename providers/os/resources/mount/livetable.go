// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package mount

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// HasLiveMountTable reports whether the connection reaches a running system,
// whose mount table describes what the scan sees. A filesystem, device,
// snapshot or image connection reads the table, if any, from files on the
// scanned disk: it describes neither the scan nor anything that is mounted,
// and whoever wrote the disk chose its contents.
func HasLiveMountTable(conn shared.Connection) bool {
	caps := conn.Capabilities()
	return caps.Has(shared.Capability_RunCommand) && !caps.Has(shared.Capability_FindFile)
}

// LiveMounts reads the mount table of a running system for a local-only
// search, with every overmounted entry marked. Unlike the mount resource it
// fails on any entry it cannot parse, since a skipped entry could be the
// one that decides where a path lives.
//
// Linux prefers /proc/self/mountinfo, which escapes the mount point and
// names each mount's parent, then /proc/mounts, then the mount command.
// Other systems have only their mount command.
func LiveMounts(conn shared.Connection) ([]MountPoint, error) {
	if !HasLiveMountTable(conn) {
		return nil, errors.New("the connection does not reach a running system")
	}
	pf := conn.Asset().Platform
	if pf == nil {
		return nil, errors.New("missing platform information")
	}

	if pf.IsFamily("linux") && conn.Capabilities().Has(shared.Capability_File) {
		fs := conn.FileSystem()
		if data, ok := readProcFile(fs, "/proc/self/mountinfo"); ok {
			return ParseMountinfo(bytes.NewReader(data))
		}
		if data, ok := readProcFile(fs, "/proc/mounts"); ok {
			mounts, err := parseStrict(data, ParseLinuxProcMount, nil)
			if err != nil {
				return nil, errors.Wrap(err, "/proc/mounts")
			}
			MarkOvermounted(mounts)
			return mounts, nil
		}
	}

	cmd := "mount"
	parse := unixMountParser(pf)
	var skip func(string) bool
	switch {
	case pf.Name == "solaris":
		cmd, parse = "mount -v", ParseSolarisMountCmd
	case pf.Name == "aix":
		parse = ParseAixMountCmd
		skip = func(line string) bool {
			f := strings.Fields(line)
			return len(f) > 0 && (f[0] == "node" || strings.HasPrefix(f[0], "---"))
		}
	case pf.IsFamily("linux"):
		parse = ParseLinuxMountCmd
	case !pf.IsFamily("unix"):
		return nil, errors.New("no mount table for platform " + pf.Name)
	}
	res, err := conn.RunCommand(cmd)
	if err != nil {
		return nil, errors.Wrap(err, "could not run "+cmd)
	}
	if res.ExitStatus != 0 {
		return nil, errors.Newf("%s exited with %d", cmd, res.ExitStatus)
	}
	data, err := io.ReadAll(res.Stdout)
	if err != nil {
		return nil, err
	}
	mounts, err := parseStrict(data, parse, skip)
	if err != nil {
		return nil, errors.Wrap(err, cmd)
	}
	MarkOvermounted(mounts)
	return mounts, nil
}

func readProcFile(fs afero.Fs, p string) ([]byte, bool) {
	data, err := afero.ReadFile(fs, p)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return nil, false
	}
	return data, true
}

// parseStrict parses a mount table line by line with a line-based parser and
// fails on any line, other than a skipped header, that does not yield exactly
// one mount. An empty table fails too: a running system has a root mount.
func parseStrict(data []byte, parse func(io.Reader) []MountPoint, skip func(string) bool) ([]MountPoint, error) {
	res := []MountPoint{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || (skip != nil && skip(line)) {
			continue
		}
		m := parse(strings.NewReader(line))
		if len(m) != 1 {
			return nil, fmt.Errorf("cannot parse mount table line %q", line)
		}
		res = append(res, m[0])
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, errors.New("the mount table lists no mounts")
	}
	return res, nil
}

// ParseMountinfo parses /proc/<pid>/mountinfo:
//
//	36 35 98:0 /mnt1 /mnt/parent rw,noatime master:1 - ext3 /dev/root rw,errors=continue
//
// The mount point is octal-escaped (\040 for a space). A mount is hidden when
// another mount on the same path has it as its parent. When several mounts
// share a path and none sits on another, no entry is marked, and the
// duplicate is left for the caller to reject. Any line that does not parse
// fails the whole table.
func ParseMountinfo(r io.Reader) ([]MountPoint, error) {
	type entry struct {
		id, parent int
	}
	res := []MountPoint{}
	ids := []entry{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sep = i
				break
			}
		}
		if len(fields) < 7 || sep < 0 || sep+2 >= len(fields) {
			return nil, fmt.Errorf("cannot parse mountinfo line %q", line)
		}
		id, err1 := strconv.Atoi(fields[0])
		parent, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || !strings.HasPrefix(fields[4], "/") {
			return nil, fmt.Errorf("cannot parse mountinfo line %q", line)
		}
		opts := fields[5]
		if sep+3 < len(fields) {
			opts += "," + fields[sep+3]
		}
		res = append(res, MountPoint{
			Device:     unescapeOctal(fields[sep+2]),
			MountPoint: unescapeOctal(fields[4]),
			FSType:     fields[sep+1],
			Options:    parseOptions(opts),
		})
		ids = append(ids, entry{id: id, parent: parent})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, errors.New("mountinfo lists no mounts")
	}

	byID := make(map[int]int, len(ids))
	for i, e := range ids {
		byID[e.id] = i
	}
	for i, e := range ids {
		if p, ok := byID[e.parent]; ok && p != i && res[p].MountPoint == res[i].MountPoint {
			res[p].Overmounted = true
		}
	}
	return res, nil
}
