// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package fstab parses /etc/fstab and Solaris' /etc/vfstab.
//
// The parser lives in its own package so that a caller needing only it does not
// have to import providers/os/resources. That is a single package holding every
// OS resource implementation, and through them every language SBOM parser and
// everything those in turn depend on.
//
// The device-mount code needs exactly two symbols from here. Importing the
// whole of resources to reach them put the SBOM parsers' dependencies — toml,
// yaml, nvdtools, and most recently hcl/v2 and go-cty — into the module graph
// of every provider that mounts a disk, and so into their go.sum files.
package fstab

import (
	"io"
	"strconv"
	"strings"

	"go.mondoo.com/mql/utils/iox"
)

// Entry is one row of an fstab file.
type Entry struct {
	Device     string
	Mountpoint string
	Fstype     string
	Options    []string
	Dump       int
	Fsck       int
}

// Parse reads an fstab file into its entries. A line util-linux cannot parse,
// one without a device, a mount point and a type, or whose dump or fsck field
// is not a number, is skipped as libmount skips it ("parse error ... --
// ignored"), so it does not hide the lines around it.
func Parse(file io.Reader) ([]Entry, error) {
	scanner := iox.NewLineScanner(file)

	var entries []Entry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip comments and empty lines, including indented comments and
		// whitespace-only lines (both are valid in /etc/fstab).
		if line == "" || line[0] == '#' {
			continue
		}

		record := strings.Fields(line)
		if len(record) < 3 {
			continue
		}

		var options []string
		if len(record) >= 4 {
			options = strings.Split(record[3], ",")
		}

		// fstab(5): dump and fsck default to 0 when the field is not present.
		var dump, fsck int
		if len(record) >= 5 {
			var err error
			if dump, err = strconv.Atoi(record[4]); err != nil {
				continue
			}
		}
		if len(record) >= 6 {
			var err error
			if fsck, err = strconv.Atoi(record[5]); err != nil {
				continue
			}
		}

		entries = append(entries, Entry{
			Device:     UnescapeOctal(record[0]),
			Mountpoint: UnescapeOctal(record[1]),
			Fstype:     record[2],
			Options:    options,
			Dump:       dump,
			Fsck:       fsck,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return entries, nil
}

// ParseVfstab reads a Solaris /etc/vfstab into entries. Its seven columns
// are device to mount, device to fsck, mount point, FS type, fsck pass, mount
// at boot, and mount options; "-" marks an empty column. The device to fsck
// and mount-at-boot columns have no place in Entry and are dropped, Dump is
// always 0. A line with fewer than seven columns, or a fsck pass that is
// neither "-" nor a number, is skipped.
func ParseVfstab(file io.Reader) ([]Entry, error) {
	scanner := iox.NewLineScanner(file)

	var entries []Entry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}

		record := strings.Fields(line)
		if len(record) < 7 {
			continue
		}

		var fsck int
		if record[4] != "-" {
			var err error
			if fsck, err = strconv.Atoi(record[4]); err != nil {
				continue
			}
		}

		var options []string
		if record[6] != "-" {
			options = strings.Split(record[6], ",")
		}

		entries = append(entries, Entry{
			Device:     record[0],
			Mountpoint: record[2],
			Fstype:     record[3],
			Options:    options,
			Fsck:       fsck,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return entries, nil
}

// UnescapeOctal decodes the three-digit octal escapes (\040 for a space)
// that fstab, the kernel's mount tables and the NFS exports file use for
// characters that would otherwise split a field. Anything else is kept as
// written.
func UnescapeOctal(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] <= '3' && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool {
	return c >= '0' && c <= '7'
}
