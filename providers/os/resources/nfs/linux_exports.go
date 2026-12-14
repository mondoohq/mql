// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package nfs

import (
	"io"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/fstab"
)

// parseLinuxExports parses /etc/exports in the syntax used by the
// Linux NFS server (nfs-utils). Each line is
//
//	path  [-defaults]  client1(opt,opt,...) client2(opt,opt,...)
//
// where the path is the first whitespace-separated token and each
// subsequent token is a client name optionally followed by a
// parenthesized comma-separated option list. A token right after the
// path that starts with `-` holds default options for every client on
// the line; each client's own options follow them. A bare client
// without parentheses gets only the defaults. A line that names no client
// is exported to the world (`*`) with the default options, as nfs-utils
// reads it.
//
// Options are applied in order, so of two conflicting options the last
// one wins (`no_root_squash,root_squash` squashes root). A share is
// read-only unless `rw` is in effect, and root is squashed unless
// `no_root_squash` is, as exports(5) defines.
func parseLinuxExports(r io.Reader) ([]ExportEntry, error) {
	var entries []ExportEntry
	err := scanExportLines(r, func(line string) error {
		path, rest := splitExportPath(line)
		if path == "" || !strings.HasPrefix(path, "/") {
			return nil
		}
		var defaults []string
		if strings.HasPrefix(rest, "-") {
			var opts string
			opts, rest = splitFirstField(rest)
			defaults = splitOptionList(opts[1:])
		}
		clients := tokenizeLinuxClients(rest)
		if len(clients) == 0 {
			clients = []linuxClient{{host: "*"}}
		}
		for _, c := range clients {
			var options []string
			if len(defaults) > 0 || len(c.options) > 0 {
				options = make([]string, 0, len(defaults)+len(c.options))
				options = append(options, defaults...)
				options = append(options, c.options...)
			}
			entries = append(entries, ExportEntry{
				Path:         path,
				Client:       c.host,
				Options:      options,
				ReadOnly:     !lastOptionWins(options, "rw", "ro", false),
				NoRootSquash: lastOptionWins(options, "no_root_squash", "root_squash", false),
			})
		}
		return nil
	})
	return entries, err
}

// lastOptionWins reports whether option on is in effect after applying
// options in order, where off turns it back off. def is the value when
// neither appears.
func lastOptionWins(options []string, on, off string, def bool) bool {
	res := def
	for _, o := range options {
		switch o {
		case on:
			res = true
		case off:
			res = false
		}
	}
	return res
}

type linuxClient struct {
	host    string
	options []string
}

// tokenizeLinuxClients splits the post-path remainder of an exports
// line into client/options pairs. Tokens are whitespace-separated;
// each token is either `host(opt,opt,...)`, `(opt,opt,...)` (no host
// — treated as "*"), or a bare `host`.
func tokenizeLinuxClients(s string) []linuxClient {
	var clients []linuxClient
	i := 0
	for i < len(s) {
		// skip whitespace
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}

		// read host (up to '(' or whitespace)
		start := i
		for i < len(s) && s[i] != '(' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		host := s[start:i]

		var options []string
		if i < len(s) && s[i] == '(' {
			i++ // consume '('
			optStart := i
			for i < len(s) && s[i] != ')' {
				i++
			}
			optRaw := s[optStart:i]
			if i < len(s) {
				i++ // consume ')'
			}
			options = splitOptionList(optRaw)
		}

		if host == "" {
			host = "*"
		}
		clients = append(clients, linuxClient{host: host, options: options})
	}
	return clients
}

// splitOptionList splits "ro,no_root_squash,sec=krb5p" into
// ["ro", "no_root_squash", "sec=krb5p"], trimming surrounding
// whitespace and dropping empty pieces.
func splitOptionList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// splitExportPath returns the export path that opens a line of the Linux
// exports file and the rest of the line. As exportfs reads it, the path may
// be put in double quotes to hold blanks, and octal escapes (\040 for a
// space) are decoded.
func splitExportPath(line string) (string, string) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, `"`) {
		if end := strings.IndexByte(line[1:], '"'); end >= 0 {
			return fstab.UnescapeOctal(line[1 : end+1]), strings.TrimSpace(line[end+2:])
		}
	}
	path, rest := splitFirstField(line)
	return fstab.UnescapeOctal(path), rest
}

// splitFirstField returns the first whitespace-separated field and
// the remainder of the line (with leading whitespace trimmed).
func splitFirstField(line string) (string, string) {
	line = strings.TrimSpace(line)
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' || line[i] == '\t' {
			return line[:i], strings.TrimSpace(line[i:])
		}
	}
	return line, ""
}
