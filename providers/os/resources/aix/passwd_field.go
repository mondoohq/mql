// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package aix

import (
	"bufio"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ParsePasswdFields returns the password field of each user in /etc/passwd,
// keyed by user name. Comments, blank lines and NIS `+`/`-` lines are
// skipped. The first line of a name wins, as for getpwnam.
func ParsePasswdFields(r io.Reader) (map[string]string, error) {
	res := map[string]string{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 || parts[0] == "" || parts[0][0] == '+' || parts[0][0] == '-' {
			continue
		}
		if _, ok := res[parts[0]]; !ok {
			res[parts[0]] = parts[1]
		}
	}
	return res, scanner.Err()
}

// Flags pwdck accepts in the flags attribute of /etc/security/passwd.
var validPasswdFlags = map[string]bool{"ADMIN": true, "ADMCHG": true, "NOCHECK": true}

// InvalidPasswdAttributes returns the attributes of an /etc/security/passwd
// record that pwdck rejects:
//
//   - lastupdate that is not a decimal number of seconds, or lies after now
//   - flags that holds a keyword other than ADMIN, ADMCHG and NOCHECK
//
// A missing or blank password attribute is reported by PasswordState.
func InvalidPasswdAttributes(s *Stanza, now time.Time) []string {
	res := []string{}
	if v, ok := s.Get("lastupdate"); ok {
		sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || sec < 0 || sec > now.Unix() {
			res = append(res, "lastupdate")
		}
	}
	if v, ok := s.Get("flags"); ok {
		for _, f := range SplitList(v) {
			if !validPasswdFlags[f] {
				res = append(res, "flags")
				break
			}
		}
	}
	return res
}

// PasswdMismatch compares /etc/passwd with /etc/security/passwd the way
// `pwdck -n ALL` does and returns, each sorted by name:
//
//   - missing: users whose password field is `!` without a record
//   - orphaned: records for a name /etc/passwd does not list
//   - unshadowed: users whose password field is not `!`
func PasswdMismatch(records *Stanzas, fields map[string]string) (missing, orphaned, unshadowed []string) {
	missing, orphaned, unshadowed = []string{}, []string{}, []string{}
	for name, field := range fields {
		if field != "!" {
			unshadowed = append(unshadowed, name)
		} else if records.Get(name) == nil {
			missing = append(missing, name)
		}
	}
	for _, s := range records.List {
		if _, ok := fields[s.Name]; !ok {
			orphaned = append(orphaned, s.Name)
		}
	}
	sort.Strings(missing)
	sort.Strings(orphaned)
	sort.Strings(unshadowed)
	return missing, orphaned, unshadowed
}
