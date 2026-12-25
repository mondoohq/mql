// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package loginsession

import (
	"sort"
	"strings"
	"time"
)

// nextLoginWindow is how long after a failed attempt a login still counts as
// the same person trying again.
const nextLoginWindow = 2 * time.Minute

// UnknownUser is what login(1) records for a name that is no account, unless
// LOG_UNKFAIL_ENAB is set in login.defs. sshd records the name as entered.
const UnknownUser = "UNKNOWN"

// LooksLikePassword reports whether a name entered at the user name prompt is
// written like a password rather than an account name. It only sees the shape:
// a password that is a plain word is not recognized.
func LooksLikePassword(name string) bool {
	var lower, upper, digit bool
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case strings.ContainsRune(`._-@\+`, r), r == '$' && strings.HasSuffix(name, "$"):
			// used in account names: first.last, user@domain, DOMAIN\user, HOST$
		case r > 127:
			// letters of other scripts, and bytes that are not UTF-8
		default:
			return true
		}
	}
	return lower && upper && digit && len(name) >= 8
}

// NextLogin returns the position in logins, ordered newest first, of the first
// login within two minutes after a failed attempt from the same place: the
// same remote host, or the same terminal for a local attempt. It returns -1
// when there is none.
func NextLogin(logins []Login, failure Login) int {
	if failure.LoginAt.IsZero() || (failure.RemoteHost == "" && failure.TTY == "") {
		return -1
	}
	// the oldest login that is not before the attempt. btmp has full seconds
	// where wtmp has microseconds, so equal seconds count as after.
	from := failure.LoginAt.Truncate(time.Second)
	end := sort.Search(len(logins), func(i int) bool { return logins[i].LoginAt.Before(from) })
	for i := end - 1; i >= 0; i-- {
		l := logins[i]
		if l.LoginAt.Sub(failure.LoginAt) > nextLoginWindow {
			return -1
		}
		if l.RemoteHost == failure.RemoteHost && (l.RemoteHost != "" || l.TTY == failure.TTY) {
			return i
		}
	}
	return -1
}

// IsMisspelling reports whether entered is user with at most two characters
// added, removed or replaced, ignoring case.
func IsMisspelling(entered, user string) bool {
	a, b := []rune(strings.ToLower(entered)), []rune(strings.ToLower(user))
	if len(a) > 64 || len(b) > 64 {
		return false
	}
	// Levenshtein distance, one row at a time
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range a {
		diagonal := row[0]
		row[0] = i + 1
		for j := range b {
			cost := diagonal
			if a[i] != b[j] {
				cost++
			}
			diagonal = row[j+1]
			row[j+1] = min(cost, row[j]+1, row[j+1]+1)
		}
	}
	// for a short name two edits would accept any other short word
	return row[len(b)] <= min(2, len(b)/2)
}
