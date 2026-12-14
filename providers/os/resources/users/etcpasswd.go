// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package users

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/shadow"
)

// maxLineBytes bounds a single /etc/passwd line, the same 16 MiB cap the
// authorized_keys parser uses.
const maxLineBytes = 16 << 20

// a good description of this file is available at:
// https://www.cyberciti.biz/faq/understanding-etcpasswd-file-format/
func ParseEtcPasswd(input io.Reader) ([]*User, error) {
	var users []*User
	scanner := bufio.NewScanner(input)
	// glibc has no line limit for /etc/passwd; read lines up to maxLineBytes so
	// a long entry does not end the scan early. The bound only keeps a
	// pathological file from exhausting memory; a longer line fails the
	// parse through scanner.Err below instead of truncating the list.
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	for scanner.Scan() {
		line := scanner.Text()

		// check if line starts with #
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}

		m := strings.Split(line, ":")

		if len(m) >= 7 {
			// parse uid
			uid, err := strconv.ParseInt(m[2], 10, 0)
			if err != nil {
				// Skip the entry rather than fall through with uid 0: a
				// malformed line must not surface as a phantom root account.
				log.Error().Err(err).Str("user", m[0]).Msg("could not parse uid, skipping user")
				continue
			}
			gid, err := strconv.ParseInt(m[3], 10, 0)
			if err != nil {
				log.Error().Err(err).Str("user", m[0]).Msg("could not parse gid, skipping user")
				continue
			}

			// bin:x:1:1:bin:/bin:/sbin/nologin
			users = append(users, &User{
				ID:          m[2],
				Name:        m[0],
				Uid:         uid,
				Gid:         gid,
				Description: m[4],
				Home:        m[5],
				Shell:       m[6],
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot read passwd entries: %w", err)
	}

	return users, nil
}

type UnixUserManager struct {
	conn shared.Connection
}

func (s *UnixUserManager) Name() string {
	return "Unix User Manager"
}

func (s *UnixUserManager) User(id string) (*User, error) {
	users, err := s.List()
	if err != nil {
		return nil, err
	}

	return findUser(users, id)
}

func (s *UnixUserManager) List() ([]*User, error) {
	users, err := s.listGetentPasswd()
	if err != nil || len(users) == 0 {
		// getent is missing on busybox style images and fails when NSS is
		// misconfigured. Record why we dropped to /etc/passwd, otherwise a host
		// that should have resolved through NSS looks indistinguishable from one
		// that never had getent at all.
		log.Debug().Err(err).Int("users", len(users)).Msg("getent passwd did not return users, falling back to /etc/passwd")
		users, err = s.listEtcPasswd()
		if err != nil {
			return nil, err
		}
	}
	s.setEnabledFromShadow(users, time.Now())
	return users, nil
}

const etcShadowPath = "/etc/shadow"

// setEnabledFromShadow derives each user's Enabled state from /etc/shadow.
// When the file cannot be read (non-root scan, no /etc/shadow on this
// platform) or has no entry for a user (directory-service accounts), the
// state is unknown rather than false.
func (s *UnixUserManager) setEnabledFromShadow(users []*User, now time.Time) {
	entries, err := s.readShadow()
	if err != nil {
		log.Debug().Err(err).Msg("cannot read /etc/shadow, user enabled state is unknown")
	}
	ApplyShadowEnabled(users, entries, err, now, s.zeroExpiryIsExpired())
}

// zeroExpiryIsExpired reports whether an expire field of 0 in /etc/shadow
// means the account expired on 1970-01-01. Linux-PAM's pam_unix and OpenSSH
// treat it so (`chage -E 0` is how an account is expired at once); illumos
// and Solaris pam_unix_account treat 0 as no expiry.
func (s *UnixUserManager) zeroExpiryIsExpired() bool {
	asset := s.conn.Asset()
	return asset != nil && asset.Platform != nil && asset.Platform.IsFamily("linux")
}

func (s *UnixUserManager) readShadow() ([]shadow.ShadowEntry, error) {
	f, err := s.conn.FileSystem().Open(etcShadowPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return shadow.ParseShadow(f)
}

// ApplyShadowEnabled sets Enabled on every user that has a shadow entry and
// marks every other user's state as unknown. A nil entries slice (shadow not
// readable) marks all users unknown, and readErr, why the read failed, is kept
// on each of them. zeroExpiryIsExpired is passed on to ShadowAccountEnabled.
func ApplyShadowEnabled(users []*User, entries []shadow.ShadowEntry, readErr error, now time.Time, zeroExpiryIsExpired bool) {
	byName := make(map[string]shadow.ShadowEntry, len(entries))
	for _, e := range entries {
		if _, ok := byName[e.User]; !ok {
			byName[e.User] = e
		}
	}
	for _, u := range users {
		e, ok := byName[u.Name]
		if !ok {
			u.Enabled = false
			u.EnabledUnknown = true
			u.EnabledErr = readErr
			continue
		}
		u.Enabled = ShadowAccountEnabled(e, now, zeroExpiryIsExpired)
		u.EnabledUnknown = false
		u.EnabledErr = nil
	}
}

// ShadowAccountEnabled reports whether a shadow entry describes an account
// that is neither locked nor expired. A password field starting with '!' or
// '*' is locked (`passwd -S` status L). An account whose expiry date (days
// since 1970-01-01) is on or before today has expired. An empty field means
// no expiry. A field of 0 is expired on 1970-01-01 when zeroExpiryIsExpired
// is set (Linux-PAM pam_unix and OpenSSH: `sp_expire >= 0 && today >=
// sp_expire`, so `chage -E 0` blocks every login), and no expiry otherwise.
func ShadowAccountEnabled(e shadow.ShadowEntry, now time.Time, zeroExpiryIsExpired bool) bool {
	if strings.HasPrefix(e.Password, "!") || strings.HasPrefix(e.Password, "*") {
		return false
	}
	if e.ExpiryDates != "" {
		expire, err := strconv.ParseInt(e.ExpiryDates, 10, 64)
		if err == nil && (expire > 0 || (expire == 0 && zeroExpiryIsExpired)) {
			today := now.UTC().Unix() / 86400
			if today >= expire {
				return false
			}
		}
	}
	return true
}

func (s *UnixUserManager) listEtcPasswd() ([]*User, error) {
	f, err := s.conn.FileSystem().Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseEtcPasswd(f)
}

// https://man7.org/linux/man-pages/man1/getent.1.html
func (s *UnixUserManager) listGetentPasswd() ([]*User, error) {
	getent, err := s.conn.RunCommand("getent passwd")
	if err != nil {
		return nil, err
	}

	return ParseEtcPasswd(getent.Stdout)
}
