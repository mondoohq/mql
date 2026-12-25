// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package loginsession

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Synthetic: names and passwords by shape.
func TestLooksLikePassword(t *testing.T) {
	for _, s := range []string{"Summer2026!", "hunter2!", "correct horse", "P@ssw0rd", "a#b", "Tr0ubador", "pa$sword"} {
		assert.True(t, LooksLikePassword(s), s)
	}
	for _, s := range []string{
		"", "root", "admin", "www-data", "john.smith", "John.Smith", "user@example.com", `CORP\jsmith`, "HOST01$",
		"svc_backup2", "User1", "test123", "jürgen",
		"hunter2", // a password this rule cannot see
	} {
		assert.False(t, LooksLikePassword(s), s)
	}
}

// Synthetic: which login follows an attempt.
func TestNextLogin(t *testing.T) {
	sec := func(s int64) time.Time { return time.Unix(1000+s, 500_000_000) }
	logins := []Login{ // newest first
		{User: "late", RemoteHost: "192.0.2.1", LoginAt: sec(400)},
		{User: "second", RemoteHost: "192.0.2.1", LoginAt: sec(60)},
		{User: "console", TTY: "tty1", LoginAt: sec(40)},
		{User: "first", RemoteHost: "192.0.2.1", LoginAt: sec(30)},
		{User: "other", RemoteHost: "192.0.2.9", LoginAt: sec(20)},
		{User: "before", RemoteHost: "192.0.2.1", LoginAt: sec(-10)},
	}
	for name, tc := range map[string]struct {
		failure Login
		want    int
	}{
		"same host":             {Login{RemoteHost: "192.0.2.1", TTY: "ssh:notty", LoginAt: time.Unix(1000, 0)}, 3},
		"same second":           {Login{RemoteHost: "192.0.2.1", LoginAt: time.Unix(1030, 900_000_000)}, 3},
		"no login from there":   {Login{RemoteHost: "192.0.2.77", LoginAt: time.Unix(1000, 0)}, -1},
		"later than two min":    {Login{RemoteHost: "192.0.2.1", LoginAt: time.Unix(1100, 0)}, -1},
		"same terminal":         {Login{TTY: "tty1", LoginAt: time.Unix(1000, 0)}, 2},
		"other terminal":        {Login{TTY: "tty2", LoginAt: time.Unix(1000, 0)}, -1},
		"place of attempt none": {Login{LoginAt: time.Unix(1000, 0)}, -1},
	} {
		assert.Equal(t, tc.want, NextLogin(logins, tc.failure), name)
	}
}

// Synthetic: typing errors of a user name.
func TestIsMisspelling(t *testing.T) {
	for _, s := range []string{"alcie", "alic", "Alice", "alicee"} {
		assert.True(t, IsMisspelling(s, "alice"), s)
	}
	assert.False(t, IsMisspelling("hunter2", "alice"))
	assert.False(t, IsMisspelling("bo", "al")) // two edits, but nothing in common
	assert.False(t, IsMisspelling("xyz", "bob"))
}
