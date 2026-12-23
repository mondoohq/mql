// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserArgsInactivity(t *testing.T) {
	// RouterOS 7.25.1 default: an idle session is never closed
	rows := liveRows(t, "user.json")
	args := userArgs(rows[0])
	assert.Equal(t, "mikrotik.user/admin", args["__id"].Value)
	assert.Equal(t, "none", args["inactivityPolicy"].Value)
	assert.Equal(t, "10m", args["inactivityTimeout"].Value)

	locked := userArgs(map[string]string{
		"name":               "ops",
		"inactivity-policy":  "lockscreen",
		"inactivity-timeout": "5m",
	})
	assert.Equal(t, "lockscreen", locked["inactivityPolicy"].Value)
	assert.Equal(t, "5m", locked["inactivityTimeout"].Value)
}

func TestUserArgsWithoutInactivitySettings(t *testing.T) {
	args := userArgs(map[string]string{"name": "legacy", "disabled": "false"})
	// Releases that predate the settings omit them; they read null, not "".
	assert.Nil(t, args["inactivityPolicy"].Value)
	assert.Nil(t, args["inactivityTimeout"].Value)
	assert.Equal(t, false, args["disabled"].Value)
}

func TestRouteArgsFlags(t *testing.T) {
	// Measured: RouterOS 7.25.3 CHR, 2026-12-23. A route has only the flags
	// that are on; `blackhole` has no value.
	flags := map[string][]string{}
	for _, row := range liveRows(t, "ip-route-7.25.json") {
		args := routeArgs(row)
		on := []string{}
		for _, f := range []string{"active", "blackhole", "connect", "disabled", "dynamic", "ecmp", "static"} {
			require.NotNil(t, args[f].Value, "%s of %s", f, row["dst-address"])
			if args[f].Value == true {
				on = append(on, f)
			}
		}
		flags[row["dst-address"]] = on
	}
	assert.Equal(t, map[string][]string{
		"0.0.0.0/0":    {"active", "dynamic"},
		"10.0.2.0/24":  {"active", "connect", "dynamic"},
		"10.21.0.0/16": {"active", "blackhole", "static"},
		"10.22.0.0/16": {"disabled", "static"},
		"10.30.0.0/16": {"active", "ecmp", "static"},
		"10.31.0.0/16": {"static"},
	}, flags)
}

func TestUserSshKeyArgs(t *testing.T) {
	// Measured: RouterOS 7.24.7 CHR, 2026-12-09, keys imported with
	// `/user ssh-keys import`; fingerprints match `ssh-keygen -lf`.
	rows := liveRows(t, "user-ssh-keys.json")
	require.Len(t, rows, 3)

	rsa := userSshKeyArgs(rows[0])
	assert.Equal(t, "mikrotik.user.sshKey/*1", rsa["__id"].Value)
	assert.Equal(t, "rsa", rsa["keyType"].Value)
	assert.Equal(t, int64(2048), rsa["bits"].Value)
	assert.Equal(t, "ops@laptop", rsa["keyOwner"].Value)
	assert.Equal(t, "SHA256:ofCY4DXPR8ZRXg9zLo/ldTHbsgvWpWIbxf4rMqvF7g0=", rsa["fingerprint"].Value)

	ed := userSshKeyArgs(rows[1])
	assert.Equal(t, "ed25519", ed["keyType"].Value)
	assert.Equal(t, int64(256), ed["bits"].Value)
	assert.Equal(t, "admin-ed", ed["keyOwner"].Value)

	// A key imported without a comment reports an empty info column.
	noComment := userSshKeyArgs(rows[2])
	assert.Equal(t, "", noComment["keyOwner"].Value)
	assert.Equal(t, int64(4096), noComment["bits"].Value)
}

func TestUserSshKeyArgsLegacyColumns(t *testing.T) {
	// Synthetic: older RouterOS releases name the comment column key-owner and
	// report neither key-type nor fingerprint; no target showed this.
	args := userSshKeyArgs(map[string]string{
		"user":      "admin",
		"bits":      "1024",
		"key-owner": "old@host",
	})
	assert.Equal(t, "old@host", args["keyOwner"].Value)
	assert.Nil(t, args["keyType"].Value)
	assert.Nil(t, args["fingerprint"].Value)
	assert.Equal(t, int64(1024), args["bits"].Value)
	// Without a row handle the key is identified by its own attributes.
	assert.Equal(t, "mikrotik.user.sshKey/admin//1024/old@host", args["__id"].Value)
}

func TestUserSshKeyRows(t *testing.T) {
	// Measured: RouterOS 7.24.7 CHR, 2026-12-09.
	rows := liveRows(t, "user-ssh-keys.json")
	ops := userSshKeyRows(rows, "ops")
	require.Len(t, ops, 2)
	assert.Equal(t, "*1", ops[0][".id"])
	assert.Equal(t, "*2", ops[1][".id"])
	assert.Len(t, userSshKeyRows(rows, "auditor"), 1)
	assert.Empty(t, userSshKeyRows(rows, "admin"))
}
