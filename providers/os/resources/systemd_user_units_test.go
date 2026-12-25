// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/services"
)

// Synthetic: two users with a unit of the same name, which is also installed
// for every user.
func TestSystemdUserUnits(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, "/usr/lib/systemd/user/agent.service", []byte("[Service]\nExecStart=/usr/bin/agent\n"))
	writeMemFSFile(t, fs, "/home/alice/.config/systemd/user/agent.service", []byte("[Service]\nExecStart=%h/bin/agent --interval 60\n"))
	writeMemFSFile(t, fs, "/home/alice/.config/systemd/user/agent.timer", []byte("[Timer]\nOnCalendar=daily\n"))
	writeMemFSFile(t, fs, "/home/bob/.config/systemd/user/agent.timer", []byte("[Timer]\nOnCalendar=hourly\n"))
	runtime := memFSRuntime(t, fs)
	alice, bob := testHomeUser("alice", 1000), testHomeUser("bob", 1001)
	seedUsersCache(t, runtime, alice, bob)

	raw, err := CreateResource(runtime, "systemd.userUnits", nil)
	require.NoError(t, err)
	list := raw.(*mqlSystemdUserUnits).GetList()
	require.NoError(t, list.Error)
	byID := map[string]*mqlSystemdUserUnit{}
	for _, entry := range list.Data {
		u := entry.(*mqlSystemdUserUnit)
		byID[u.MqlID()] = u
	}
	require.Len(t, byID, 4)

	global := byID["systemd.userUnit//agent.service"]
	assert.Equal(t, "global", global.Scope.Data)
	assert.True(t, global.GetUser().IsNull())

	timer := byID["systemd.userUnit//home/alice/agent.timer"]
	assert.Equal(t, "timer", timer.Type.Data)
	assert.Equal(t, "daily", timer.GetOnCalendar().Data)
	assert.Same(t, alice, timer.GetUser().Data)
	service := timer.GetActivatedUnit().Data
	assert.Same(t, byID["systemd.userUnit//home/alice/agent.service"], service)
	assert.True(t, service.GetActivates().IsNull())
	assert.True(t, service.GetActivatedUnit().IsNull())
	files := service.GetExecFiles()
	require.NoError(t, files.Error)
	require.Len(t, files.Data, 1)
	assert.Equal(t, "/home/alice/bin/agent", files.Data[0].(*mqlFile).Path.Data)

	// bob has no service of his own, so his timer starts the installed one
	assert.Same(t, global, byID["systemd.userUnit//home/bob/agent.timer"].GetActivatedUnit().Data)
}

// Synthetic: words of an Exec setting; only a word that is known in full
// after the replacement counts as literal.
func TestExpandSystemdHome(t *testing.T) {
	word := func(text string, literal bool) services.SystemdExecWord {
		return services.SystemdExecWord{Text: text, Literal: literal}
	}
	assert.Equal(t, word("/home/a/bin/x", true), expandSystemdHome(word("%h/bin/x", false), "/home/a"))
	assert.Equal(t, word("%h/%i", false), expandSystemdHome(word("%h/%i", false), "/home/a"))
	assert.Equal(t, word("%h/$X", false), expandSystemdHome(word("%h/$X", false), "/home/a"))
	assert.Equal(t, word("%h/x", false), expandSystemdHome(word("%h/x", false), ""))
	assert.Equal(t, word("%h", true), expandSystemdHome(word("%h", true), "/home/a"))
}
