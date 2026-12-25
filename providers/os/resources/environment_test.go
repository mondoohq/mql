// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
	"go.mondoo.com/mql/utils/syncx"
)

func TestMaskEnvironment(t *testing.T) {
	const r = redactedValue
	// Synthetic: variables with a secret, checked on debian:12 with the same
	// names and other values. FAKE is the secret.
	for in, want := range map[string]string{
		"DB_PASSWORD=FAKE two words": r,
		"MYSQL_PWD=FAKE":             r,
		"APP_TOKEN=$FAKE":            r, // not a reference
		"DATABASE_URL=" + credURL("postgres", "me", "FAKE", "db/a"): credURL("postgres", "me", r, "db/a"),
		"JAVA_TOOL_OPTIONS=-Dx.trustStorePassword=FAKE -Xmx1g":      "-Dx.trustStorePassword=" + r + " -Xmx1g",
		"ConnectionStrings__Main=Server=db;Password=FAKE;Encrypt=x": "Server=db;Password=" + r + ";Encrypt=x",
		`CONFIG_JSON={"api_key": "FAKE", "port": 1}`:                `{"api_key": "` + r + `", "port": 1}`,
	} {
		entry := strings.ReplaceAll(in, "FAKE", "Fixture1")
		name, _, _ := strings.Cut(entry, "=")
		values, secrets := maskEnvironment([]string{entry})
		assert.Equal(t, map[string]any{name: want}, values)
		assert.Equal(t, []any{name}, secrets)
	}

	plain := []string{
		// Measured: environment of a bash process on debian:12, 2026-12-25.
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "PWD=/", "SHLVL=0", "HOME=/root",
		// Synthetic: common variables that are named like a secret, or have a
		// value with quotes, pipes and line breaks.
		"GPG_KEY=0123456789ABCDEF0123456789ABCDEF01234567", "LESSOPEN=| /usr/bin/lesspipe %s", `PS1=\u@\h:\w\$ `, "OLDPWD=/root",
		"POSTGRES_PASSWORD_FILE=/run/secrets/pg", "SSH_AUTH_SOCK=/tmp/ssh-x/agent.1", "ALLOW_EMPTY_PASSWORD=yes",
		"DB_PASSWORD=", "MULTI=a\nb", "CREDENTIALS_DIRECTORY=/run/credentials/x.service",
	}
	values, secrets := maskEnvironment(plain)
	assert.Equal(t, []any{}, secrets)
	assert.Len(t, values, len(plain))
	for _, entry := range plain {
		name, value, _ := strings.Cut(entry, "=")
		assert.Equal(t, value, values[name], name)
	}

	// Synthetic: names are sorted, the first entry of a name counts, and text
	// that is no variable is left out.
	values, secrets = maskEnvironment([]string{"B_TOKEN=Fixture1", "nginx: worker process", "", "=x", "A_TOKEN=Fixture2", "C=1", "C=2"})
	assert.Equal(t, map[string]any{"A_TOKEN": r, "B_TOKEN": r, "C": "1"}, values)
	assert.Equal(t, []any{"A_TOKEN", "B_TOKEN"}, secrets)
}

// Synthetic: /proc files with made-up variables.
func TestProcessEnvironment(t *testing.T) {
	newProcess := func(t *testing.T, platform *inventory.Platform, wrap func(shared.Connection) shared.Connection) *mqlProcess {
		conn, err := mock.New(0, &inventory.Asset{Platform: platform}, mock.WithData(&mock.TomlData{Files: map[string]*mock.MockFileData{
			"/proc/7/environ": {Content: "B=1\x00APP_TOKEN=Fixture1\x00"},
		}}))
		require.NoError(t, err)
		var c shared.Connection = conn
		if wrap != nil {
			c = wrap(conn)
		}
		p := &mqlProcess{MqlRuntime: &plugin.Runtime{Connection: c, Resources: &syncx.Map[plugin.Resource]{}}}
		p.Pid = plugin.TValue[int64]{Data: 7, State: plugin.StateIsSet}
		return p
	}
	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}

	t.Run("linux", func(t *testing.T) {
		p := newProcess(t, linux, nil)
		assert.Equal(t, map[string]any{"B": "1", "APP_TOKEN": redactedValue}, p.GetEnvironment().Data)
		assert.Equal(t, []any{"APP_TOKEN"}, p.GetEnvironmentSecrets().Data)
	})
	t.Run("process ended", func(t *testing.T) {
		p := newProcess(t, linux, nil)
		p.Pid.Data = 8
		assert.ErrorIs(t, p.GetEnvironment().Error, llx.ErrNotFound)
	})
	t.Run("refused", func(t *testing.T) {
		p := newProcess(t, linux, func(c shared.Connection) shared.Connection {
			return deniedConn{Connection: c, denied: "/proc/7/environ"}
		})
		assert.ErrorIs(t, p.GetEnvironment().Error, llx.ErrForbidden)
		assert.ErrorIs(t, p.GetEnvironmentSecrets().Error, fs.ErrPermission)
	})
	t.Run("not linux", func(t *testing.T) {
		p := newProcess(t, &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}, nil)
		assert.ErrorIs(t, p.GetEnvironment().Error, llx.ErrNotApplicable)
	})
	t.Run("host process IDs", func(t *testing.T) {
		original := resolveProcessManager
		t.Cleanup(func() { resolveProcessManager = original })
		resolveProcessManager = func(shared.Connection) (processes.OSProcessManager, error) {
			return &processes.DockerTopManager{}, nil
		}
		assert.ErrorIs(t, newProcess(t, linux, nil).GetEnvironment().Error, llx.ErrNotApplicable)
	})
}

// Synthetic: the inspect data of a container with a made-up variable.
func TestContainerEnvironment(t *testing.T) {
	env := []string{"APP_USER=me", "APP_TOKEN=Fixture1"}
	wantValues, wantSecrets := map[string]any{"APP_USER": "me", "APP_TOKEN": redactedValue}, []any{"APP_TOKEN"}

	docker := &mqlDockerContainer{}
	docker.inspect = &container.InspectResponse{Config: &container.Config{Env: env}}
	docker.inspected.Store(true)
	assert.Equal(t, wantValues, docker.GetEnvironment().Data)
	assert.Equal(t, wantSecrets, docker.GetEnvironmentSecrets().Data)

	podman := &mqlPodmanContainer{}
	podman.inspect = &podmanInspectEntry{}
	podman.inspect.Config.Env = env
	podman.inspected.Store(true)
	assert.Equal(t, wantValues, podman.GetEnvironment().Data)
	assert.Equal(t, wantSecrets, podman.GetEnvironmentSecrets().Data)
}
