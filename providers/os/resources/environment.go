// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
)

// maskedEnvironment holds the environment variables of a process or a container,
// read once. The original values are not kept.
type maskedEnvironment struct {
	lock    sync.Mutex
	loaded  bool
	err     error
	values  map[string]any
	secrets []any
}

func (e *maskedEnvironment) load(read func() ([]string, error)) (*maskedEnvironment, error) {
	e.lock.Lock()
	defer e.lock.Unlock()
	if !e.loaded {
		var entries []string
		if entries, e.err = read(); e.err == nil {
			e.values, e.secrets = maskEnvironment(entries)
		}
		e.loaded = true
	}
	return e, e.err
}

// maskEnvironment returns the variables of NAME=value entries with their secrets
// masked, and the sorted names of those that had one. The first entry of a name
// counts, as in getenv(3). An entry without "=" is no variable: a process can
// overwrite this memory, for example with its title.
func maskEnvironment(entries []string) (map[string]any, []any) {
	values := map[string]any{}
	names := []string{}
	for _, entry := range entries {
		name, value, ok := strings.Cut(entry, "=")
		if _, seen := values[name]; !ok || name == "" || seen {
			continue
		}
		masked := redactEnvironmentValue(name, value)
		values[name] = masked
		if masked != value {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	secrets := make([]any, len(names))
	for i := range names {
		secrets[i] = names[i]
	}
	return values, secrets
}

// redactEnvironmentValue masks the secrets in the value of an environment
// variable. redactEnvValue, for the settings of tools, keeps only what is known
// to be harmless; this one masks what looks like a secret.
func redactEnvironmentValue(name, value string) string {
	if isShellSecretName(name) {
		// a value has no references: "$x" is the text itself
		if value == "" || isPlainValue(name, value) {
			return value
		}
		return redactedValue
	}
	masked, _ := redactProcessCommand(value, nil)
	return masked
}

// readProcessEnviron returns the NAME=value entries of a process.
func readProcessEnviron(conn shared.Connection, pid int64) ([]string, error) {
	pf := conn.Asset().GetPlatform()
	if pf == nil || !pf.IsFamily("linux") {
		return nil, llx.NotApplicable(errors.New("the environment of a process can only be read on Linux"))
	}
	opm, err := resolveProcessManager(conn)
	if err != nil {
		return nil, err
	}
	if _, ok := opm.(*processes.DockerTopManager); ok {
		// its process IDs are those of the host, not of the container
		return nil, llx.NotApplicable(errors.New("the environment of a process cannot be read through the Docker API"))
	}

	data, err := afero.ReadFile(conn.FileSystem(), "/proc/"+strconv.FormatInt(pid, 10)+"/environ")
	if err != nil {
		err = fmt.Errorf("cannot read the environment of process %d: %w", pid, err)
		if isAbsentPath(err) {
			return nil, llx.NotFound(err)
		}
		return nil, classifyFsError(err)
	}
	return strings.Split(string(data), "\x00"), nil
}

func (p *mqlProcess) loadEnvironment() (*maskedEnvironment, error) {
	return p.environ.load(func() ([]string, error) {
		return readProcessEnviron(p.MqlRuntime.Connection.(shared.Connection), p.Pid.Data)
	})
}

func (p *mqlProcess) environment() (map[string]any, error) {
	env, err := p.loadEnvironment()
	if err != nil {
		return nil, err
	}
	return env.values, nil
}

func (p *mqlProcess) environmentSecrets() ([]any, error) {
	env, err := p.loadEnvironment()
	if err != nil {
		return nil, err
	}
	return env.secrets, nil
}
