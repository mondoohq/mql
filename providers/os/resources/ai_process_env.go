// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// modelEndpointEnvNames are the environment variables read from a running
// agent's process. They select a model service, its address or region, or a
// model. Every other variable, API keys included, is dropped as soon as it is
// read, and URL values pass through sanitizeEndpointURL before they are
// reported.
var modelEndpointEnvNames = map[string]bool{
	// Claude Code
	"ANTHROPIC_BASE_URL":                    true,
	"ANTHROPIC_BEDROCK_BASE_URL":            true,
	"ANTHROPIC_VERTEX_BASE_URL":             true,
	"ANTHROPIC_FOUNDRY_BASE_URL":            true,
	"ANTHROPIC_FOUNDRY_RESOURCE":            true,
	"CLAUDE_CODE_USE_BEDROCK":               true,
	"CLAUDE_CODE_USE_VERTEX":                true,
	"CLAUDE_CODE_USE_FOUNDRY":               true,
	"ANTHROPIC_MODEL":                       true,
	"ANTHROPIC_SMALL_FAST_MODEL":            true,
	"ANTHROPIC_DEFAULT_OPUS_MODEL":          true,
	"ANTHROPIC_DEFAULT_SONNET_MODEL":        true,
	"ANTHROPIC_DEFAULT_HAIKU_MODEL":         true,
	"CLAUDE_CODE_SUBAGENT_MODEL":            true,
	"CLOUD_ML_REGION":                       true,
	"AWS_REGION":                            true,
	"AWS_DEFAULT_REGION":                    true,
	"ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": true,
	// Codex and OpenAI-compatible clients
	"OPENAI_BASE_URL":    true,
	"OPENAI_API_BASE":    true,
	"CODEX_OSS_BASE_URL": true,
	"CODEX_OSS_PORT":     true,
	// Gemini CLI
	"GOOGLE_GEMINI_BASE_URL":    true,
	"GOOGLE_GENAI_USE_VERTEXAI": true,
	"GOOGLE_CLOUD_LOCATION":     true,
	// Local runtimes and gateways
	"OLLAMA_HOST":     true,
	"OLLAMA_API_BASE": true,
	"LITELLM_HOST":    true,
}

// processPresenceEnvNames are credentials whose presence tells how an agent
// authenticates. Their value is replaced with presenceMarker when read.
var processPresenceEnvNames = map[string]bool{
	"ANTHROPIC_API_KEY":    true,
	"ANTHROPIC_AUTH_TOKEN": true,
	"OPENAI_API_KEY":       true,
	"GEMINI_API_KEY":       true,
}

// Variables that decide whose process it is. They are read to match a process
// to a configuration directory and are never reported.
var processOwnerEnvNames = map[string]bool{
	"HOME":              true,
	"USERPROFILE":       true,
	"CLAUDE_CONFIG_DIR": true,
	"CODEX_HOME":        true,
}

// agentProcessMatcher reports whether a process, given its command line and
// executable, is the agent.
type agentProcessMatcher func(command, executable string) bool

// processCommandBase returns the base name of a command line's first token.
func processCommandBase(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	return path.Base(strings.ReplaceAll(fields[0], `\`, "/"))
}

// runningAgentEnvs returns the model-endpoint variables of every running
// process of an agent that belongs to configDir: the process's configDirEnv
// variable names configDir, or, without it, configDir lies in the process's
// home directory. One map per distinct set of values, sorted for a stable
// result.
//
// A process's environment is the one it was started with: what the user's
// shell exported. It is read on Linux from /proc/<pid>/environ, which needs
// root for other users' processes, and on macOS from the kern.procargs2
// sysctl when the scan runs locally. On macOS 27.2, measured without root,
// kern.procargs2 returns the arguments of another process but not its
// environment, even for a process of the same user, so only a scan as root
// can find anything there (not verified). Other platforms and remote macOS
// scans return nothing.
func runningAgentEnvs(runtime *plugin.Runtime, configDir, configDirEnv string, match agentProcessMatcher) []map[string]string {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil
	}
	osFamily := runtimeOSFamily(runtime)
	switch {
	case osFamily == "linux":
	case osFamily == "darwin" && conn.Type() == shared.Type_Local:
	default:
		return nil
	}

	raw, err := CreateResource(runtime, "processes", map[string]*llx.RawData{})
	if err != nil {
		log.Debug().Err(err).Msg("mql[ai]> could not list processes for agent environments")
		return nil
	}
	list := raw.(*mqlProcesses).GetList()
	if list.Error != nil {
		log.Debug().Err(list.Error).Msg("mql[ai]> could not list processes for agent environments")
		return nil
	}

	seen := map[string]bool{}
	var out []map[string]string
	for _, p := range list.Data {
		proc, ok := p.(*mqlProcess)
		if !ok {
			continue
		}
		command, _ := proc.rawCommand()
		if !match(command, proc.GetExecutable().Data) {
			continue
		}
		pid := proc.GetPid().Data
		var environ []byte
		if osFamily == "linux" {
			environ, err = connectionAfs(runtime).ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
			if err != nil {
				log.Debug().Err(err).Int64("pid", pid).Msg("mql[ai]> could not read process environment")
				continue
			}
		} else {
			environ = darwinProcessEnviron(pid)
		}
		env := parseEnviron(environ)
		if !envBelongsTo(env, configDir, configDirEnv) {
			continue
		}
		kept := map[string]string{}
		for k, v := range env {
			if modelEndpointEnvNames[k] || processPresenceEnvNames[k] {
				kept[k] = v
			}
		}
		if !hasEndpointVariable(kept) {
			continue
		}
		sig := envSignature(kept)
		if seen[sig] {
			continue
		}
		seen[sig] = true
		out = append(out, kept)
	}
	sort.Slice(out, func(i, j int) bool { return envSignature(out[i]) < envSignature(out[j]) })
	return out
}

// parseEnviron parses NUL-separated NAME=value entries, keeping only the
// model-endpoint and owner variables.
func parseEnviron(data []byte) map[string]string {
	env := map[string]string{}
	for _, entry := range bytes.Split(data, []byte{0}) {
		name, value, ok := strings.Cut(string(entry), "=")
		if !ok || name == "" {
			continue
		}
		switch {
		case processPresenceEnvNames[name]:
			if value != "" {
				env[name] = presenceMarker
			}
		case modelEndpointEnvNames[name] || processOwnerEnvNames[name]:
			env[name] = value
		}
	}
	return env
}

// envBelongsTo reports whether a process with this environment uses
// configDir. A process without a home or config variable is accepted.
func envBelongsTo(env map[string]string, configDir, configDirEnv string) bool {
	clean := func(p string) string { return strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/") }
	dir := clean(configDir)
	if configDirEnv != "" {
		if v := env[configDirEnv]; v != "" {
			return clean(v) == dir
		}
	}
	home := env["HOME"]
	if home == "" {
		home = env["USERPROFILE"]
	}
	if home == "" {
		return true
	}
	home = clean(home)
	return dir == home || strings.HasPrefix(dir, home+"/")
}

// hasEndpointVariable reports whether an environment sets anything beyond
// credential presence.
func hasEndpointVariable(env map[string]string) bool {
	for k := range env {
		if modelEndpointEnvNames[k] {
			return true
		}
	}
	return false
}

func envSignature(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(env[k])
		b.WriteByte(0)
	}
	return b.String()
}

// parseProcArgs2 extracts the environment block from a kern.procargs2
// buffer: a 32-bit argc, the executable path, NUL padding, argc arguments,
// then the environment, each NUL-terminated, ending at an empty string.
func parseProcArgs2(buf []byte) []byte {
	if len(buf) < 4 {
		return nil
	}
	argc := int(uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24)
	rest := buf[4:]
	// Executable path.
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return nil
	}
	rest = rest[i:]
	// Padding.
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	// Arguments.
	for n := 0; n < argc; n++ {
		i := bytes.IndexByte(rest, 0)
		if i < 0 {
			return nil
		}
		rest = rest[i+1:]
	}
	// Environment, up to the first empty string.
	end := bytes.Index(rest, []byte{0, 0})
	if end >= 0 {
		rest = rest[:end+1]
	}
	return rest
}
