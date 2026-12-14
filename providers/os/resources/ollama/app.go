// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ollama

import (
	"strconv"
	"strings"
)

// AppBinary is the server binary inside the Ollama app for macOS.
const AppBinary = "/Applications/Ollama.app/Contents/Resources/ollama"

// AppDatabase is the Ollama app's settings database, relative to the home
// directory of the user who runs the app.
const AppDatabase = "Library/Application Support/Ollama/db.sqlite"

// AppSettings are the columns of the app's settings table that change the
// server it starts.
type AppSettings struct {
	// Expose serves the API on every interface.
	Expose bool
	// Browser accepts cross-origin requests from any origin.
	Browser bool
	// Models is the model directory chosen in the app, empty for the default.
	Models string
	// ContextLength is the context length chosen in the app, 0 for the
	// server's own default.
	ContextLength int64
}

// Env returns the variables the app sets on the `ollama serve` it starts,
// over the environment the app itself was started with. The app passes its
// models directory only when it exists; exists reports that.
func (s AppSettings) Env(exists func(string) bool) map[string]string {
	env := map[string]string{}
	if s.Expose {
		env["OLLAMA_HOST"] = "0.0.0.0"
	}
	if s.Browser {
		env["OLLAMA_ORIGINS"] = "*"
	}
	if s.Models != "" && exists(s.Models) {
		env["OLLAMA_MODELS"] = s.Models
	}
	if s.ContextLength > 0 {
		env["OLLAMA_CONTEXT_LENGTH"] = strconv.FormatInt(s.ContextLength, 10)
	}
	return env
}

// AppDisablesCloud reports whether the app passes OLLAMA_NO_CLOUD=1 to the
// server only because server.json disables cloud features. The app sets it
// when its own environment or server.json does, so the server then sees both.
func AppDisablesCloud(vars map[string]string, settings *ServerSettings) bool {
	return settings != nil && settings.DisableOllamaCloud && !boolVar(vars, "OLLAMA_NO_CLOUD", false)
}

// EnvVarNames are the variables Ollama's envconfig package reads. They are
// the names asked of a launchd user session, which cannot be listed without
// also returning everything else stored in it.
var EnvVarNames = []string{
	"OLLAMA_AUTH", "OLLAMA_CONTEXT_LENGTH", "OLLAMA_CREATE_REMOTE",
	"OLLAMA_DEBUG", "OLLAMA_DEBUG_LOG_REQUESTS", "OLLAMA_EDITOR",
	"OLLAMA_FLASH_ATTENTION", "OLLAMA_GO_TEMPLATE", "OLLAMA_GPU_OVERHEAD",
	"OLLAMA_HOST", "OLLAMA_IGPU_ENABLE", "OLLAMA_KEEP_ALIVE",
	"OLLAMA_KV_CACHE_DIR", "OLLAMA_KV_CACHE_POLICY", "OLLAMA_KV_CACHE_SIZE",
	"OLLAMA_KV_CACHE_TYPE", "OLLAMA_LLM_LIBRARY", "OLLAMA_LOAD_TIMEOUT",
	"OLLAMA_MAX_LOADED_MODELS", "OLLAMA_MAX_QUEUE", "OLLAMA_MAX_TRANSFER_STREAMS",
	"OLLAMA_MODELS", "OLLAMA_NO_CLOUD", "OLLAMA_NOHISTORY", "OLLAMA_NOPRUNE",
	"OLLAMA_NUM_PARALLEL", "OLLAMA_ORIGINS", "OLLAMA_REMOTES",
	"OLLAMA_SCHED_SPREAD", "OLLAMA_VULKAN",
	"LLAMA_ARG_FIT", "LLAMA_ARG_FIT_TARGET",
	"CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES", "ROCR_VISIBLE_DEVICES",
	"GGML_VK_VISIBLE_DEVICES", "GPU_DEVICE_ORDINAL", "HSA_OVERRIDE_GFX_VERSION",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// LaunchctlGetenvScript is a POSIX sh script that prints NAME=value, each
// terminated by NUL, for every name in EnvVarNames, as `launchctl getenv`
// reports it in the session the script runs in. An unset variable prints an
// empty value.
func LaunchctlGetenvScript() string {
	return `for v in ` + strings.Join(EnvVarNames, " ") + `; do printf "%s=%s\0" "$v" "$(launchctl getenv "$v")"; done`
}

// ParseLaunchctlEnv reads the output of LaunchctlGetenvScript. Empty values
// are left out: Ollama treats an empty variable as unset, and launchctl
// prints nothing for one that is.
func ParseLaunchctlEnv(out string) map[string]string {
	env := map[string]string{}
	for entry := range strings.SplitSeq(out, "\x00") {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || v == "" || !IsConfigVar(k) {
			continue
		}
		env[k] = v
	}
	return env
}
