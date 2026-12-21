// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"github.com/tailscale/hujson"
	"sigs.k8s.io/yaml"
)

// envLayer is one source of agent environment variables, in precedence order.
type envLayer struct {
	source string
	env    map[string]string
}

// layeredEnv resolves variables across layers, the first layer that sets a
// variable winning.
type layeredEnv []envLayer

func (l layeredEnv) get(name string) (value, source string) {
	for _, layer := range l {
		if v, ok := layer.env[name]; ok && v != "" {
			return v, layer.source
		}
	}
	return "", ""
}

func (l layeredEnv) truthy(name string) (bool, string) {
	v, src := l.get(name)
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, src
	}
	return false, ""
}

// settingsEnvMap converts a parsed settings `env` block to strings, skipping
// values that are not scalars.
func settingsEnvMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		switch t := val.(type) {
		case string:
			out[k] = t
		case bool:
			out[k] = strconv.FormatBool(t)
		case float64:
			out[k] = strconv.FormatFloat(t, 'f', -1, 64)
		}
	}
	return out
}

// presenceMarker stands in for a credential's value in a process environment:
// the endpoint logic needs to know a key is set, never what it is.
const presenceMarker = "<set>"

// --- Claude Code ---

// claudeEndpointInputs is what Claude Code's endpoint depends on, read from
// the managed settings, the user's settings.json, the account state, the
// running processes and the model usage records.
type claudeEndpointInputs struct {
	managedEnv, userEnv map[string]string
	managedModel        string
	userModel           string
	apiKeyHelper        string // source of apiKeyHelper, empty when unset
	forceLoginMethod    string
	forceLoginSource    string
	hasOAuthAccount     bool
	processEnvs         []map[string]string
	observedModels      []string
}

var claudeModelEnvNames = []string{
	"ANTHROPIC_MODEL",
	"ANTHROPIC_DEFAULT_OPUS_MODEL",
	"ANTHROPIC_DEFAULT_SONNET_MODEL",
	"ANTHROPIC_DEFAULT_HAIKU_MODEL",
	"ANTHROPIC_SMALL_FAST_MODEL",
	"CLAUDE_CODE_SUBAGENT_MODEL",
}

// claudeCodeEndpoints resolves the endpoints Claude Code uses. Settings `env`
// is applied over the environment Claude Code starts with, the managed tier
// over the user's, so the shell environment of a running process is the
// lowest layer. Each distinct process environment can select a different
// endpoint; without a running process the settings alone decide.
func claudeCodeEndpoints(in claudeEndpointInputs) []*modelEndpoint {
	set := &modelEndpointSet{}
	procs := in.processEnvs
	if len(procs) == 0 {
		procs = []map[string]string{nil}
	}
	for _, proc := range procs {
		env := layeredEnv{
			{endpointSourceManaged, in.managedEnv},
			{endpointSourceUser, in.userEnv},
			{endpointSourceProcess, proc},
		}
		claudeCodeEndpointFor(set, env, in)
	}
	set.observe(in.observedModels)
	return set.list
}

func claudeCodeEndpointFor(set *modelEndpointSet, env layeredEnv, in claudeEndpointInputs) {
	var models []string
	if v, _ := env.get("ANTHROPIC_MODEL"); v != "" {
		models = append(models, v)
	} else if in.managedModel != "" {
		models = append(models, in.managedModel)
	} else if in.userModel != "" {
		models = append(models, in.userModel)
	}
	for _, name := range claudeModelEnvNames[1:] {
		if v, _ := env.get(name); v != "" {
			models = append(models, v)
		}
	}

	auth := endpointAuthUnknown
	switch {
	case in.apiKeyHelper != "":
		auth = endpointAuthAPIKeyHelper
	case hasEnvName(env, "ANTHROPIC_API_KEY") || hasEnvName(env, "ANTHROPIC_AUTH_TOKEN"):
		auth = endpointAuthAPIKey
	case in.hasOAuthAccount:
		auth = endpointAuthSubscription
	}

	var e modelEndpoint
	// extra is a second endpoint the settings select, for the small, fast
	// model in a Bedrock region of its own.
	var extra *modelEndpoint
	if on, src := env.truthy("CLAUDE_CODE_USE_BEDROCK"); on {
		region, _ := env.get("AWS_REGION")
		if region == "" {
			region, _ = env.get("AWS_DEFAULT_REGION")
		}
		if base, _ := env.get("ANTHROPIC_BEDROCK_BASE_URL"); base != "" {
			e = endpointFromURL(base, providerAWSBedrock)
		} else {
			e = endpointForProvider(providerAWSBedrock, region)
		}
		if e.Provider == providerAWSBedrock && e.Region == "" {
			e.Region = region
			e.Geography = regionGeography(region)
		}
		e.Source, e.AuthMethod = src, endpointAuthCloudCredentials
		// The small, fast model can run in a region of its own.
		if fast, _ := env.get("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION"); fast != "" && fast != e.Region && e.Provider == providerAWSBedrock {
			fm, _ := env.get("ANTHROPIC_SMALL_FAST_MODEL")
			if fm == "" {
				fm, _ = env.get("ANTHROPIC_DEFAULT_HAIKU_MODEL")
			}
			fe := endpointForProvider(providerAWSBedrock, fast)
			fe.Source, fe.AuthMethod = src, endpointAuthCloudCredentials
			if fm != "" {
				fe.Models = []string{fm}
				models = removeString(models, fm)
			}
			extra = &fe
		}
	} else if on, src := env.truthy("CLAUDE_CODE_USE_VERTEX"); on {
		region, _ := env.get("CLOUD_ML_REGION")
		if base, _ := env.get("ANTHROPIC_VERTEX_BASE_URL"); base != "" {
			e = endpointFromURL(base, providerGCPVertex)
		} else {
			e = endpointForProvider(providerGCPVertex, region)
		}
		if e.Provider == providerGCPVertex && e.Region == "" {
			e.Region = region
			e.Geography = regionGeography(region)
		}
		e.Source, e.AuthMethod = src, endpointAuthCloudCredentials
	} else if on, src := env.truthy("CLAUDE_CODE_USE_FOUNDRY"); on {
		if base, _ := env.get("ANTHROPIC_FOUNDRY_BASE_URL"); base != "" {
			e = endpointFromURL(base, providerAzureFoundry)
		} else if res, _ := env.get("ANTHROPIC_FOUNDRY_RESOURCE"); res != "" {
			e = endpointFromURL("https://"+res+".services.ai.azure.com/anthropic", providerAzureFoundry)
		} else {
			e = endpointForProvider(providerAzureFoundry, "")
		}
		e.Source = src
		e.AuthMethod = auth
		if e.AuthMethod == endpointAuthUnknown || e.AuthMethod == endpointAuthSubscription {
			e.AuthMethod = endpointAuthCloudCredentials
		}
	} else if base, src := env.get("ANTHROPIC_BASE_URL"); base != "" {
		e = endpointFromURL(base, "")
		e.Source, e.AuthMethod = src, auth
	} else if in.hasOAuthAccount || in.forceLoginMethod == "claudeai" || in.forceLoginMethod == "console" ||
		in.apiKeyHelper != "" || auth == endpointAuthAPIKey {
		// No base URL: Claude Code calls Anthropic's API, with a claude.ai or
		// Console login or a key.
		e = endpointForProvider(providerAnthropic, "")
		e.AuthMethod = auth
		switch {
		case in.apiKeyHelper != "":
			e.Source = in.apiKeyHelper
		case auth == endpointAuthAPIKey:
			_, e.Source = env.get("ANTHROPIC_API_KEY")
			if e.Source == "" {
				_, e.Source = env.get("ANTHROPIC_AUTH_TOKEN")
			}
		case in.forceLoginSource != "" && !in.hasOAuthAccount:
			e.Source = in.forceLoginSource
		default:
			e.Source = endpointSourceDefault
		}
		if e.AuthMethod == endpointAuthUnknown && in.forceLoginMethod == "console" {
			e.AuthMethod = endpointAuthAPIKey
		}
	} else {
		// Nothing says where requests go. Models seen in the usage records may
		// still place them; see modelEndpointSet.observe.
		return
	}
	e.Models = models
	e.IsDefault = true
	set.add(e)
	if extra != nil {
		set.add(*extra)
	}
}

func hasEnvName(env layeredEnv, name string) bool {
	v, _ := env.get(name)
	return v != ""
}

func removeString(list []string, s string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != s {
			out = append(out, v)
		}
	}
	return out
}

// isClaudeCodeProcess matches the native claude binary, which runs from
// ~/.local/share/claude/versions/<version>, and the npm package's cli.js.
func isClaudeCodeProcess(command, executable string) bool {
	if processCommandBase(command) == "claude" || filepath.Base(executable) == "claude" {
		return true
	}
	return strings.Contains(command, "@anthropic-ai/claude-code") ||
		strings.Contains(strings.ReplaceAll(executable, `\`, "/"), "/claude/versions/")
}

func (r *mqlClaudeCode) modelEndpoints() ([]any, error) {
	p, err := r.loadPolicy()
	if err != nil {
		return nil, err
	}
	in := claudeEndpointInputs{
		managedEnv: settingsEnvMap(claudeSettingAt(p.managed, "env")),
		userEnv:    settingsEnvMap(claudeSettingAt(p.user, "env")),
	}
	if v, ok := claudeSettingAt(p.managed, "model").(string); ok {
		in.managedModel = v
	}
	if v, ok := claudeSettingAt(p.user, "model").(string); ok {
		in.userModel = v
	}
	if v, ok := claudeSettingAt(p.managed, "apiKeyHelper").(string); ok && v != "" {
		in.apiKeyHelper = endpointSourceManaged
	} else if v, ok := claudeSettingAt(p.user, "apiKeyHelper").(string); ok && v != "" {
		in.apiKeyHelper = endpointSourceUser
	}
	if v, ok := claudeSettingAt(p.managed, "forceLoginMethod").(string); ok && v != "" {
		in.forceLoginMethod, in.forceLoginSource = v, endpointSourceManaged
	} else if v, ok := claudeSettingAt(p.user, "forceLoginMethod").(string); ok && v != "" {
		in.forceLoginMethod, in.forceLoginSource = v, endpointSourceUser
	}
	if acct, err := r.loadOAuthAccount(); err == nil && acct != nil {
		in.hasOAuthAccount = acct.AccountUuid != "" || acct.EmailAddress != ""
	}
	if state, err := r.loadBackupState(); err == nil && state != nil {
		seen := map[string]bool{}
		for _, project := range state.Projects {
			for name := range project.LastModelUsage {
				seen[name] = true
			}
		}
		in.observedModels = sortedKeys(seen)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Debug().Err(err).Msg("mql[ai]> could not read claude model usage for endpoints")
	}
	in.processEnvs = runningAgentEnvs(r.MqlRuntime, r.configDir(), "CLAUDE_CONFIG_DIR", isClaudeCodeProcess)
	return newModelEndpointResources(r.MqlRuntime, "claude.code/"+r.configDir(), claudeCodeEndpoints(in))
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- OpenAI Codex ---

// codexModelProvider is a `[model_providers.<id>]` table of config.toml.
type codexModelProvider struct {
	Name    string `toml:"name"`
	BaseURL string `toml:"base_url"`
	EnvKey  string `toml:"env_key"`
}

// codexProfile is a `[profiles.<name>]` table of config.toml.
type codexProfile struct {
	Model         string `toml:"model"`
	ModelProvider string `toml:"model_provider"`
}

type codexEndpointInputs struct {
	cfg            *codexConfig
	authMode       string
	processEnvs    []map[string]string
	observedModels []string
}

// codexEndpoint returns the endpoint of a Codex provider id: a
// `[model_providers]` entry of config.toml, or one of the built-in ids.
func codexEndpoint(id string, in codexEndpointInputs, env layeredEnv) modelEndpoint {
	if p, ok := in.cfg.ModelProviders[id]; ok && p.BaseURL != "" {
		e := endpointFromURL(p.BaseURL, normalizeProviderName(id))
		e.Source = endpointSourceConfig
		e.AuthMethod = endpointAuthAPIKey
		if p.EnvKey == "" && e.Category == endpointLocal {
			e.AuthMethod = endpointAuthNone
		}
		return e
	}
	switch id {
	case "", "openai":
		if base, src := env.get("OPENAI_BASE_URL"); base != "" {
			e := endpointFromURL(base, providerOpenAI)
			e.Source, e.AuthMethod = src, endpointAuthAPIKey
			return e
		}
		e := endpointForProvider(providerOpenAI, "")
		e.Source = endpointSourceDefault
		if id != "" {
			e.Source = endpointSourceConfig
		}
		switch strings.ToLower(in.authMode) {
		case "chatgpt":
			// A ChatGPT login sends requests to ChatGPT's Codex backend.
			e.Host = "chatgpt.com"
			e.URL = "https://chatgpt.com/backend-api/codex"
			e.AuthMethod = endpointAuthSubscription
		case "apikey", "api_key", "api-key":
			e.AuthMethod = endpointAuthAPIKey
		default:
			e.AuthMethod = endpointAuthUnknown
		}
		return e
	case "oss", "ollama":
		if base, src := env.get("CODEX_OSS_BASE_URL"); base != "" {
			e := endpointFromURL(base, providerOllama)
			e.Source, e.AuthMethod = src, endpointAuthNone
			return e
		}
		host := "localhost:11434"
		if port, _ := env.get("CODEX_OSS_PORT"); port != "" {
			host = "localhost:" + port
		}
		e := endpointFromURL("http://"+host+"/v1", providerOllama)
		e.Source, e.AuthMethod = endpointSourceConfig, endpointAuthNone
		return e
	case "lmstudio":
		e := endpointForProvider(providerLMStudio, "")
		e.Source, e.AuthMethod = endpointSourceConfig, endpointAuthNone
		return e
	}
	if p := normalizeProviderName(id); p != "" {
		e := endpointForProvider(p, "")
		e.Source, e.AuthMethod = endpointSourceConfig, endpointAuthAPIKey
		return e
	}
	return modelEndpoint{Provider: providerUnknown, Category: endpointUnknown, Source: endpointSourceConfig, AuthMethod: endpointAuthUnknown}
}

// codexEndpoints resolves the endpoints Codex uses: the provider of the
// active profile or of config.toml's top level for the default model, and the
// provider of every other profile for that profile's model.
func codexEndpoints(in codexEndpointInputs) []*modelEndpoint {
	set := &modelEndpointSet{}
	if in.cfg == nil {
		in.cfg = &codexConfig{}
	}
	procs := in.processEnvs
	if len(procs) == 0 {
		procs = []map[string]string{nil}
	}
	for _, proc := range procs {
		env := layeredEnv{{endpointSourceProcess, proc}}

		model, provider := in.cfg.Model, in.cfg.ModelProvider
		if prof, ok := in.cfg.Profiles[in.cfg.Profile]; ok {
			if prof.Model != "" {
				model = prof.Model
			}
			if prof.ModelProvider != "" {
				provider = prof.ModelProvider
			}
		}
		e := codexEndpoint(provider, in, env)
		if model != "" {
			e.Models = []string{model}
		}
		e.IsDefault = true
		set.add(e)

		// An active profile shadows the top level, which still applies when
		// Codex runs with another profile; its provider is listed too.
		if in.cfg.Profile != "" && (in.cfg.ModelProvider != "" || in.cfg.Model != "") &&
			(provider != in.cfg.ModelProvider || model != in.cfg.Model) {
			te := codexEndpoint(in.cfg.ModelProvider, in, env)
			if in.cfg.Model != "" {
				te.Models = []string{in.cfg.Model}
			}
			set.add(te)
		}

		names := make([]string, 0, len(in.cfg.Profiles))
		for name := range in.cfg.Profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if name == in.cfg.Profile {
				continue
			}
			prof := in.cfg.Profiles[name]
			if prof.ModelProvider == "" && prof.Model == "" {
				continue
			}
			pid := prof.ModelProvider
			if pid == "" {
				pid = in.cfg.ModelProvider
			}
			pe := codexEndpoint(pid, in, env)
			if prof.Model != "" {
				pe.Models = []string{prof.Model}
			}
			set.add(pe)
		}
	}
	set.observe(in.observedModels)
	return set.list
}

func isCodexProcess(command, executable string) bool {
	base := processCommandBase(command)
	exe := filepath.Base(executable)
	return base == "codex" || exe == "codex" || strings.HasPrefix(exe, "codex-") ||
		strings.Contains(command, "@openai/codex")
}

func (r *mqlOpenaiCodex) modelEndpoints() ([]any, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	in := codexEndpointInputs{cfg: cfg}
	if auth, err := r.loadAuth(); err == nil && auth != nil {
		in.authMode = auth.AuthMode
	}
	if usage := r.GetModels(); usage.Error == nil {
		for _, m := range usage.Data {
			if mu, ok := m.(*mqlOpenaiCodexModelUsage); ok {
				in.observedModels = append(in.observedModels, mu.Name.Data)
			}
		}
	}
	in.processEnvs = runningAgentEnvs(r.MqlRuntime, r.codexDir(), "CODEX_HOME", isCodexProcess)
	return newModelEndpointResources(r.MqlRuntime, "openai.codex/"+r.codexDir(), codexEndpoints(in))
}

// --- Gemini CLI ---

type geminiEndpointInputs struct {
	authType    string
	model       string
	dotEnv      map[string]string
	processEnvs []map[string]string
}

// geminiEndpoints resolves the endpoint of Gemini CLI from its auth type, the
// variables in ~/.gemini/.env and the environment of a running process, which
// wins over the .env file as it does in Gemini CLI.
func geminiEndpoints(in geminiEndpointInputs) []*modelEndpoint {
	set := &modelEndpointSet{}
	procs := in.processEnvs
	if len(procs) == 0 {
		procs = []map[string]string{nil}
	}
	for _, proc := range procs {
		env := layeredEnv{{endpointSourceProcess, proc}, {endpointSourceConfig, in.dotEnv}}
		auth := strings.ToLower(in.authType)
		vertexOn, vertexSrc := env.truthy("GOOGLE_GENAI_USE_VERTEXAI")
		var e modelEndpoint
		switch {
		case auth == "vertex-ai" || vertexOn:
			region, _ := env.get("GOOGLE_CLOUD_LOCATION")
			e = endpointForProvider(providerGCPVertex, region)
			e.AuthMethod = endpointAuthCloudCredentials
			e.Source = endpointSourceUser
			if auth != "vertex-ai" {
				e.Source = vertexSrc
			}
		case auth == "gemini-api-key":
			e = endpointForProvider(providerGoogle, "")
			e.AuthMethod, e.Source = endpointAuthAPIKey, endpointSourceUser
		case auth == "oauth-personal" || auth == "login-with-google" || auth == "cloud-shell" ||
			auth == "compute-default-credentials":
			// Google-account logins use the Code Assist API.
			e = endpointFromURL("https://cloudcode-pa.googleapis.com", providerGoogle)
			e.AuthMethod, e.Source = endpointAuthSubscription, endpointSourceUser
			if auth == "compute-default-credentials" {
				e.AuthMethod = endpointAuthCloudCredentials
			}
		default:
			if base, _ := env.get("GOOGLE_GEMINI_BASE_URL"); base == "" {
				continue
			}
			e = endpointForProvider(providerGoogle, "")
			e.AuthMethod, e.Source = endpointAuthUnknown, endpointSourceUser
		}
		if base, src := env.get("GOOGLE_GEMINI_BASE_URL"); base != "" && e.Provider == providerGoogle {
			be := endpointFromURL(base, providerGoogle)
			be.AuthMethod, be.Source = e.AuthMethod, src
			e = be
		}
		if in.model != "" {
			e.Models = []string{in.model}
		}
		e.IsDefault = true
		set.add(e)
	}
	return set.list
}

func isGeminiProcess(command, executable string) bool {
	return processCommandBase(command) == "gemini" || filepath.Base(executable) == "gemini" ||
		strings.Contains(command, "@google/gemini-cli")
}

// readDotEnv reads the model-endpoint variables of a dotenv file.
func readDotEnv(afs *afero.Afero, file string) map[string]string {
	data, err := afs.ReadFile(file)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !modelEndpointEnvNames[name] {
			continue
		}
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		out[name] = value
	}
	return out
}

func (r *mqlGemini) modelEndpoints() ([]any, error) {
	afs := connectionAfs(r.MqlRuntime)
	var settings geminiSettings
	if err := readGeminiSettings(afs, r.ConfigPath.Data, &settings); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	in := geminiEndpointInputs{
		authType: settings.authType(),
		model:    settings.Model.Name,
		dotEnv:   readDotEnv(afs, filepath.Join(r.ConfigPath.Data, ".env")),
	}
	in.processEnvs = runningAgentEnvs(r.MqlRuntime, r.ConfigPath.Data, "", isGeminiProcess)
	return newModelEndpointResources(r.MqlRuntime, "gemini/"+r.ConfigPath.Data, geminiEndpoints(in))
}

// --- Goose ---

// gooseHostKeys are the config.yaml keys that hold a provider's address.
var gooseHostKeys = map[string][]string{
	providerOllama:      {"OLLAMA_HOST"},
	providerOpenAI:      {"OPENAI_HOST"},
	providerAnthropic:   {"ANTHROPIC_HOST"},
	providerLiteLLM:     {"LITELLM_HOST"},
	providerAzureOpenAI: {"AZURE_OPENAI_ENDPOINT"},
	providerOpenRouter:  {"OPENROUTER_HOST"},
	providerGoogle:      {"GOOGLE_HOST"},
	providerXAI:         {"XAI_HOST"},
	providerGroq:        {"GROQ_HOST"},
}

// gooseEndpoints resolves Goose's endpoints: the active provider for the
// default model, and the lead and planner providers for theirs. raw is the
// parsed config.yaml.
func gooseEndpoints(raw map[string]any) []*modelEndpoint {
	set := &modelEndpointSet{}
	str := func(k string) string {
		if v, ok := raw[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	cfg := gooseConfig{Provider: str("GOOSE_PROVIDER"), Model: str("GOOSE_MODEL"), ActiveProvider: str("active_provider")}
	if providers, ok := raw["providers"].(map[string]any); ok {
		cfg.Providers = map[string]struct {
			Model string `json:"model"`
		}{}
		for name, v := range providers {
			if m, ok := v.(map[string]any); ok {
				if model, ok := m["model"].(string); ok {
					cfg.Providers[name] = struct {
						Model string `json:"model"`
					}{Model: model}
				}
			}
		}
	}
	endpoint := func(name string) modelEndpoint {
		provider := normalizeProviderName(name)
		for _, k := range gooseHostKeys[provider] {
			if host := str(k); host != "" {
				e := endpointFromURL(host, provider)
				if path := str("OPENAI_BASE_PATH"); path != "" && provider == providerOpenAI && e.URL != "" {
					e.URL = strings.TrimRight(e.URL, "/") + "/" + strings.TrimLeft(path, "/")
				}
				e.Source = endpointSourceConfig
				return defaultEndpointAuth(e)
			}
		}
		region := ""
		switch provider {
		case providerGCPVertex:
			region = str("GCP_LOCATION")
		case providerAWSBedrock:
			region = str("AWS_REGION")
		}
		if provider == "" {
			e := modelEndpoint{Provider: providerUnknown, Category: endpointUnknown, Source: endpointSourceConfig, AuthMethod: endpointAuthUnknown}
			if host := str("DATABRICKS_HOST"); host != "" && strings.EqualFold(name, "databricks") {
				e = endpointFromURL(host, "")
				e.Source, e.AuthMethod = endpointSourceConfig, endpointAuthAPIKey
			}
			return e
		}
		e := endpointForProvider(provider, region)
		e.Source = endpointSourceConfig
		return defaultEndpointAuth(e)
	}

	if name := cfg.activeProvider(); name != "" {
		e := endpoint(name)
		if m := cfg.activeModel(); m != "" {
			e.Models = []string{m}
		}
		e.IsDefault = true
		set.add(e)
	}
	for _, role := range []string{"LEAD", "PLANNER"} {
		name := str("GOOSE_" + role + "_PROVIDER")
		if name == "" {
			continue
		}
		e := endpoint(name)
		if m := str("GOOSE_" + role + "_MODEL"); m != "" {
			e.Models = []string{m}
		}
		set.add(e)
	}
	return set.list
}

// defaultEndpointAuth sets the auth method an endpoint chosen in a
// configuration file implies: none for a local runtime, cloud credentials for
// a cloud service, and an API key otherwise.
func defaultEndpointAuth(e modelEndpoint) modelEndpoint {
	switch e.Category {
	case endpointLocal:
		e.AuthMethod = endpointAuthNone
	case endpointCloud:
		e.AuthMethod = endpointAuthCloudCredentials
	default:
		e.AuthMethod = endpointAuthAPIKey
	}
	return e
}

func (r *mqlGoose) modelEndpoints() ([]any, error) {
	data, err := connectionAfs(r.MqlRuntime).ReadFile(filepath.Join(r.ConfigPath.Data, "config.yaml"))
	if err != nil {
		if os.IsNotExist(err) {
			return []any{}, nil
		}
		return nil, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return newModelEndpointResources(r.MqlRuntime, "goose/"+r.ConfigPath.Data, gooseEndpoints(raw))
}

// --- Zed ---

type zedModelRef struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type zedEndpointSettings struct {
	Agent          zedEndpointAgent           `json:"agent"`
	Assistant      zedEndpointAgent           `json:"assistant"`
	LanguageModels map[string]json.RawMessage `json:"language_models"`
}

type zedEndpointAgent struct {
	DefaultModel         zedModelRef `json:"default_model"`
	InlineAssistantModel zedModelRef `json:"inline_assistant_model"`
	CommitMessageModel   zedModelRef `json:"commit_message_model"`
	ThreadSummaryModel   zedModelRef `json:"thread_summary_model"`
}

// zedEndpoints resolves the endpoints of Zed's agent: the provider of the
// default model and of the inline-assistant, commit-message and
// thread-summary models, each at the api_url its language_models entry sets.
func zedEndpoints(s zedEndpointSettings) []*modelEndpoint {
	set := &modelEndpointSet{}
	agent := s.Agent
	if agent.DefaultModel.Provider == "" && agent.DefaultModel.Model == "" {
		agent = s.Assistant
	}
	compatible := map[string]struct {
		APIURL string `json:"api_url"`
	}{}
	if raw, ok := s.LanguageModels["openai_compatible"]; ok {
		_ = json.Unmarshal(raw, &compatible)
	}
	endpoint := func(name string) modelEndpoint {
		var conf struct {
			APIURL string `json:"api_url"`
			Region string `json:"region"`
		}
		if raw, ok := s.LanguageModels[name]; ok {
			_ = json.Unmarshal(raw, &conf)
		}
		if c, ok := compatible[name]; ok && conf.APIURL == "" {
			conf.APIURL = c.APIURL
		}
		provider := normalizeProviderName(name)
		var e modelEndpoint
		switch {
		case conf.APIURL != "":
			e = endpointFromURL(conf.APIURL, provider)
		case provider != "":
			e = endpointForProvider(provider, conf.Region)
		default:
			e = modelEndpoint{Provider: providerUnknown, Category: endpointUnknown}
		}
		e.Source = endpointSourceUser
		switch {
		case e.Provider == providerZed || e.Provider == providerGitHubCopilot:
			e.AuthMethod = endpointAuthSubscription
		default:
			e = defaultEndpointAuth(e)
		}
		return e
	}
	refs := []struct {
		ref       zedModelRef
		isDefault bool
	}{
		{agent.DefaultModel, true},
		{agent.InlineAssistantModel, false},
		{agent.CommitMessageModel, false},
		{agent.ThreadSummaryModel, false},
	}
	for _, r := range refs {
		if r.ref.Provider == "" {
			continue
		}
		e := endpoint(r.ref.Provider)
		if r.ref.Model != "" {
			e.Models = []string{r.ref.Model}
		}
		e.IsDefault = r.isDefault
		set.add(e)
	}
	return set.list
}

func (r *mqlZed) modelEndpoints() ([]any, error) {
	data, err := connectionAfs(r.MqlRuntime).ReadFile(filepath.Join(r.ConfigPath.Data, "settings.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []any{}, nil
		}
		return nil, err
	}
	clean, err := hujson.Standardize(data)
	if err != nil {
		return nil, err
	}
	var s zedEndpointSettings
	if err := json.Unmarshal(clean, &s); err != nil {
		return nil, err
	}
	return newModelEndpointResources(r.MqlRuntime, "zed/"+r.ConfigPath.Data, zedEndpoints(s))
}

// --- Aider ---

// aiderModelPrefixes maps the LiteLLM provider prefix of an Aider model name
// to a provider.
var aiderModelPrefixes = map[string]string{
	"openrouter":       providerOpenRouter,
	"bedrock":          providerAWSBedrock,
	"bedrock_converse": providerAWSBedrock,
	"vertex_ai":        providerGCPVertex,
	"ollama":           providerOllama,
	"ollama_chat":      providerOllama,
	"lm_studio":        providerLMStudio,
	"azure":            providerAzureOpenAI,
	"azure_ai":         providerAzureFoundry,
	"gemini":           providerGoogle,
	"deepseek":         providerDeepSeek,
	"anthropic":        providerAnthropic,
	"openai":           providerOpenAI,
	"groq":             providerGroq,
	"fireworks_ai":     providerFireworks,
	"together_ai":      providerTogether,
	"mistral":          providerMistral,
	"xai":              providerXAI,
	"cerebras":         providerCerebras,
	"github_copilot":   providerGitHubCopilot,
}

// aiderModelProvider returns the provider of an Aider model name: its LiteLLM
// prefix, or for an unprefixed name or alias the vendor its name implies.
func aiderModelProvider(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if prefix, _, ok := strings.Cut(m, "/"); ok {
		if p, ok := aiderModelPrefixes[prefix]; ok {
			return p
		}
	}
	switch {
	case m == "sonnet" || m == "opus" || m == "haiku" || strings.HasPrefix(m, "claude"):
		return providerAnthropic
	case m == "4o" || m == "4" || m == "4-turbo" || m == "35turbo" || m == "35-turbo" ||
		strings.HasPrefix(m, "gpt") || strings.HasPrefix(m, "o1") || strings.HasPrefix(m, "o3") || strings.HasPrefix(m, "o4"):
		return providerOpenAI
	case m == "deepseek" || m == "r1" || strings.HasPrefix(m, "deepseek"):
		return providerDeepSeek
	case m == "flash" || m == "gemini" || strings.HasPrefix(m, "gemini"):
		return providerGoogle
	case m == "grok3" || m == "grok4" || strings.HasPrefix(m, "grok"):
		return providerXAI
	}
	return ""
}

// aiderEndpoints resolves Aider's endpoints from the main, weak and editor
// models of .aider.conf.yml. openai-api-base redirects openai/ models and
// OLLAMA_API_BASE (from set-env) redirects ollama/ models.
func aiderEndpoints(cfg *aiderConfig) []*modelEndpoint {
	set := &modelEndpointSet{}
	setEnv := map[string]string{}
	var entries []string
	switch v := cfg.SetEnv.(type) {
	case string:
		entries = []string{v}
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok {
				entries = append(entries, s)
			}
		}
	}
	for _, e := range entries {
		if k, v, ok := strings.Cut(e, "="); ok {
			setEnv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	models := []struct {
		name      string
		isDefault bool
	}{{cfg.Model, true}, {cfg.WeakModel, false}, {cfg.EditorModel, false}}
	for _, m := range models {
		if m.name == "" {
			continue
		}
		provider := aiderModelProvider(m.name)
		var e modelEndpoint
		switch {
		case provider == providerOpenAI && cfg.OpenAIAPIBase != "":
			e = endpointFromURL(cfg.OpenAIAPIBase, providerOpenAI)
		case provider == providerOllama && setEnv["OLLAMA_API_BASE"] != "":
			e = endpointFromURL(setEnv["OLLAMA_API_BASE"], providerOllama)
		case provider == "":
			e = modelEndpoint{Provider: providerUnknown, Category: endpointUnknown}
		default:
			e = endpointForProvider(provider, setEnv["AWS_REGION"])
		}
		e.Source = endpointSourceConfig
		e = defaultEndpointAuth(e)
		if e.Provider == providerUnknown {
			e.AuthMethod = endpointAuthUnknown
		}
		e.Models = []string{m.name}
		e.IsDefault = m.isDefault
		set.add(e)
	}
	return set.list
}

func (r *mqlAider) modelEndpoints() ([]any, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	return newModelEndpointResources(r.MqlRuntime, "aider/"+r.ConfigPath.Data, aiderEndpoints(cfg))
}

// --- OpenCode ---

type opencodeEndpointConfig struct {
	Model      string `json:"model"`
	SmallModel string `json:"small_model"`
	Provider   map[string]struct {
		Options struct {
			BaseURL string `json:"baseURL"`
			Region  string `json:"region"`
		} `json:"options"`
	} `json:"provider"`
	Agent map[string]struct {
		Model string `json:"model"`
	} `json:"agent"`
	Mode map[string]struct {
		Model string `json:"model"`
	} `json:"mode"`
}

// opencodeProviderIDs maps OpenCode's own provider ids onto provider slugs.
var opencodeProviderIDs = map[string]string{
	"amazon-bedrock":          providerAWSBedrock,
	"google-vertex":           providerGCPVertex,
	"google-vertex-anthropic": providerGCPVertex,
	"azure":                   providerAzureOpenAI,
	"github-copilot":          providerGitHubCopilot,
}

// opencodeEndpoints resolves OpenCode's endpoints from opencode.json: the
// provider/model of `model` (the default), `small_model`, and each agent's
// and mode's model, at the baseURL its provider entry sets.
func opencodeEndpoints(cfg opencodeEndpointConfig) []*modelEndpoint {
	set := &modelEndpointSet{}
	add := func(ref string, isDefault bool) {
		id, model, ok := strings.Cut(ref, "/")
		if !ok || id == "" {
			return
		}
		provider := opencodeProviderIDs[id]
		if provider == "" {
			provider = normalizeProviderName(id)
		}
		conf := cfg.Provider[id]
		var e modelEndpoint
		switch {
		case conf.Options.BaseURL != "":
			e = endpointFromURL(conf.Options.BaseURL, provider)
		case id == "opencode":
			// OpenCode Zen, OpenCode's own model gateway.
			e = endpointFromURL("https://opencode.ai/zen", "")
			e.Category = endpointAggregator
		case provider != "":
			e = endpointForProvider(provider, conf.Options.Region)
		default:
			e = modelEndpoint{Provider: providerUnknown, Category: endpointUnknown}
		}
		e.Source = endpointSourceUser
		e = defaultEndpointAuth(e)
		if e.Provider == providerGitHubCopilot {
			e.AuthMethod = endpointAuthSubscription
		}
		if e.Provider == providerUnknown {
			e.AuthMethod = endpointAuthUnknown
		}
		e.Models = []string{model}
		e.IsDefault = isDefault
		set.add(e)
	}
	add(cfg.Model, true)
	add(cfg.SmallModel, false)
	for _, group := range []map[string]struct {
		Model string `json:"model"`
	}{cfg.Agent, cfg.Mode} {
		names := make([]string, 0, len(group))
		for name := range group {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			add(group[name].Model, false)
		}
	}
	return set.list
}

func (r *mqlOpencode) modelEndpoints() ([]any, error) {
	afs := connectionAfs(r.MqlRuntime)
	var cfg opencodeEndpointConfig
	for _, f := range opencodeConfigFiles(r.ConfigPath.Data) {
		data, err := afs.ReadFile(f)
		if err != nil {
			continue
		}
		clean, err := hujson.Standardize(data)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(clean, &cfg); err != nil {
			return nil, err
		}
		break
	}
	return newModelEndpointResources(r.MqlRuntime, "opencode/"+r.ConfigPath.Data, opencodeEndpoints(cfg))
}

// --- Continue ---

type continueModel struct {
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Provider string   `json:"provider"`
	Model    string   `json:"model"`
	APIBase  string   `json:"apiBase"`
	Region   string   `json:"region"`
	Roles    []string `json:"roles"`
}

type continueEndpointConfig struct {
	Models               []continueModel `json:"models"`
	TabAutocompleteModel *continueModel  `json:"tabAutocompleteModel"`
}

// continueProviderNames maps Continue's provider names that
// normalizeProviderName does not know.
var continueProviderNames = map[string]string{
	"free-trial":     providerUnknown,
	"continue-proxy": providerUnknown,
	"vertexai":       providerGCPVertex,
	"llama.cpp":      providerLlamaCpp,
}

// continueEndpoints resolves Continue's endpoints from config.yaml or the
// legacy config.json: each model's provider at its apiBase. The first chat
// model is the default.
func continueEndpoints(cfg continueEndpointConfig) []*modelEndpoint {
	set := &modelEndpointSet{}
	models := append([]continueModel{}, cfg.Models...)
	if cfg.TabAutocompleteModel != nil {
		models = append(models, *cfg.TabAutocompleteModel)
	}
	defaultSet := false
	for i, m := range models {
		if m.Provider == "" {
			continue
		}
		provider, ok := continueProviderNames[strings.ToLower(m.Provider)]
		if !ok {
			provider = normalizeProviderName(m.Provider)
		}
		var e modelEndpoint
		switch {
		case m.APIBase != "":
			e = endpointFromURL(m.APIBase, provider)
		case provider != "" && provider != providerUnknown:
			e = endpointForProvider(provider, m.Region)
		default:
			e = modelEndpoint{Provider: providerUnknown, Category: endpointUnknown}
		}
		e.Source = endpointSourceUser
		e = defaultEndpointAuth(e)
		if e.Provider == providerUnknown {
			e.AuthMethod = endpointAuthUnknown
		}
		if m.Model != "" {
			e.Models = []string{m.Model}
		}
		isChat := len(m.Roles) == 0 || containsString(m.Roles, "chat")
		isAutocomplete := i >= len(cfg.Models)
		if !defaultSet && isChat && !isAutocomplete {
			e.IsDefault = true
			defaultSet = true
		}
		set.add(e)
	}
	return set.list
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (r *mqlContinuedev) modelEndpoints() ([]any, error) {
	afs := connectionAfs(r.MqlRuntime)
	var cfg continueEndpointConfig
	if data, err := afs.ReadFile(filepath.Join(r.ConfigPath.Data, "config.yaml")); err == nil {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
	} else if data, err := afs.ReadFile(filepath.Join(r.ConfigPath.Data, "config.json")); err == nil {
		clean, err := hujson.Standardize(data)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(clean, &cfg); err != nil {
			return nil, err
		}
	}
	return newModelEndpointResources(r.MqlRuntime, "continuedev/"+r.ConfigPath.Data, continueEndpoints(cfg))
}
