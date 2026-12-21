// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestClassifyModelHost(t *testing.T) {
	cases := []struct {
		host                       string
		provider, region, category string
	}{
		{"api.anthropic.com", providerAnthropic, "", endpointFirstParty},
		{"API.OpenAI.com:443", providerOpenAI, "", endpointFirstParty},
		{"bedrock-runtime.eu-central-1.amazonaws.com", providerAWSBedrock, "eu-central-1", endpointCloud},
		{"bedrock-runtime-fips.us-gov-west-1.amazonaws.com", providerAWSBedrock, "us-gov-west-1", endpointCloud},
		{"us-east5-aiplatform.googleapis.com", providerGCPVertex, "us-east5", endpointCloud},
		{"aiplatform.googleapis.com", providerGCPVertex, "global", endpointCloud},
		{"myres.services.ai.azure.com", providerAzureFoundry, "", endpointCloud},
		{"corp.openai.azure.com", providerAzureOpenAI, "", endpointCloud},
		{"openrouter.ai", providerOpenRouter, "", endpointAggregator},
		{"api.z.ai", providerZAI, "", endpointFirstParty},
		{"localhost:11434", providerOllama, "", endpointLocal},
		{"127.0.0.1:1234", providerLMStudio, "", endpointLocal},
		{"[::1]:4000", providerLiteLLM, "", endpointLocal},
		// A loopback host on a port no runtime defaults to is local, provider unknown.
		{"localhost:9999", "", "", endpointLocal},
		// Unrecognized hosts are left to the caller (custom).
		{"llm-gateway.corp.example", "", "", ""},
		{"10.1.2.3:8080", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			p, r, cat := classifyModelHost(c.host)
			assert.Equal(t, c.provider, p)
			assert.Equal(t, c.region, r)
			assert.Equal(t, c.category, cat)
		})
	}
}

func TestEndpointFromURL(t *testing.T) {
	e := endpointFromURL("https://user:secret@llm-gateway.corp.example/v1/anthropic?key=abc#frag", "")
	assert.Equal(t, "https://llm-gateway.corp.example/v1/anthropic", e.URL, "credentials, query and fragment are removed")
	assert.Equal(t, "llm-gateway.corp.example", e.Host)
	assert.Equal(t, providerCustom, e.Provider)
	assert.Equal(t, endpointCustom, e.Category)

	// A configuration that names a vendor but points at another host is that host.
	e = endpointFromURL("https://proxy.corp.example", providerOpenAI)
	assert.Equal(t, providerCustom, e.Provider)

	// OLLAMA_HOST takes a bare host:port.
	e = endpointFromURL("127.0.0.1:11434", "")
	assert.Equal(t, providerOllama, e.Provider)
	assert.Equal(t, endpointLocal, e.Category)
	assert.Equal(t, "", e.URL)

	// A local runtime on a non-default port keeps the provider its config names.
	e = endpointFromURL("http://localhost:8081/v1", providerLlamaCpp)
	assert.Equal(t, providerLlamaCpp, e.Provider)
	assert.Equal(t, endpointLocal, e.Category)

	// A cloud service drops its regional host and keeps the region.
	e = endpointFromURL("https://bedrock-runtime.eu-west-1.amazonaws.com", "")
	assert.Equal(t, providerAWSBedrock, e.Provider)
	assert.Equal(t, "", e.Host)
	assert.Equal(t, "eu-west-1", e.Region)
	assert.Equal(t, "eu", e.Geography)
}

func TestModelIDService(t *testing.T) {
	cases := []struct {
		model                       string
		provider, region, geography string
	}{
		{"eu.anthropic.claude-sonnet-4-5-20250929-v1:0", providerAWSBedrock, "", "eu"},
		{"global.anthropic.claude-opus-4-5-20251101-v1:0", providerAWSBedrock, "", "global"},
		{"us.anthropic.claude-haiku-4-5-20251001-v1:0", providerAWSBedrock, "", "us"},
		{"anthropic.claude-3-5-sonnet-20240620-v1:0", providerAWSBedrock, "", ""},
		{"arn:aws:bedrock:eu-central-1:123456789012:inference-profile/eu.anthropic.claude-sonnet-4-5-20250929-v1:0", providerAWSBedrock, "eu-central-1", "eu"},
		{"claude-sonnet-4-5@20250929", providerGCPVertex, "", ""},
		{"claude-sonnet-4-5-20250929", "", "", ""},
		{"anthropic/claude-sonnet-4.5", "", "", ""},
		{"gpt-5.3-codex", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.model, func(t *testing.T) {
			p, r, g := modelIDService(c.model)
			assert.Equal(t, c.provider, p)
			assert.Equal(t, c.region, r)
			assert.Equal(t, c.geography, g)
		})
	}
}

// byProvider indexes endpoints by provider for assertions; a provider listed
// twice fails the test.
func byProvider(t *testing.T, eps []*modelEndpoint) map[string]*modelEndpoint {
	t.Helper()
	out := map[string]*modelEndpoint{}
	for _, e := range eps {
		_, dup := out[e.Provider+"|"+e.Region]
		require.False(t, dup, "endpoint %s|%s listed twice", e.Provider, e.Region)
		out[e.Provider+"|"+e.Region] = e
	}
	return out
}

func TestClaudeCodeEndpoints(t *testing.T) {
	t.Run("claude.ai login without configuration", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			hasOAuthAccount: true,
			userModel:       "opus",
			observedModels:  []string{"claude-opus-4-5-20251101"},
		})
		require.Len(t, eps, 1)
		e := eps[0]
		assert.Equal(t, providerAnthropic, e.Provider)
		assert.Equal(t, endpointFirstParty, e.Category)
		assert.Equal(t, "api.anthropic.com", e.Host)
		assert.Equal(t, endpointAuthSubscription, e.AuthMethod)
		assert.Equal(t, endpointSourceDefault, e.Source)
		assert.True(t, e.IsDefault)
		assert.Equal(t, []string{"opus", "claude-opus-4-5-20251101"}, e.Models)
	})

	t.Run("OpenRouter base URL in user settings", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			userEnv: map[string]string{
				"ANTHROPIC_BASE_URL":   "https://openrouter.ai/api",
				"ANTHROPIC_AUTH_TOKEN": "sk-or-v1-secret",
				"ANTHROPIC_MODEL":      "anthropic/claude-sonnet-4.5",
			},
		})
		require.Len(t, eps, 1)
		e := eps[0]
		assert.Equal(t, providerOpenRouter, e.Provider)
		assert.Equal(t, endpointAggregator, e.Category)
		assert.Equal(t, "https://openrouter.ai/api", e.URL)
		assert.Equal(t, endpointSourceUser, e.Source)
		assert.Equal(t, endpointAuthAPIKey, e.AuthMethod)
		assert.Equal(t, []string{"anthropic/claude-sonnet-4.5"}, e.Models)
	})

	t.Run("managed Bedrock overrides the user's base URL; fast model in its own region", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			managedEnv: map[string]string{
				"CLAUDE_CODE_USE_BEDROCK":               "1",
				"AWS_REGION":                            "eu-central-1",
				"ANTHROPIC_MODEL":                       "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
				"ANTHROPIC_SMALL_FAST_MODEL":            "us.anthropic.claude-haiku-4-5-20251001-v1:0",
				"ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "us-east-1",
			},
			userEnv: map[string]string{"ANTHROPIC_BASE_URL": "https://openrouter.ai/api"},
		})
		m := byProvider(t, eps)
		require.Len(t, m, 2)
		main := m[providerAWSBedrock+"|eu-central-1"]
		require.NotNil(t, main)
		assert.Equal(t, endpointSourceManaged, main.Source)
		assert.Equal(t, "eu", main.Geography)
		assert.Equal(t, endpointAuthCloudCredentials, main.AuthMethod)
		assert.True(t, main.IsDefault)
		assert.Equal(t, []string{"eu.anthropic.claude-sonnet-4-5-20250929-v1:0"}, main.Models)
		fast := m[providerAWSBedrock+"|us-east-1"]
		require.NotNil(t, fast)
		assert.False(t, fast.IsDefault)
		assert.Equal(t, []string{"us.anthropic.claude-haiku-4-5-20251001-v1:0"}, fast.Models)
	})

	t.Run("Bedrock behind a gateway is the gateway", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			userEnv: map[string]string{
				"CLAUDE_CODE_USE_BEDROCK":    "true",
				"ANTHROPIC_BEDROCK_BASE_URL": "https://llm-gateway.corp.example/bedrock",
			},
		})
		require.Len(t, eps, 1)
		assert.Equal(t, providerCustom, eps[0].Provider)
		assert.Equal(t, "llm-gateway.corp.example", eps[0].Host)
	})

	t.Run("Vertex and Foundry", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			userEnv: map[string]string{"CLAUDE_CODE_USE_VERTEX": "1", "CLOUD_ML_REGION": "europe-west1"},
		})
		require.Len(t, eps, 1)
		assert.Equal(t, providerGCPVertex, eps[0].Provider)
		assert.Equal(t, "europe-west1", eps[0].Region)
		assert.Equal(t, "eu", eps[0].Geography)

		eps = claudeCodeEndpoints(claudeEndpointInputs{
			userEnv: map[string]string{"CLAUDE_CODE_USE_FOUNDRY": "1", "ANTHROPIC_FOUNDRY_RESOURCE": "acme-ai"},
		})
		require.Len(t, eps, 1)
		assert.Equal(t, providerAzureFoundry, eps[0].Provider)
		assert.Equal(t, "https://acme-ai.services.ai.azure.com/anthropic", eps[0].URL)
	})

	t.Run("shell-exported base URL of a running process, below settings", func(t *testing.T) {
		in := claudeEndpointInputs{
			hasOAuthAccount: true,
			processEnvs: []map[string]string{
				{"ANTHROPIC_BASE_URL": "http://localhost:4000", "ANTHROPIC_AUTH_TOKEN": presenceMarker},
			},
		}
		eps := claudeCodeEndpoints(in)
		require.Len(t, eps, 1)
		assert.Equal(t, providerLiteLLM, eps[0].Provider)
		assert.Equal(t, endpointLocal, eps[0].Category)
		assert.Equal(t, endpointSourceProcess, eps[0].Source)
		assert.Equal(t, endpointAuthAPIKey, eps[0].AuthMethod)

		in.userEnv = map[string]string{"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}
		eps = claudeCodeEndpoints(in)
		require.Len(t, eps, 1)
		assert.Equal(t, providerAnthropic, eps[0].Provider, "settings env wins over the shell")
		assert.Equal(t, endpointSourceUser, eps[0].Source)
	})

	t.Run("a model Anthropic does not serve is observed elsewhere", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			hasOAuthAccount: true,
			observedModels:  []string{"claude-sonnet-4-5-20250929", "glm-4.6"},
		})
		require.Len(t, eps, 2)
		assert.Equal(t, providerAnthropic, eps[0].Provider)
		assert.Equal(t, []string{"claude-sonnet-4-5-20250929"}, eps[0].Models)
		assert.Equal(t, providerUnknown, eps[1].Provider)
		assert.Equal(t, endpointSourceObserved, eps[1].Source)
		assert.Equal(t, []string{"glm-4.6"}, eps[1].Models)
	})

	t.Run("no evidence is not first-party", func(t *testing.T) {
		assert.Empty(t, claudeCodeEndpoints(claudeEndpointInputs{}))
		eps := claudeCodeEndpoints(claudeEndpointInputs{observedModels: []string{"claude-sonnet-4-5-20250929"}})
		require.Len(t, eps, 1)
		assert.Equal(t, providerUnknown, eps[0].Provider)
		assert.Equal(t, endpointSourceObserved, eps[0].Source)
	})

	t.Run("Bedrock usage on a subscription host is a second endpoint", func(t *testing.T) {
		eps := claudeCodeEndpoints(claudeEndpointInputs{
			hasOAuthAccount: true,
			observedModels:  []string{"eu.anthropic.claude-sonnet-4-5-20250929-v1:0"},
		})
		m := byProvider(t, eps)
		require.Len(t, m, 2)
		b := m[providerAWSBedrock+"|"]
		require.NotNil(t, b)
		assert.Equal(t, endpointSourceObserved, b.Source)
		assert.Equal(t, "eu", b.Geography)
	})
}

func TestCodexEndpoints(t *testing.T) {
	parse := func(t *testing.T, s string) *codexConfig {
		var cfg codexConfig
		_, err := toml.Decode(s, &cfg)
		require.NoError(t, err)
		return &cfg
	}

	t.Run("ChatGPT login", func(t *testing.T) {
		eps := codexEndpoints(codexEndpointInputs{
			cfg:            parse(t, `model = "gpt-5.3-codex"`),
			authMode:       "chatgpt",
			observedModels: []string{"gpt-5.3-codex", "gpt-5.2"},
		})
		require.Len(t, eps, 1)
		e := eps[0]
		assert.Equal(t, providerOpenAI, e.Provider)
		assert.Equal(t, "chatgpt.com", e.Host)
		assert.Equal(t, endpointAuthSubscription, e.AuthMethod)
		assert.Equal(t, endpointSourceDefault, e.Source)
		assert.Equal(t, []string{"gpt-5.3-codex", "gpt-5.2"}, e.Models)
	})

	t.Run("custom provider and profiles", func(t *testing.T) {
		eps := codexEndpoints(codexEndpointInputs{
			cfg: parse(t, `
model = "anthropic/claude-sonnet-4.5"
model_provider = "openrouter"
profile = "work"

[model_providers.openrouter]
name = "OpenRouter"
base_url = "https://openrouter.ai/api/v1"
env_key = "OPENROUTER_API_KEY"

[model_providers.corp]
name = "Corp"
base_url = "https://llm.corp.example/v1"

[profiles.work]
model = "gpt-5.3-codex"
model_provider = "corp"

[profiles.local]
model = "gpt-oss:20b"
model_provider = "oss"
`),
		})
		require.Len(t, eps, 3)
		assert.Equal(t, providerCustom, eps[0].Provider, "the active profile's provider is the default")
		assert.Equal(t, "llm.corp.example", eps[0].Host)
		assert.True(t, eps[0].IsDefault)
		assert.Equal(t, []string{"gpt-5.3-codex"}, eps[0].Models)
		assert.Equal(t, providerOpenRouter, eps[1].Provider, "the top level shadowed by the profile")
		assert.Equal(t, endpointAuthAPIKey, eps[1].AuthMethod)
		assert.False(t, eps[1].IsDefault)
		assert.Equal(t, []string{"anthropic/claude-sonnet-4.5"}, eps[1].Models)
		assert.Equal(t, providerOllama, eps[2].Provider)
		assert.Equal(t, endpointAuthNone, eps[2].AuthMethod)
	})

	t.Run("OPENAI_BASE_URL of a running process", func(t *testing.T) {
		eps := codexEndpoints(codexEndpointInputs{
			cfg:         parse(t, ``),
			processEnvs: []map[string]string{{"OPENAI_BASE_URL": "https://api.together.xyz/v1"}},
		})
		require.Len(t, eps, 1)
		assert.Equal(t, providerTogether, eps[0].Provider)
		assert.Equal(t, endpointSourceProcess, eps[0].Source)
	})
}

func TestGeminiEndpoints(t *testing.T) {
	eps := geminiEndpoints(geminiEndpointInputs{authType: "oauth-personal", model: "gemini-2.5-pro"})
	require.Len(t, eps, 1)
	assert.Equal(t, providerGoogle, eps[0].Provider)
	assert.Equal(t, "cloudcode-pa.googleapis.com", eps[0].Host)
	assert.Equal(t, endpointAuthSubscription, eps[0].AuthMethod)

	eps = geminiEndpoints(geminiEndpointInputs{
		authType: "vertex-ai",
		dotEnv:   map[string]string{"GOOGLE_CLOUD_LOCATION": "europe-west4"},
	})
	require.Len(t, eps, 1)
	assert.Equal(t, providerGCPVertex, eps[0].Provider)
	assert.Equal(t, "europe-west4", eps[0].Region)

	eps = geminiEndpoints(geminiEndpointInputs{
		authType:    "gemini-api-key",
		processEnvs: []map[string]string{{"GOOGLE_GEMINI_BASE_URL": "https://llm-gateway.corp.example"}},
	})
	require.Len(t, eps, 1)
	assert.Equal(t, providerCustom, eps[0].Provider)
	assert.Equal(t, endpointSourceProcess, eps[0].Source)

	assert.Empty(t, geminiEndpoints(geminiEndpointInputs{}))
}

func TestGooseEndpoints(t *testing.T) {
	eps := gooseEndpoints(map[string]any{
		"GOOSE_PROVIDER":      "ollama",
		"GOOSE_MODEL":         "qwen3-coder",
		"OLLAMA_HOST":         "gpu-box.corp.example:11434",
		"GOOSE_LEAD_PROVIDER": "aws_bedrock",
		"GOOSE_LEAD_MODEL":    "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
		"AWS_REGION":          "eu-west-1",
	})
	require.Len(t, eps, 2)
	assert.Equal(t, providerCustom, eps[0].Provider, "an Ollama on another host is not local")
	assert.Equal(t, "gpu-box.corp.example:11434", eps[0].Host)
	assert.True(t, eps[0].IsDefault)
	assert.Equal(t, providerAWSBedrock, eps[1].Provider)
	assert.Equal(t, "eu-west-1", eps[1].Region)
	assert.Equal(t, endpointAuthCloudCredentials, eps[1].AuthMethod)
}

func TestZedEndpoints(t *testing.T) {
	s := zedEndpointSettings{}
	s.Agent.DefaultModel = zedModelRef{Provider: "zed.dev", Model: "claude-sonnet-4-5"}
	s.Agent.CommitMessageModel = zedModelRef{Provider: "ollama", Model: "llama3.2"}
	s.Agent.InlineAssistantModel = zedModelRef{Provider: "openai", Model: "gpt-5"}
	eps := zedEndpoints(zedEndpointSettings{
		Agent:          s.Agent,
		LanguageModels: map[string]json.RawMessage{"openai": json.RawMessage(`{"api_url":"https://llm.corp.example/v1"}`)},
	})
	require.Len(t, eps, 3)
	assert.Equal(t, providerZed, eps[0].Provider)
	assert.Equal(t, endpointAuthSubscription, eps[0].AuthMethod)
	assert.True(t, eps[0].IsDefault)
	assert.Equal(t, providerCustom, eps[1].Provider)
	assert.Equal(t, "llm.corp.example", eps[1].Host)
	assert.Equal(t, providerOllama, eps[2].Provider)
	assert.Equal(t, endpointLocal, eps[2].Category)
}

func TestAiderEndpoints(t *testing.T) {
	cfg, err := parseAiderConfig([]byte(`
model: openrouter/anthropic/claude-sonnet-4.5
weak-model: ollama_chat/qwen2.5-coder
editor-model: sonnet
set-env:
  - OLLAMA_API_BASE=http://127.0.0.1:11434
`), ".aider.conf.yml")
	require.NoError(t, err)
	eps := aiderEndpoints(cfg)
	require.Len(t, eps, 3)
	assert.Equal(t, providerOpenRouter, eps[0].Provider)
	assert.True(t, eps[0].IsDefault)
	assert.Equal(t, providerOllama, eps[1].Provider)
	assert.Equal(t, endpointAuthNone, eps[1].AuthMethod)
	assert.Equal(t, providerAnthropic, eps[2].Provider)
}

func TestOpencodeEndpoints(t *testing.T) {
	var cfg opencodeEndpointConfig
	require.NoError(t, json.Unmarshal([]byte(`{
  "model": "amazon-bedrock/eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "small_model": "opencode/gpt-5-nano",
  "provider": {"amazon-bedrock": {"options": {"region": "eu-central-1"}}},
  "agent": {"review": {"model": "lmstudio/qwen3-coder"}}
}`), &cfg))
	eps := opencodeEndpoints(cfg)
	require.Len(t, eps, 3)
	assert.Equal(t, providerAWSBedrock, eps[0].Provider)
	assert.Equal(t, "eu-central-1", eps[0].Region)
	assert.True(t, eps[0].IsDefault)
	assert.Equal(t, "opencode.ai", eps[1].Host)
	assert.Equal(t, endpointAggregator, eps[1].Category)
	assert.Equal(t, providerLMStudio, eps[2].Provider)
}

func TestContinueEndpoints(t *testing.T) {
	var cfg continueEndpointConfig
	require.NoError(t, yaml.Unmarshal([]byte(`
models:
  - name: Autocomplete
    provider: ollama
    model: qwen2.5-coder:1.5b
    roles: [autocomplete]
  - name: Claude
    provider: anthropic
    model: claude-sonnet-4-5
    roles: [chat, edit]
  - name: Corp
    provider: openai
    model: gpt-5
    apiBase: https://llm.corp.example/v1
`), &cfg))
	eps := continueEndpoints(cfg)
	require.Len(t, eps, 3)
	assert.Equal(t, providerOllama, eps[0].Provider)
	assert.False(t, eps[0].IsDefault, "an autocomplete-only model is not the default")
	assert.Equal(t, providerAnthropic, eps[1].Provider)
	assert.True(t, eps[1].IsDefault)
	assert.Equal(t, providerCustom, eps[2].Provider)
}

func TestParseEnviron(t *testing.T) {
	env := parseEnviron([]byte("HOME=/Users/dev\x00ANTHROPIC_BASE_URL=https://openrouter.ai/api\x00ANTHROPIC_API_KEY=sk-ant-secret\x00PATH=/usr/bin\x00GITHUB_TOKEN=ghp_x\x00"))
	assert.Equal(t, map[string]string{
		"HOME":               "/Users/dev",
		"ANTHROPIC_BASE_URL": "https://openrouter.ai/api",
		"ANTHROPIC_API_KEY":  presenceMarker,
	}, env, "credentials keep only their presence; other variables are dropped")
}

func TestEnvBelongsTo(t *testing.T) {
	assert.True(t, envBelongsTo(map[string]string{"HOME": "/home/dev"}, "/home/dev/.claude", "CLAUDE_CONFIG_DIR"))
	assert.False(t, envBelongsTo(map[string]string{"HOME": "/home/other"}, "/home/dev/.claude", "CLAUDE_CONFIG_DIR"))
	assert.False(t, envBelongsTo(map[string]string{"HOME": "/home/dev2"}, "/home/dev/.claude", ""), "a home that only shares a prefix is another user's")
	assert.True(t, envBelongsTo(map[string]string{"HOME": "/home/dev", "CLAUDE_CONFIG_DIR": "/srv/claude/"}, "/srv/claude", "CLAUDE_CONFIG_DIR"))
	assert.True(t, envBelongsTo(map[string]string{}, "/home/dev/.claude", ""))
}

func TestParseProcArgs2(t *testing.T) {
	// argc=2, executable path, padding, two arguments, environment, then the
	// apple strings macOS appends after an empty string.
	buf := []byte{2, 0, 0, 0}
	buf = append(buf, "/usr/local/bin/claude\x00\x00\x00\x00claude\x00--resume\x00HOME=/Users/dev\x00ANTHROPIC_BASE_URL=https://openrouter.ai/api\x00\x00executable_path=/usr/local/bin/claude\x00"...)
	env := parseEnviron(parseProcArgs2(buf))
	assert.Equal(t, map[string]string{"HOME": "/Users/dev", "ANTHROPIC_BASE_URL": "https://openrouter.ai/api"}, env)
}
