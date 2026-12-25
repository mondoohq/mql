// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"net/url"
	"regexp"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Categories of a model endpoint. The category describes who runs the
// endpoint relative to the models it serves; whether one is acceptable is a
// policy decision, not the provider's.
const (
	// endpointFirstParty is a model vendor's own API (api.anthropic.com,
	// api.openai.com, the Gemini API).
	endpointFirstParty = "first-party"
	// endpointCloud is a hyperscaler's model service (Bedrock, Vertex AI,
	// Azure AI Foundry, Azure OpenAI).
	endpointCloud = "cloud"
	// endpointAggregator is a service that resells or hosts other vendors'
	// models (OpenRouter, Together, Groq).
	endpointAggregator = "aggregator"
	// endpointLocal is a model runtime on the same host (Ollama, LM Studio).
	endpointLocal = "local"
	// endpointCustom is a host that is none of the above: a corporate gateway,
	// a self-hosted proxy, or an unrecognized service.
	endpointCustom = "custom"
	// endpointUnknown means the endpoint could not be determined.
	endpointUnknown = "unknown"
)

// How an agent authenticates to an endpoint.
const (
	endpointAuthSubscription     = "subscription"
	endpointAuthAPIKey           = "api-key"
	endpointAuthAPIKeyHelper     = "api-key-helper"
	endpointAuthCloudCredentials = "cloud-credentials"
	endpointAuthNone             = "none"
	endpointAuthUnknown          = "unknown"
)

// Where an endpoint was found, in the order a higher one wins.
const (
	endpointSourceManaged  = "managed-settings"
	endpointSourceUser     = "user-settings"
	endpointSourceProject  = "project-settings"
	endpointSourceConfig   = "config"
	endpointSourceProcess  = "process-env"
	endpointSourceObserved = "observed"
	endpointSourceDefault  = "default"
)

// Provider slugs. The list is closed: a provider outside it is reported as
// endpointProviderCustom, with its host.
const (
	providerAnthropic     = "anthropic"
	providerOpenAI        = "openai"
	providerGoogle        = "google"
	providerAWSBedrock    = "aws-bedrock"
	providerGCPVertex     = "gcp-vertex"
	providerAzureFoundry  = "azure-foundry"
	providerAzureOpenAI   = "azure-openai"
	providerGitHubCopilot = "github-copilot"
	providerZed           = "zed"
	providerOpenRouter    = "openrouter"
	providerTogether      = "together"
	providerGroq          = "groq"
	providerFireworks     = "fireworks"
	providerDeepSeek      = "deepseek"
	providerMoonshot      = "moonshot"
	providerZAI           = "zai"
	providerMistral       = "mistral"
	providerXAI           = "xai"
	providerCerebras      = "cerebras"
	providerOllama        = "ollama"
	providerLMStudio      = "lmstudio"
	providerLlamaCpp      = "llamacpp"
	providerVLLM          = "vllm"
	providerLiteLLM       = "litellm"
	providerCustom        = "custom"
	providerUnknown       = "unknown"
)

// providerCategories maps each provider slug to its category. Providers
// whose category depends on the host (litellm, custom) are classified by
// host instead.
var providerCategories = map[string]string{
	providerAnthropic:     endpointFirstParty,
	providerOpenAI:        endpointFirstParty,
	providerGoogle:        endpointFirstParty,
	providerGitHubCopilot: endpointFirstParty,
	providerZed:           endpointFirstParty,
	providerDeepSeek:      endpointFirstParty,
	providerMoonshot:      endpointFirstParty,
	providerZAI:           endpointFirstParty,
	providerMistral:       endpointFirstParty,
	providerXAI:           endpointFirstParty,
	providerAWSBedrock:    endpointCloud,
	providerGCPVertex:     endpointCloud,
	providerAzureFoundry:  endpointCloud,
	providerAzureOpenAI:   endpointCloud,
	providerOpenRouter:    endpointAggregator,
	providerTogether:      endpointAggregator,
	providerGroq:          endpointAggregator,
	providerFireworks:     endpointAggregator,
	providerCerebras:      endpointAggregator,
	providerOllama:        endpointLocal,
	providerLMStudio:      endpointLocal,
	providerLlamaCpp:      endpointLocal,
	providerVLLM:          endpointLocal,
	providerUnknown:       endpointUnknown,
}

// isCloudModelService reports whether a provider is a cloud service, which
// is identified by the provider and region rather than by a host.
func isCloudModelService(provider string) bool {
	return providerCategories[provider] == endpointCloud
}

// providerDefaultHosts are the hosts an agent reaches when it selects a
// provider without a base URL. Cloud services have none: their host depends on
// the region.
var providerDefaultHosts = map[string]string{
	providerAnthropic:     "api.anthropic.com",
	providerOpenAI:        "api.openai.com",
	providerGoogle:        "generativelanguage.googleapis.com",
	providerGitHubCopilot: "api.githubcopilot.com",
	providerOpenRouter:    "openrouter.ai",
	providerTogether:      "api.together.xyz",
	providerGroq:          "api.groq.com",
	providerFireworks:     "api.fireworks.ai",
	providerDeepSeek:      "api.deepseek.com",
	providerMoonshot:      "api.moonshot.ai",
	providerZAI:           "api.z.ai",
	providerMistral:       "api.mistral.ai",
	providerXAI:           "api.x.ai",
	providerCerebras:      "api.cerebras.ai",
	providerOllama:        "localhost:11434",
	providerLMStudio:      "localhost:1234",
}

// knownModelHosts maps exact public hosts to their provider.
var knownModelHosts = map[string]string{
	"api.anthropic.com":                 providerAnthropic,
	"api.openai.com":                    providerOpenAI,
	"chatgpt.com":                       providerOpenAI,
	"generativelanguage.googleapis.com": providerGoogle,
	"cloudcode-pa.googleapis.com":       providerGoogle,
	"api.githubcopilot.com":             providerGitHubCopilot,
	"api.individual.githubcopilot.com":  providerGitHubCopilot,
	"api.business.githubcopilot.com":    providerGitHubCopilot,
	"api.enterprise.githubcopilot.com":  providerGitHubCopilot,
	"openrouter.ai":                     providerOpenRouter,
	"api.together.xyz":                  providerTogether,
	"api.together.ai":                   providerTogether,
	"api.groq.com":                      providerGroq,
	"api.fireworks.ai":                  providerFireworks,
	"api.deepseek.com":                  providerDeepSeek,
	"api.moonshot.ai":                   providerMoonshot,
	"api.moonshot.cn":                   providerMoonshot,
	"api.z.ai":                          providerZAI,
	"open.bigmodel.cn":                  providerZAI,
	"api.mistral.ai":                    providerMistral,
	"api.x.ai":                          providerXAI,
	"api.cerebras.ai":                   providerCerebras,
}

// localRuntimePorts maps the default port of a local model runtime to its
// provider, for an endpoint on a loopback address.
var localRuntimePorts = map[string]string{
	"11434": providerOllama,
	"1234":  providerLMStudio,
	"8000":  providerVLLM,
	"4000":  providerLiteLLM,
}

var (
	// bedrockHostPattern matches bedrock-runtime.<region>.amazonaws.com and its
	// FIPS and control-plane variants.
	bedrockHostPattern = regexp.MustCompile(`^bedrock(?:-runtime)?(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$`)
	// vertexHostPattern matches <region>-aiplatform.googleapis.com.
	vertexHostPattern = regexp.MustCompile(`^([a-z0-9-]+)-aiplatform\.googleapis\.com$`)
	// bedrockProfilePattern matches a Bedrock cross-region inference profile
	// prefix, such as us. in us.anthropic.claude-sonnet-4-5-20250929-v1:0.
	bedrockProfilePattern = regexp.MustCompile(`^(us-gov|us|eu|apac|jp|au|ca|global)\.[a-z0-9-]+\.`)
	// bedrockModelPattern matches a Bedrock foundation model id, such as
	// anthropic.claude-3-5-sonnet-20240620-v1:0, or a Bedrock ARN.
	bedrockModelPattern = regexp.MustCompile(`^(?:arn:aws[a-z-]*:bedrock:([a-z0-9-]+):.*|(?:anthropic|amazon|meta|mistral|cohere|ai21|deepseek|qwen|openai|writer)\.[a-z0-9-]+.*-v\d+(?::\d+)?)$`)
	// vertexModelPattern matches a Vertex AI model id with a version suffix,
	// such as claude-sonnet-4-5@20250929.
	vertexModelPattern = regexp.MustCompile(`^[a-z0-9.-]+@(?:\d{8}|default|latest)$`)
)

// modelEndpoint is one endpoint an agent sends model requests to.
type modelEndpoint struct {
	Provider   string
	Category   string
	URL        string
	Host       string
	Region     string
	Geography  string
	AuthMethod string
	Source     string
	Models     []string
	IsDefault  bool
}

// key identifies an endpoint within one agent: a cloud service by provider and
// region, any other endpoint by provider and host.
func (e *modelEndpoint) key() string {
	if isCloudModelService(e.Provider) {
		return e.Provider + "|" + e.Region
	}
	return e.Provider + "|" + e.Host
}

func (e *modelEndpoint) addModels(models ...string) {
	for _, m := range models {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		dup := false
		for _, have := range e.Models {
			if have == m {
				dup = true
				break
			}
		}
		if !dup {
			e.Models = append(e.Models, m)
		}
	}
}

// endpointFromURL builds an endpoint from a configured base URL. The URL keeps
// its scheme, host and path; credentials and the query are removed. provider
// is a hint used when the host is not recognized, for example the provider a
// configuration file names; empty for none.
func endpointFromURL(raw, provider string) modelEndpoint {
	e := modelEndpoint{Provider: provider}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		// A bare host:port, as OLLAMA_HOST takes.
		u, err = url.Parse("http://" + strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			e.classify()
			return e
		}
	} else {
		e.URL = sanitizeEndpointURL(u)
	}
	e.Host = strings.ToLower(u.Host)
	e.classify()
	return e
}

// endpointForProvider builds an endpoint for a provider selected without a
// base URL: its default host, or for a cloud service the region.
func endpointForProvider(provider, region string) modelEndpoint {
	e := modelEndpoint{Provider: provider, Region: region}
	if host, ok := providerDefaultHosts[provider]; ok {
		e.Host = host
	}
	e.classify()
	return e
}

// sanitizeEndpointURL returns scheme://host/path with credentials, query and
// fragment removed.
func sanitizeEndpointURL(u *url.URL) string {
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return clean.String()
}

// classify fills Provider, Category, Region and Geography from the host and
// the provider hint. A recognized host decides the provider; otherwise a
// loopback host is local and any other host custom, unless the hint names a
// provider that the host does not contradict.
func (e *modelEndpoint) classify() {
	hint := e.Provider
	if e.Host != "" {
		provider, region, category := classifyModelHost(e.Host)
		switch {
		case provider != "":
			e.Provider = provider
			if region != "" {
				e.Region = region
			}
			e.Category = category
		case category == endpointLocal:
			e.Category = endpointLocal
			if providerCategories[hint] != endpointLocal {
				e.Provider = providerCustom
			}
		default:
			// An unrecognized public or private host: a gateway or proxy, even
			// when the configuration calls it by a vendor's name.
			e.Provider = providerCustom
			e.Category = endpointCustom
		}
	}
	if e.Provider == "" {
		e.Provider = providerUnknown
	}
	if e.Category == "" {
		if c, ok := providerCategories[e.Provider]; ok {
			e.Category = c
		} else {
			e.Category = endpointCustom
		}
	}
	if isCloudModelService(e.Provider) {
		// A cloud service is identified by provider and region; its regional
		// host adds nothing.
		e.Host = ""
	}
	if e.Geography == "" {
		e.Geography = regionGeography(e.Region)
	}
}

// classifyModelHost returns the provider, region and category of a host[:port].
// provider is empty for a host that is not recognized; category is then local
// for a loopback host and empty otherwise.
func classifyModelHost(hostport string) (provider, region, category string) {
	host, port := splitHostPortLoose(strings.ToLower(hostport))
	if p, ok := knownModelHosts[host]; ok {
		return p, "", providerCategories[p]
	}
	if m := bedrockHostPattern.FindStringSubmatch(host); m != nil {
		return providerAWSBedrock, m[1], endpointCloud
	}
	if host == "aiplatform.googleapis.com" {
		return providerGCPVertex, "global", endpointCloud
	}
	if m := vertexHostPattern.FindStringSubmatch(host); m != nil {
		return providerGCPVertex, m[1], endpointCloud
	}
	switch {
	case strings.HasSuffix(host, ".services.ai.azure.com"):
		return providerAzureFoundry, "", endpointCloud
	case strings.HasSuffix(host, ".openai.azure.com"), strings.HasSuffix(host, ".cognitiveservices.azure.com"):
		return providerAzureOpenAI, "", endpointCloud
	case strings.HasSuffix(host, ".githubcopilot.com"):
		return providerGitHubCopilot, "", endpointFirstParty
	case strings.HasSuffix(host, ".openrouter.ai"):
		return providerOpenRouter, "", endpointAggregator
	}
	if isLoopbackHost(host) {
		if p, ok := localRuntimePorts[port]; ok {
			return p, "", endpointLocal
		}
		return "", "", endpointLocal
	}
	return "", "", ""
}

// splitHostPortLoose splits host:port, accepting a host without a port and a
// bracketed IPv6 address.
func splitHostPortLoose(hostport string) (host, port string) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	return strings.Trim(hostport, "[]"), ""
}

// isLoopbackHost reports whether a host names the local machine.
func isLoopbackHost(host string) bool {
	switch host {
	case "localhost", "localhost.localdomain", "host.docker.internal", "0.0.0.0", "::":
		return true
	}
	if strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// regionGeography maps a cloud region to a coarse geography: us, eu, apac or
// global. Empty for a region outside those or an unknown one.
func regionGeography(region string) string {
	r := strings.ToLower(region)
	switch {
	case r == "":
		return ""
	case r == "global":
		return "global"
	case strings.HasPrefix(r, "us-"), strings.HasPrefix(r, "northamerica-"):
		return "us"
	case strings.HasPrefix(r, "eu-"), strings.HasPrefix(r, "europe-"):
		return "eu"
	case strings.HasPrefix(r, "ap-"), strings.HasPrefix(r, "asia-"), strings.HasPrefix(r, "australia-"):
		return "apac"
	}
	return ""
}

// profileGeography maps a Bedrock inference-profile prefix to a geography.
func profileGeography(prefix string) string {
	switch prefix {
	case "us", "us-gov":
		return "us"
	case "eu":
		return "eu"
	case "apac", "jp", "au":
		return "apac"
	case "global":
		return "global"
	}
	return ""
}

// modelIDService returns the cloud service a model id names by its shape:
// aws-bedrock for an inference-profile or foundation-model id or an ARN,
// gcp-vertex for an id with an @version suffix, empty otherwise. region and
// geography are filled where the id carries them.
func modelIDService(model string) (provider, region, geography string) {
	m := strings.ToLower(strings.TrimSpace(model))
	if sub := bedrockProfilePattern.FindStringSubmatch(m); sub != nil {
		return providerAWSBedrock, "", profileGeography(sub[1])
	}
	if sub := bedrockModelPattern.FindStringSubmatch(m); sub != nil {
		region := sub[1]
		geo := regionGeography(region)
		if strings.Contains(m, ":inference-profile/") {
			if p := bedrockProfilePattern.FindStringSubmatch(m[strings.Index(m, ":inference-profile/")+len(":inference-profile/"):]); p != nil {
				geo = profileGeography(p[1])
			}
		}
		return providerAWSBedrock, region, geo
	}
	if vertexModelPattern.MatchString(m) {
		return providerGCPVertex, "", ""
	}
	return "", "", ""
}

// providerServesModel reports whether an endpoint of a provider can have run a
// model, judged by the model id. It is false only when the id rules the
// provider out: a non-Claude model on Anthropic's API, a Bedrock id on
// OpenAI's. Endpoints whose catalog is open (aggregators, local, custom,
// unknown) serve every model.
func providerServesModel(provider, model string) bool {
	m := strings.ToLower(model)
	service, _, _ := modelIDService(m)
	switch provider {
	case providerAnthropic:
		return service == "" && strings.HasPrefix(m, "claude")
	case providerOpenAI:
		return service == "" && (strings.HasPrefix(m, "gpt") || strings.HasPrefix(m, "o1") ||
			strings.HasPrefix(m, "o3") || strings.HasPrefix(m, "o4") || strings.HasPrefix(m, "codex") ||
			strings.HasPrefix(m, "chatgpt"))
	case providerGoogle:
		return service == "" && strings.HasPrefix(m, "gemini")
	case providerAWSBedrock:
		return service == providerAWSBedrock
	case providerGCPVertex:
		return service == providerGCPVertex || strings.HasPrefix(m, "gemini") || strings.HasPrefix(m, "claude")
	}
	return true
}

// modelEndpointSet collects an agent's endpoints in precedence order: the first
// time an endpoint is added decides its source and URL, later additions only
// add models and the default flag.
type modelEndpointSet struct {
	list []*modelEndpoint
	idx  map[string]*modelEndpoint
}

func (s *modelEndpointSet) add(e modelEndpoint) *modelEndpoint {
	if s.idx == nil {
		s.idx = map[string]*modelEndpoint{}
	}
	if e.Category == "" {
		e.classify()
	}
	k := e.key()
	if have, ok := s.idx[k]; ok {
		have.addModels(e.Models...)
		have.IsDefault = have.IsDefault || e.IsDefault
		if have.URL == "" {
			have.URL = e.URL
		}
		if have.Geography == "" {
			have.Geography = e.Geography
		}
		if have.AuthMethod == "" || have.AuthMethod == endpointAuthUnknown {
			have.AuthMethod = e.AuthMethod
		}
		return have
	}
	cp := e
	cp.Models = nil
	cp.addModels(e.Models...)
	s.list = append(s.list, &cp)
	s.idx[k] = &cp
	return &cp
}

// defaultEndpoint returns the endpoint the default model uses, nil without one.
func (s *modelEndpointSet) defaultEndpoint() *modelEndpoint {
	for _, e := range s.list {
		if e.IsDefault {
			return e
		}
	}
	return nil
}

// observe adds models seen in the agent's usage records. A model already
// listed stays where it is. Otherwise it joins the default endpoint when that
// endpoint can serve it, or an endpoint of the cloud service its id names.
// A model no listed endpoint can have served becomes an endpoint of its own
// with source observed: the configuration found does not explain it.
func (s *modelEndpointSet) observe(models []string) {
	for _, model := range models {
		if model == "" || s.lists(model) {
			continue
		}
		service, region, geo := modelIDService(model)
		if service != "" {
			matched := false
			for _, e := range s.list {
				if e.Provider == service && (region == "" || e.Region == "" || e.Region == region) {
					e.addModels(model)
					if e.Geography == "" {
						e.Geography = geo
					}
					matched = true
					break
				}
			}
			if !matched {
				ep := endpointForProvider(service, region)
				ep.Geography = geo
				if ep.Geography == "" {
					ep.Geography = regionGeography(region)
				}
				ep.Source = endpointSourceObserved
				ep.AuthMethod = endpointAuthCloudCredentials
				ep.Models = []string{model}
				s.add(ep)
			}
			continue
		}
		if d := s.defaultEndpoint(); d != nil && providerServesModel(d.Provider, model) {
			d.addModels(model)
			continue
		}
		placed := false
		for _, e := range s.list {
			if e.Provider != providerUnknown && providerServesModel(e.Provider, model) &&
				providerCategories[e.Provider] != endpointFirstParty {
				e.addModels(model)
				placed = true
				break
			}
		}
		if placed {
			continue
		}
		s.add(modelEndpoint{
			Provider:   providerUnknown,
			Category:   endpointUnknown,
			AuthMethod: endpointAuthUnknown,
			Source:     endpointSourceObserved,
			Models:     []string{model},
		})
	}
}

func (s *modelEndpointSet) lists(model string) bool {
	for _, e := range s.list {
		for _, m := range e.Models {
			if m == model {
				return true
			}
		}
	}
	return false
}

// newModelEndpointResources turns endpoints into ai.modelEndpoint resources.
// idPrefix scopes the ids to one agent instance.
func newModelEndpointResources(runtime *plugin.Runtime, idPrefix string, endpoints []*modelEndpoint) ([]any, error) {
	out := make([]any, 0, len(endpoints))
	for _, e := range endpoints {
		if e.AuthMethod == "" {
			e.AuthMethod = endpointAuthUnknown
		}
		models := e.Models
		if models == nil {
			models = []string{}
		}
		res, err := CreateResource(runtime, "ai.modelEndpoint", map[string]*llx.RawData{
			"__id":       llx.StringData("ai.modelEndpoint/" + idPrefix + "/" + e.key()),
			"provider":   llx.StringData(e.Provider),
			"category":   llx.StringData(e.Category),
			"url":        llx.StringData(e.URL),
			"host":       llx.StringData(e.Host),
			"region":     llx.StringData(e.Region),
			"geography":  llx.StringData(e.Geography),
			"authMethod": llx.StringData(e.AuthMethod),
			"source":     llx.StringData(e.Source),
			"models":     llx.ArrayData(llx.TArr2Raw(models), types.String),
			"isDefault":  llx.BoolData(e.IsDefault),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// normalizeProviderName maps the provider names agents use in their
// configuration (Goose, Zed, Aider, opencode, Continue) onto provider slugs.
// Empty for a name that is not a known provider; such a name only means
// something together with a base URL.
func normalizeProviderName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.NewReplacer("_", "-", " ", "-").Replace(n)
	switch n {
	case "anthropic", "claude":
		return providerAnthropic
	case "openai", "chatgpt", "codex":
		return providerOpenAI
	case "google", "gemini", "google-ai", "google-genai", "googleai", "google-gemini":
		return providerGoogle
	case "aws-bedrock", "bedrock", "amazon-bedrock", "bedrock-converse":
		return providerAWSBedrock
	case "gcp-vertex-ai", "gcp-vertex", "vertex", "vertex-ai", "vertexai", "google-vertex", "google-vertex-anthropic":
		return providerGCPVertex
	case "azure-ai-foundry", "azure-foundry", "foundry", "azure-ai":
		return providerAzureFoundry
	case "azure-openai", "azure":
		return providerAzureOpenAI
	case "github-copilot", "copilot", "copilot-chat":
		return providerGitHubCopilot
	case "zed.dev", "zed":
		return providerZed
	case "openrouter":
		return providerOpenRouter
	case "together", "togetherai", "together-ai":
		return providerTogether
	case "groq":
		return providerGroq
	case "fireworks", "fireworks-ai", "fireworksai":
		return providerFireworks
	case "deepseek":
		return providerDeepSeek
	case "moonshot", "moonshotai", "kimi":
		return providerMoonshot
	case "zai", "z.ai", "zhipu", "zhipuai", "glm":
		return providerZAI
	case "mistral", "mistralai", "mistral-ai", "codestral":
		return providerMistral
	case "xai", "x-ai", "grok":
		return providerXAI
	case "cerebras":
		return providerCerebras
	case "ollama", "ollama-chat":
		return providerOllama
	case "lmstudio", "lm-studio":
		return providerLMStudio
	case "llamacpp", "llama.cpp", "llama-cpp", "llamafile":
		return providerLlamaCpp
	case "vllm":
		return providerVLLM
	case "litellm":
		return providerLiteLLM
	}
	return ""
}
