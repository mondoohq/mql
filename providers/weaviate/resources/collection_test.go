// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/weaviate/connection"
	"go.mondoo.com/mql/types"
)

// newTestServer serves handler behind the metadata endpoint the Go client
// reads when it is first built.
func newTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/meta" {
			_, _ = w.Write([]byte(`{"version":"1.38.0"}`))
			return
		}
		handler.ServeHTTP(w, r)
	}))
}

// serverRuntime returns a runtime whose connection reaches srv.
func serverRuntime(t *testing.T, srv *httptest.Server) *plugin.Runtime {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host, port, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	conf := &inventory.Config{
		Type:    "weaviate",
		Options: map[string]string{"host": host, "port": port},
	}
	conn, err := connection.NewWeaviateConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

// testInstance builds an instance resource without running its init, which
// would probe the server's metadata and access control.
func testInstance(t *testing.T, runtime *plugin.Runtime, modules ...string) *mqlWeaviateInstance {
	t.Helper()
	mods := make([]any, 0, len(modules))
	for _, m := range modules {
		mods = append(mods, m)
	}
	res, err := CreateResource(runtime, "weaviate.instance", map[string]*llx.RawData{
		"__id":        llx.StringData("http://weaviate.test:8080"),
		"modules":     llx.ArrayData(mods, types.String),
		"rbacEnabled": llx.BoolData(true),
	})
	require.NoError(t, err)
	return res.(*mqlWeaviateInstance)
}

func decodeClass(t *testing.T, body string) *connection.Class {
	t.Helper()
	var class connection.Class
	require.NoError(t, json.Unmarshal([]byte(body), &class))
	return &class
}

// Synthetic: a class shaped after the server's class JSON and the settings the
// generative-openai, reranker-cohere, and text2vec-openai modules accept; no
// live server was checked.
const ragClassBody = `{
  "class": "Article",
  "vectorizer": "none",
  "moduleConfig": {
    "generative-openai": {"model": "gpt-4o", "baseURL": "https://llm-proxy.example.internal/v1", "apiKey": "sk-secret"},
    "reranker-cohere": {"model": "rerank-v3.5"},
    "text2vec-openai": {"baseURL": "https://api.openai.com"}
  },
  "vectorConfig": {
    "title": {"vectorizer": {"text2vec-openai": {"model": "text-embedding-3-small"}}, "vectorIndexType": "hnsw"},
    "imported": {"vectorizer": {"none": {}}, "vectorIndexType": "flat"}
  },
  "objectTtlConfig": {"enabled": true, "defaultTtl": 86400, "deleteOn": "_creationTimeUnix", "filterExpiredObjects": false},
  "replicationConfig": {"factor": 3, "deletionStrategy": "TimeBasedResolution"},
  "multiTenancyConfig": {"enabled": true}
}`

func TestCollectionArgs(t *testing.T) {
	args := collectionArgs("http://weaviate.test:8080", decodeClass(t, ragClassBody))

	assert.Equal(t, "generative-openai", args["generativeModule"].Value)
	assert.Equal(t, "reranker-cohere", args["rerankerModule"].Value)
	assert.Equal(t, map[string]any{
		"generative-openai": "https://llm-proxy.example.internal/v1",
		"text2vec-openai":   "https://api.openai.com",
	}, args["moduleEndpoints"].Value)
	assert.Equal(t, map[string]any{"title": "text2vec-openai", "imported": "none"}, args["vectorizers"].Value)
	assert.Equal(t, true, args["objectTtlEnabled"].Value)
	assert.Equal(t, int64(86400), args["objectTtlDefault"].Value)
	assert.Equal(t, "_creationTimeUnix", args["objectTtlDeleteOn"].Value)
	assert.Equal(t, "TimeBasedResolution", args["replicationDeletionStrategy"].Value)
	assert.Equal(t, int64(3), args["replicationFactor"].Value)
	assert.Equal(t, true, args["multiTenancyEnabled"].Value)

	for k, v := range args {
		if s, ok := v.Value.(string); ok {
			assert.NotContains(t, s, "sk-secret", "field %s", k)
		}
	}
}

// Synthetic: a class with no module, named-vector, time-to-live, or
// replication configuration; no live server was checked. Every setting that
// only means something when configured reads null, not a zero value.
func TestCollectionArgsAbsent(t *testing.T) {
	args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "Plain", "vectorizer": "none"}`))

	assert.Nil(t, args["generativeModule"].Value)
	assert.Nil(t, args["rerankerModule"].Value)
	assert.Nil(t, args["objectTtlDefault"].Value)
	assert.Nil(t, args["objectTtlDeleteOn"].Value)
	assert.Nil(t, args["replicationDeletionStrategy"].Value)
	assert.Equal(t, false, args["objectTtlEnabled"].Value)
	assert.Empty(t, args["moduleEndpoints"].Value)
	assert.Empty(t, args["vectorizers"].Value)
}

// Synthetic: endpoint settings under each key the server's modules use; no
// live server was checked.
func TestModuleEndpoints(t *testing.T) {
	got := moduleEndpoints(map[string]any{
		"generative-google":      map[string]any{"apiEndpoint": "us-central1-aiplatform.googleapis.com", "projectId": "p"},
		"generative-aws":         map[string]any{"service": "sagemaker", "endpoint": "my-endpoint"},
		"text2vec-huggingface":   map[string]any{"endpointURL": "https://hf.example/models/x"},
		"text2vec-transformers":  map[string]any{"inferenceUrl": "http://t2v:8080"},
		"text2vec-cohere":        map[string]any{"baseUrl": "https://cohere.example"},
		"generative-anthropic":   map[string]any{"baseURL": "", "model": "claude"},
		"qna-openai":             map[string]any{"model": "x"},
		"text2vec-contextionary": nil,
		// baseURL wins over the others when a module sets more than one.
		"generative-openai": map[string]any{"endpoint": "ignored", "baseURL": "https://openai.example"},
	})
	assert.Equal(t, map[string]any{
		"generative-google":     "us-central1-aiplatform.googleapis.com",
		"generative-aws":        "my-endpoint",
		"text2vec-huggingface":  "https://hf.example/models/x",
		"text2vec-transformers": "http://t2v:8080",
		"text2vec-cohere":       "https://cohere.example",
		"generative-openai":     "https://openai.example",
	}, got)

	assert.Empty(t, moduleEndpoints(nil))
	assert.Empty(t, moduleEndpoints("not-an-object"))
}

// Synthetic: credentials in the places a URL can carry them; no live server
// was checked.
func TestRedactEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://user:pass@llm.example/v1?api-key=secret#frag": "https://llm.example/v1",
		"https://llm.example/v1?":                              "https://llm.example/v1",
		"http://t2v:8080":                                      "http://t2v:8080",
		"us-central1-aiplatform.googleapis.com":                "us-central1-aiplatform.googleapis.com",
		"my-sagemaker-endpoint":                                "my-sagemaker-endpoint",
	}
	for in, want := range cases {
		assert.Equal(t, want, redactEndpoint(in), in)
	}
}

// Synthetic: module-config objects; no live server was checked.
func TestModuleWithPrefix(t *testing.T) {
	cfg := map[string]any{"text2vec-openai": map[string]any{}, "reranker-voyageai": map[string]any{}}
	got := moduleWithPrefix(cfg, rerankerModulePrefix)
	require.NotNil(t, got)
	assert.Equal(t, "reranker-voyageai", *got)
	assert.Nil(t, moduleWithPrefix(cfg, generativeModulePrefix))
	assert.Nil(t, moduleWithPrefix(nil, generativeModulePrefix))
}

// Synthetic: a server that refuses every request; no live server was checked.
// A collection without multi-tenancy must not ask for tenants, which the
// server refuses for it.
func TestTenantsSkipsSingleTenantCollection(t *testing.T) {
	var calls atomic.Int32
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnprocessableEntity)
	}))
	defer srv.Close()
	runtime := serverRuntime(t, srv)

	args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "Plain"}`))
	res, err := CreateResource(runtime, "weaviate.collection", args)
	require.NoError(t, err)
	tenants, err := res.(*mqlWeaviateCollection).tenants()
	require.NoError(t, err)
	assert.Empty(t, tenants)
	assert.Equal(t, int32(0), calls.Load())
}

// Synthetic: a GET /v1/schema/Article/tenants body shaped after the server's tenant JSON;
// no live server was checked.
func TestTenants(t *testing.T) {
	srv := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/schema/Article/tenants", r.URL.Path)
		_, _ = w.Write([]byte(`[{"name":"tenantA","activityStatus":"ACTIVE"},{"name":"tenantB","activityStatus":"OFFLOADED"}]`))
	}))
	defer srv.Close()
	runtime := serverRuntime(t, srv)

	res, err := CreateResource(runtime, "weaviate.collection", collectionArgs("http://weaviate.test:8080", decodeClass(t, ragClassBody)))
	require.NoError(t, err)
	list, err := res.(*mqlWeaviateCollection).tenants()
	require.NoError(t, err)
	require.Len(t, list, 2)
	a := list[0].(*mqlWeaviateCollectionTenant)
	b := list[1].(*mqlWeaviateCollectionTenant)
	assert.Equal(t, "tenantA", a.Name.Data)
	assert.Equal(t, "ACTIVE", a.ActivityStatus.Data)
	assert.Equal(t, "OFFLOADED", b.ActivityStatus.Data)
	assert.NotEqual(t, a.MqlID(), b.MqlID())
	assert.Equal(t, "http://weaviate.test:8080/collection/Article/tenant/tenantA", a.MqlID())
}

// Measured: the tenants of a collection on Weaviate 1.41.3 and 1.29.0 in Docker,
// 2026-12-23, one created ACTIVE and one INACTIVE. Both answer HOT and COLD.
// Synthetic: the other statuses; no server showed them.
func TestTenantStatus(t *testing.T) {
	for sent, want := range map[string]string{
		"HOT": "ACTIVE", "COLD": "INACTIVE",
		"FROZEN": "OFFLOADED", "FREEZING": "OFFLOADING", "UNFREEZING": "ONLOADING",
		"ACTIVE": "ACTIVE", "SOMETHING_NEW": "SOMETHING_NEW",
	} {
		assert.Equal(t, want, tenantStatus(sent), sent)
	}
}

// Measured: a collection with named vectors and no module configuration of its
// own on Weaviate 1.41.3 in Docker, 2026-12-23, trimmed to the vectorizers. The
// second Ollama vector is synthetic.
func TestCollectionModulesOfNamedVectors(t *testing.T) {
	args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "Named", "vectorConfig": {
		"local": {"vectorizer": {"text2vec-ollama": {"apiEndpoint": "http://ollama:11434", "model": "nomic"}}},
		"second": {"vectorizer": {"text2vec-ollama": {"apiEndpoint": "http://second:11434"}}},
		"own": {"vectorizer": {"none": {}}},
		"title": {"vectorizer": {"text2vec-openai": {"baseURL": "https://api.openai.com"}}}}}`))
	assert.Equal(t, []any{"text2vec-ollama", "text2vec-openai"}, args["modules"].Value)
	assert.Equal(t, map[string]any{
		"text2vec-ollama": "http://ollama:11434",
		"text2vec-openai": "https://api.openai.com",
	}, args["moduleEndpoints"].Value)
}

// Measured: GET /v1/schema/Legacy and /v1/schema/Named on Weaviate 1.38.9 in
// Docker, 2026-12-03, trimmed to the keys these fields read. Legacy was created
// with a text2vec-openai vectorizer and BQ, Named with three named vectors.
const (
	measuredLegacyClass = `{"class": "Legacy", "vectorizer": "text2vec-openai", "moduleConfig": {"generative-openai": {"baseURL": "https://api.openai.com", "model": "gpt-4o-mini"}, "text2vec-openai": {"baseURL": "https://api.openai.com", "model": "text-embedding-3-small", "vectorizeClassName": true}}, "vectorIndexType": "hnsw", "vectorIndexConfig": {"distance": "l2-squared", "pq": {"enabled": false}, "bq": {"enabled": true}, "sq": {"enabled": false}, "rq": {"enabled": false}}}`
	measuredNamedClass  = `{"class": "Named", "moduleConfig": {"generative-ollama": {"apiEndpoint": "http://ollama:11434", "model": "llama3.2"}}, "vectorConfig": {"body": {"vectorIndexConfig": {"distance": "cosine", "pq": {"enabled": false}, "bq": {"enabled": false}, "sq": {"enabled": false}, "rq": {"enabled": false}}, "vectorIndexType": "flat", "vectorizer": {"none": {}}}, "rq": {"vectorIndexConfig": {"distance": "cosine", "pq": {"enabled": false}, "bq": {"enabled": false}, "sq": {"enabled": false}, "rq": {"enabled": true}}, "vectorIndexType": "hnsw", "vectorizer": {"none": {}}}, "title": {"vectorIndexConfig": {"distance": "dot", "pq": {"enabled": false}, "bq": {"enabled": false}, "sq": {"enabled": true}, "rq": {"enabled": false}}, "vectorIndexType": "hnsw", "vectorizer": {"text2vec-openai": {"baseURL": "https://api.openai.com", "dimensions": 256, "model": "text-embedding-3-large", "vectorizeClassName": true}}}}}`
)

func TestCollectionModelsAndIndexMeasured(t *testing.T) {
	t.Run("single vector", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, measuredLegacyClass))
		assert.Equal(t, "gpt-4o-mini", args["generativeModel"].Value)
		assert.Equal(t, "text-embedding-3-small", args["vectorizerModel"].Value)
		assert.Equal(t, map[string]any{}, args["vectorizerModels"].Value)
		assert.Equal(t, "l2-squared", args["vectorIndexDistance"].Value)
		assert.Equal(t, "bq", args["vectorIndexQuantization"].Value)
		assert.Equal(t, map[string]any{}, args["vectorIndexDistances"].Value)
		assert.Equal(t, map[string]any{}, args["vectorIndexQuantizations"].Value)
	})
	t.Run("named vectors", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, measuredNamedClass))
		assert.Equal(t, "llama3.2", args["generativeModel"].Value)
		assert.Nil(t, args["vectorizerModel"].Value)
		assert.Equal(t, map[string]any{"title": "text-embedding-3-large"}, args["vectorizerModels"].Value)
		assert.Nil(t, args["vectorIndexDistance"].Value)
		assert.Nil(t, args["vectorIndexQuantization"].Value)
		assert.Equal(t, map[string]any{"body": "cosine", "rq": "cosine", "title": "dot"}, args["vectorIndexDistances"].Value)
		assert.Equal(t, map[string]any{"body": "none", "rq": "rq", "title": "sq"}, args["vectorIndexQuantizations"].Value)
	})
}

// Synthetic: module settings shaped after the keys the Weaviate modules read;
// no target showed the Google, Hugging Face, or Azure spellings.
func TestSettingsModel(t *testing.T) {
	cases := []struct {
		name     string
		settings any
		want     *string
	}{
		{"model", map[string]any{"model": "command-r"}, new("command-r")},
		{"google modelId", map[string]any{"modelId": "gemini-2.0-flash"}, new("gemini-2.0-flash")},
		{"ollama modelID", map[string]any{"modelID": "nomic-embed-text"}, new("nomic-embed-text")},
		{"huggingface passage model", map[string]any{"passageModel": "sentence-transformers/x"}, new("sentence-transformers/x")},
		{"model preferred over modelId", map[string]any{"modelId": "b", "model": "a"}, new("a")},
		{"azure deployment is not a model", map[string]any{"deploymentId": "prod-gpt"}, nil},
		{"blank model", map[string]any{"model": "  "}, nil},
		{"non-string model", map[string]any{"model": 3}, nil},
		{"no settings", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, settingsModel(c.settings))
		})
	}
}

// Synthetic: no target showed these shapes.
func TestModuleModel(t *testing.T) {
	cfg := map[string]any{"generative-openai": map[string]any{"model": "gpt-4o"}}
	assert.Equal(t, new("gpt-4o"), moduleModel(cfg, new("generative-openai")))
	assert.Nil(t, moduleModel(cfg, new("generative-cohere")), "a module without an entry names no model")
	assert.Nil(t, moduleModel(cfg, nil), "no module, no model")
	assert.Nil(t, moduleModel(nil, new("generative-openai")))
}

// Synthetic: index configurations shaped after the server's hnsw, flat, and
// dynamic user configs; no target showed a dynamic index (it needs async
// indexing) or a configuration that is not an object.
func TestIndexQuantization(t *testing.T) {
	cases := []struct {
		name string
		cfg  any
		want *string
	}{
		{"pq", map[string]any{"pq": map[string]any{"enabled": true}}, new("pq")},
		{"none enabled", map[string]any{"pq": map[string]any{"enabled": false}, "bq": map[string]any{"enabled": false}}, new("none")},
		{"no compression keys", map[string]any{"distance": "cosine"}, new("none")},
		{"dynamic reads its hnsw stage", map[string]any{"distance": "cosine", "hnsw": map[string]any{"pq": map[string]any{"enabled": true}}, "flat": map[string]any{"bq": map[string]any{"enabled": true}}}, new("pq")},
		{"no configuration", nil, nil},
		{"not an object", "hnsw", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, indexQuantization(c.cfg))
		})
	}
	assert.Nil(t, indexDistance(nil))
	assert.Nil(t, indexDistance(map[string]any{"distance": ""}), "an empty distance is absent")
}

// Synthetic: a server refusing the tenant list; no live server was checked.
func TestTenantsRefused(t *testing.T) {
	assertRefusal(t, func(rt *plugin.Runtime) ([]any, error) {
		res, err := CreateResource(rt, "weaviate.collection", collectionArgs("http://weaviate.test:8080", decodeClass(t, ragClassBody)))
		require.NoError(t, err)
		return res.(*mqlWeaviateCollection).tenants()
	}, "read_tenants")
}

// Synthetic: classes shaped after the server's class JSON; no live server was
// checked. Each read-only-when-configured block reads null or false when the
// server leaves it out, and by value when it sends it.
func TestCollectionArgsNullCases(t *testing.T) {
	t.Run("asyncEnabled not reported", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "replicationConfig": {"factor": 2}}`))
		assert.Nil(t, args["asyncReplicationEnabled"].Value)
		assert.Equal(t, int64(2), args["replicationFactor"].Value)
	})
	t.Run("asyncEnabled without asyncConfig", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "replicationConfig": {"factor": 3, "asyncEnabled": true}}`))
		assert.Equal(t, true, args["asyncReplicationEnabled"].Value)
	})
	t.Run("asyncConfig with asyncEnabled off", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "replicationConfig": {"factor": 3, "asyncEnabled": false, "asyncConfig": {"maxWorkers": 4}}}`))
		assert.Equal(t, false, args["asyncReplicationEnabled"].Value)
	})
	t.Run("single replica", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "replicationConfig": {"factor": 1, "asyncEnabled": true}}`))
		assert.Equal(t, false, args["asyncReplicationEnabled"].Value)
	})
	t.Run("no replicationConfig", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A"}`))
		assert.Nil(t, args["asyncReplicationEnabled"].Value)
		assert.Equal(t, int64(0), args["replicationFactor"].Value)
		assert.Nil(t, args["replicationDeletionStrategy"].Value)
	})
	t.Run("no objectTtlConfig", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A"}`))
		assert.Equal(t, false, args["objectTtlEnabled"].Value)
		assert.Nil(t, args["objectTtlDefault"].Value)
		assert.Nil(t, args["objectTtlDeleteOn"].Value)
	})
	t.Run("objectTtlConfig with a zero default", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "objectTtlConfig": {"enabled": false, "defaultTtl": 0, "deleteOn": ""}}`))
		assert.Equal(t, int64(0), args["objectTtlDefault"].Value, "a sent default of 0 is a value, not null")
		assert.Nil(t, args["objectTtlDeleteOn"].Value)
	})
	t.Run("no vectorizer", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "moduleConfig": {"text2vec-openai": {"model": "m"}}}`))
		assert.Equal(t, "", args["vectorizer"].Value)
		assert.Nil(t, args["vectorizerModel"].Value)
		assert.Equal(t, "", args["vectorIndexType"].Value)
		assert.Nil(t, args["vectorIndexDistance"].Value)
		assert.Nil(t, args["vectorIndexQuantization"].Value)
		assert.Equal(t, []any{"text2vec-openai"}, args["modules"].Value, "every configured module is listed, not only generative and reranker ones")
	})
	t.Run("vectorizer none", func(t *testing.T) {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, `{"class": "A", "vectorizer": "none", "moduleConfig": {"none": {"model": "m"}}}`))
		assert.Equal(t, "none", args["vectorizer"].Value)
		assert.Nil(t, args["vectorizerModel"].Value)
	})
}

// Synthetic: no target showed two generative modules on one collection. The
// first in name order is reported, whatever order the server sent them in.
func TestCollectionGenerativeModuleIsDeterministic(t *testing.T) {
	body := `{"class": "A", "moduleConfig": {"generative-openai": {"model": "gpt-4o"}, "generative-cohere": {"model": "command-r"}, "reranker-voyageai": {}, "reranker-cohere": {}}}`
	for range 20 {
		args := collectionArgs("http://weaviate.test:8080", decodeClass(t, body))
		assert.Equal(t, "generative-cohere", args["generativeModule"].Value)
		assert.Equal(t, "command-r", args["generativeModel"].Value)
		assert.Equal(t, "reranker-cohere", args["rerankerModule"].Value)
	}
}
