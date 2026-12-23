// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/weaviate/connection"
	"go.mondoo.com/mql/types"
)

// Module name prefixes the server uses for the two kinds of module that send a
// collection's data to an external model at query time.
const (
	generativeModulePrefix = "generative-"
	rerankerModulePrefix   = "reranker-"
)

// endpointSettingKeys are the module settings that name the endpoint a module
// calls, in the order they are preferred when a module sets more than one. The
// key differs by module: most use baseURL, Google and Ollama use apiEndpoint,
// AWS and Databricks use endpoint, Hugging Face uses endpointURL, and the
// self-hosted inference modules use inferenceUrl. baseUrl is the older
// spelling some modules still accept. Only these keys are read, so API keys and
// headers a module configuration holds never leave it.
var endpointSettingKeys = []string{
	"baseURL",
	"baseUrl",
	"apiEndpoint",
	"endpointURL",
	"endpoint",
	"inferenceUrl",
}

// moduleWithPrefix returns the first configured module, in name order, whose
// name starts with prefix, or nil when none does.
func moduleWithPrefix(moduleConfig any, prefix string) *string {
	for _, name := range moduleNames(moduleConfig) {
		s := name.(string)
		if strings.HasPrefix(s, prefix) {
			return &s
		}
	}
	return nil
}

// moduleEndpoints maps each configured module that names an endpoint to that
// endpoint. Modules without one are left out.
func moduleEndpoints(moduleConfig any) map[string]any {
	out := map[string]any{}
	modules, ok := moduleConfig.(map[string]any)
	if !ok {
		return out
	}
	for name, settings := range modules {
		cfg, ok := settings.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range endpointSettingKeys {
			if v, ok := cfg[key].(string); ok && strings.TrimSpace(v) != "" {
				out[name] = redactEndpoint(v)
				break
			}
		}
	}
	return out
}

// configuredModules returns the sorted names of every module a collection
// configures: those in its module configuration and the vectorizers of its
// named vectors, which the server keeps apart from it.
func configuredModules(class *connection.Class) []any {
	names := map[string]any{}
	for _, name := range moduleNames(class.ModuleConfig) {
		names[name.(string)] = nil
	}
	for _, cfg := range class.VectorConfig {
		for _, name := range moduleNames(cfg.Vectorizer) {
			if name != vectorizerNone {
				names[name.(string)] = nil
			}
		}
	}
	return moduleNames(names)
}

// collectionEndpoints maps each module of a collection to the endpoint it is
// pointed at, including the vectorizers of named vectors. Two vectors can point
// one module at different endpoints; the first vector in name order is
// reported then.
func collectionEndpoints(class *connection.Class) map[string]any {
	out := moduleEndpoints(class.ModuleConfig)
	for _, vector := range slices.Sorted(maps.Keys(class.VectorConfig)) {
		for module, endpoint := range moduleEndpoints(class.VectorConfig[vector].Vectorizer) {
			if _, ok := out[module]; !ok {
				out[module] = endpoint
			}
		}
	}
	return out
}

// redactEndpoint drops the user info, query string, and fragment from an
// endpoint URL, which is where a credential embedded in it would sit. A value
// that is not an absolute URL, such as a bare host name or an AWS endpoint
// name, is returned unchanged.
func redactEndpoint(v string) string {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return v
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// vectorizerNone is what the server calls a vector that is not computed by a
// module.
const vectorizerNone = "none"

// namedVectorizers maps each named vector of a collection to its vectorizer
// module. A named vector's vectorizer setting is an object keyed by the module
// name.
func namedVectorizers(vectorConfig map[string]connection.VectorConfig) map[string]any {
	out := make(map[string]any, len(vectorConfig))
	for name, cfg := range vectorConfig {
		module := vectorizerNone
		if names := moduleNames(cfg.Vectorizer); len(names) > 0 {
			module = names[0].(string)
		}
		out[name] = module
	}
	return out
}

// modelSettingKeys are the module settings that name the model a module calls,
// in the order they are preferred. Most modules use model; the Google modules
// use modelId, Ollama and Google also accept modelID, and Hugging Face names a
// passage model. Azure OpenAI names a deployment rather than a model and is
// left out.
var modelSettingKeys = []string{
	"model",
	"modelId",
	"modelID",
	"passageModel",
}

// settingsModel returns the model a module's settings name, or nil when they
// name none.
func settingsModel(settings any) *string {
	cfg, ok := settings.(map[string]any)
	if !ok {
		return nil
	}
	for _, key := range modelSettingKeys {
		if v, ok := cfg[key].(string); ok && strings.TrimSpace(v) != "" {
			return &v
		}
	}
	return nil
}

// moduleModel returns the model the named module's entry in a module-config
// object names, or nil when the module is unset or names no model.
func moduleModel(moduleConfig any, module *string) *string {
	if module == nil {
		return nil
	}
	modules, ok := moduleConfig.(map[string]any)
	if !ok {
		return nil
	}
	return settingsModel(modules[*module])
}

// namedVectorizerModels maps each named vector whose vectorizer names a model
// to that model. A named vector's vectorizer setting is an object keyed by the
// module name, holding that module's settings.
func namedVectorizerModels(vectorConfig map[string]connection.VectorConfig) map[string]any {
	out := map[string]any{}
	for name, cfg := range vectorConfig {
		modules, ok := cfg.Vectorizer.(map[string]any)
		if !ok {
			continue
		}
		for _, module := range moduleNames(modules) {
			if m := settingsModel(modules[module.(string)]); m != nil {
				out[name] = *m
				break
			}
		}
	}
	return out
}

// quantizationKinds are the vector compression settings a vector index can
// enable. The server lets an index enable at most one.
var quantizationKinds = []string{"pq", "bq", "sq", "rq"}

// quantizationNone is reported for an index that compresses nothing.
const quantizationNone = "none"

// indexDistance returns the distance metric a vector index configuration
// names, or nil when there is no configuration.
func indexDistance(cfg any) *string {
	m, ok := cfg.(map[string]any)
	if !ok {
		return nil
	}
	if v, ok := m["distance"].(string); ok && v != "" {
		return &v
	}
	return nil
}

// indexQuantization returns the compression a vector index configuration
// enables, quantizationNone when it enables none, or nil when there is no
// configuration. A dynamic index holds the configuration of its HNSW stage
// under "hnsw", which is where its compression is set.
func indexQuantization(cfg any) *string {
	m, ok := cfg.(map[string]any)
	if !ok {
		return nil
	}
	if hnsw, ok := m["hnsw"].(map[string]any); ok {
		m = hnsw
	}
	for _, kind := range quantizationKinds {
		if q, ok := m[kind].(map[string]any); ok {
			if enabled, _ := q["enabled"].(bool); enabled {
				return &kind
			}
		}
	}
	none := quantizationNone
	return &none
}

// namedVectorIndexes maps each named vector to what read returns for its index
// configuration. Vectors for which read returns nil are left out.
func namedVectorIndexes(vectorConfig map[string]connection.VectorConfig, read func(any) *string) map[string]any {
	out := map[string]any{}
	for name, cfg := range vectorConfig {
		if v := read(cfg.VectorIndexConfig); v != nil {
			out[name] = *v
		}
	}
	return out
}

// collectionTTL is a collection's object time-to-live configuration, with the
// values that are meaningless without a configuration left nil.
type collectionTTL struct {
	enabled    bool
	defaultTTL *int64
	deleteOn   *string
}

func objectTTL(cfg *connection.ObjectTTLConfig) collectionTTL {
	if cfg == nil {
		return collectionTTL{}
	}
	ttl := collectionTTL{enabled: cfg.Enabled, defaultTTL: &cfg.DefaultTTL}
	if cfg.DeleteOn != "" {
		ttl.deleteOn = &cfg.DeleteOn
	}
	return ttl
}

// nonEmpty returns a pointer to s, or nil when s is empty. The server omits an
// unset string field, which decodes as the empty string.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// asyncReplication reports whether a collection replicates asynchronously, or
// nil when the server does not say. A collection with a single replica has
// nothing to replicate, whatever its setting says.
func asyncReplication(rc *connection.ReplicationConfig) *bool {
	if rc == nil {
		return nil
	}
	if rc.Factor == 1 {
		off := false
		return &off
	}
	return rc.AsyncEnabled
}

// collectionArgs builds the fields of a collection resource from the class the
// schema reports.
func collectionArgs(serverID string, class *connection.Class) map[string]*llx.RawData {
	multiEnabled := false
	autoCreate := false
	autoActivate := false
	if mt := class.MultiTenancyConfig; mt != nil {
		multiEnabled = mt.Enabled
		autoCreate = mt.AutoTenantCreation
		autoActivate = mt.AutoTenantActivation
	}
	replFactor := int64(0)
	var deletionStrategy *string
	if rc := class.ReplicationConfig; rc != nil {
		replFactor = rc.Factor
		deletionStrategy = nonEmpty(rc.DeletionStrategy)
	}
	ttl := objectTTL(class.ObjectTTLConfig)
	generativeModule := moduleWithPrefix(class.ModuleConfig, generativeModulePrefix)
	var vectorizer *string
	if class.Vectorizer != "" && class.Vectorizer != vectorizerNone {
		vectorizer = &class.Vectorizer
	}

	return map[string]*llx.RawData{
		"__id":                        llx.StringData(collectionResourceID(serverID, class.Class)),
		"name":                        llx.StringData(class.Class),
		"description":                 llx.StringData(class.Description),
		"vectorizer":                  llx.StringData(class.Vectorizer),
		"modules":                     llx.ArrayData(configuredModules(class), types.String),
		"multiTenancyEnabled":         llx.BoolData(multiEnabled),
		"autoTenantCreation":          llx.BoolData(autoCreate),
		"autoTenantActivation":        llx.BoolData(autoActivate),
		"replicationFactor":           llx.IntData(replFactor),
		"asyncReplicationEnabled":     llx.BoolDataPtr(asyncReplication(class.ReplicationConfig)),
		"vectorIndexType":             llx.StringData(class.VectorIndexType),
		"generativeModule":            llx.StringDataPtr(generativeModule),
		"generativeModel":             llx.StringDataPtr(moduleModel(class.ModuleConfig, generativeModule)),
		"vectorizerModel":             llx.StringDataPtr(moduleModel(class.ModuleConfig, vectorizer)),
		"vectorizerModels":            llx.MapData(namedVectorizerModels(class.VectorConfig), types.String),
		"vectorIndexDistance":         llx.StringDataPtr(indexDistance(class.VectorIndexConfig)),
		"vectorIndexQuantization":     llx.StringDataPtr(indexQuantization(class.VectorIndexConfig)),
		"vectorIndexDistances":        llx.MapData(namedVectorIndexes(class.VectorConfig, indexDistance), types.String),
		"vectorIndexQuantizations":    llx.MapData(namedVectorIndexes(class.VectorConfig, indexQuantization), types.String),
		"rerankerModule":              llx.StringDataPtr(moduleWithPrefix(class.ModuleConfig, rerankerModulePrefix)),
		"moduleEndpoints":             llx.MapData(collectionEndpoints(class), types.String),
		"vectorizers":                 llx.MapData(namedVectorizers(class.VectorConfig), types.String),
		"objectTtlEnabled":            llx.BoolData(ttl.enabled),
		"objectTtlDefault":            llx.IntDataPtr(ttl.defaultTTL),
		"objectTtlDeleteOn":           llx.StringDataPtr(ttl.deleteOn),
		"replicationDeletionStrategy": llx.StringDataPtr(deletionStrategy),
	}
}

func tenantResourceID(collectionID, name string) string {
	return collectionID + "/tenant/" + name
}

// tenantStatusNames maps the tenant statuses the server's REST API answers with
// to the current names. The API accepts both but keeps answering with the
// original ones.
var tenantStatusNames = map[string]string{
	"HOT":        "ACTIVE",
	"COLD":       "INACTIVE",
	"FROZEN":     "OFFLOADED",
	"FREEZING":   "OFFLOADING",
	"UNFREEZING": "ONLOADING",
}

// tenantStatus returns the current name of a tenant status. A status without a
// newer name is returned as the server sent it.
func tenantStatus(status string) string {
	if name, ok := tenantStatusNames[status]; ok {
		return name
	}
	return status
}

// tenants lists the tenants of a multi-tenant collection. A collection without
// multi-tenancy has none, and the server refuses the request for it, so no
// request is made.
func (r *mqlWeaviateCollection) tenants() ([]any, error) {
	if !r.MultiTenancyEnabled.Data {
		return []any{}, nil
	}
	tenants, err := weaviateConnection(r.MqlRuntime).Tenants(weaviateContext(), r.Name.Data)
	if err != nil {
		if !plugin.StructuredErrors() && isForbidden(err) {
			return []any{}, nil
		}
		return nil, classifyError(err, "read_tenants")
	}
	list := make([]any, 0, len(tenants))
	for _, t := range tenants {
		res, err := CreateResource(r.MqlRuntime, "weaviate.collection.tenant", map[string]*llx.RawData{
			"__id":           llx.StringData(tenantResourceID(r.__id, t.Name)),
			"name":           llx.StringData(t.Name),
			"activityStatus": llx.StringData(tenantStatus(t.ActivityStatus)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// collectionsByName indexes the collections an instance lists by name, so a
// reference by name resolves against the list already read rather than with a
// request of its own.
func collectionsByName(instance *mqlWeaviateInstance) (map[string]*mqlWeaviateCollection, error) {
	collections := instance.GetCollections()
	if collections.Error != nil {
		return nil, collections.Error
	}
	out := make(map[string]*mqlWeaviateCollection, len(collections.Data))
	for _, c := range collections.Data {
		if col, ok := c.(*mqlWeaviateCollection); ok {
			out[col.Name.Data] = col
		}
	}
	return out, nil
}
