// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// DigitalOcean Functions are backed by Apache OpenWhisk. The DigitalOcean
// API lists namespaces, triggers and access keys but has no endpoint for
// the deployed functions (actions) themselves: those live behind each
// namespace's API host, which accepts only a namespace access key
// (key ID and secret as HTTP Basic credentials). The shared namespace
// credentials the namespace API used to return no longer authenticate, and
// an access key's secret is shown only when the key is created, so the
// keys come from DIGITALOCEAN_FUNCTIONS_ACCESS_KEYS.

// owAction is the summary an OpenWhisk `list actions` call returns. The
// list omits the full exec block, so the runtime kind and web-export
// posture come from annotations rather than dedicated fields.
type owAction struct {
	Namespace   string       `json:"namespace"`
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Updated     int64        `json:"updated"`
	Annotations []owKeyValue `json:"annotations"`
	Limits      *owLimits    `json:"limits"`
}

type owKeyValue struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

type owLimits struct {
	Timeout     int `json:"timeout"`
	Memory      int `json:"memory"`
	Logs        int `json:"logs"`
	Concurrency int `json:"concurrency"`
}

func owAnnotation(anns []owKeyValue, key string) (any, bool) {
	for _, a := range anns {
		if a.Key == key {
			return a.Value, true
		}
	}
	return nil, false
}

// owTruthy interprets an OpenWhisk annotation value as a boolean. The
// web-export and require-whisk-auth annotations may arrive as a bool, or
// as a string ("true", "raw", or an auth token), so any non-empty,
// non-false value counts as true.
func owTruthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t != "" && !strings.EqualFold(t, "false") && !strings.EqualFold(t, "no")
	case nil:
		return false
	default:
		return true
	}
}

// openWhiskWebUrl builds the endpoint a web-exported action is published on.
// OpenWhisk serves web actions at /api/v1/web/<namespace>/<package>/<action>,
// and places actions that are not in a package in the "default" package.
// Actions that are not web-exported have no such endpoint and return "".
func openWhiskWebUrl(apiHost, namespace, pkg, action string, webExported bool) string {
	if !webExported || apiHost == "" || namespace == "" {
		return ""
	}
	if pkg == "" {
		pkg = "default"
	}
	return strings.TrimRight(apiHost, "/") + "/api/v1/web/" + url.PathEscape(namespace) + "/" + url.PathEscape(pkg) + "/" + url.PathEscape(action)
}

func owString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// listOpenWhiskActions pages through a namespace's OpenWhisk actions,
// authenticating with a namespace access key.
func listOpenWhiskActions(ctx context.Context, apiHost, namespace, keyID, secret string) ([]owAction, error) {
	base := strings.TrimRight(apiHost, "/") + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/actions"
	httpClient := &http.Client{Timeout: 30 * time.Second}

	const perPage = 200
	var all []owAction
	skip := 0
	for {
		reqURL := fmt.Sprintf("%s?limit=%d&skip=%d", base, perPage, skip)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth(keyID, secret)
		req.Header.Set("Accept", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			err := fmt.Errorf("listing functions in namespace %s failed (%d): access key %s was rejected; check that it has not expired or been deleted: %s",
				namespace, resp.StatusCode, keyID, strings.TrimSpace(string(body)))
			if resp.StatusCode == http.StatusUnauthorized {
				return nil, llx.Unauthenticated(err)
			}
			return nil, llx.Forbidden(err)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("listing functions in namespace %s failed (%d): %s", namespace, resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var page []owAction
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		all = append(all, page...)
		if len(page) < perPage {
			break
		}
		skip += perPage
	}
	return all, nil
}

// owParameter is one default parameter of an action, as the single-action
// read returns it. The value is deliberately not decoded: parameters and
// environment variables hold credentials, and only their names are reported.
type owParameter struct {
	Key string `json:"key"`
	// Init marks a parameter the runtime exports as an environment variable
	// when the function starts, instead of passing it to each invocation.
	Init bool `json:"init"`
}

type owActionDetail struct {
	Parameters []owParameter `json:"parameters"`
}

// openWhiskActionUrl builds the address a single action is read from. An
// action in a package is addressed as <package>/<action>. The code is left
// out of the answer, since only the parameter names are needed.
func openWhiskActionUrl(apiHost, namespace, pkg, action string) string {
	u := strings.TrimRight(apiHost, "/") + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/actions/"
	if pkg != "" {
		u += url.PathEscape(pkg) + "/"
	}
	return u + url.PathEscape(action) + "?code=false"
}

// getOpenWhiskActionParameters reads the default parameters of one action.
// The action listing does not carry them.
func getOpenWhiskActionParameters(ctx context.Context, apiHost, namespace, pkg, action, keyID, secret string) ([]owParameter, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, openWhiskActionUrl(apiHost, namespace, pkg, action), nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(keyID, secret)
	req.Header.Set("Accept", "application/json")

	httpClient := &http.Client{Timeout: 30 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	// The body of a successful answer holds the parameter values, so it is
	// only ever quoted in an error when the request failed.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		err := fmt.Errorf("reading function %s in namespace %s failed (%d): access key %s was rejected; check that it has not expired or been deleted: %s",
			action, namespace, resp.StatusCode, keyID, strings.TrimSpace(string(body)))
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, llx.Unauthenticated(err)
		}
		return nil, llx.Forbidden(err)
	case http.StatusNotFound:
		return nil, llx.NotFound(fmt.Errorf("reading function %s in namespace %s failed (%d): %s",
			action, namespace, resp.StatusCode, strings.TrimSpace(string(body))))
	default:
		return nil, fmt.Errorf("reading function %s in namespace %s failed (%d): %s",
			action, namespace, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var detail owActionDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		// The decode error may quote the body, which holds the values.
		return nil, llx.MalformedData(fmt.Errorf("reading function %s in namespace %s: the answer is not a valid action document", action, namespace))
	}
	return detail.Parameters, nil
}

// splitOwParameterNames sorts an action's parameters into the names of those
// passed to each invocation and the names of those exported as environment
// variables. Both lists are sorted and never nil.
func splitOwParameterNames(params []owParameter) (parameters, environment []any) {
	var p, e []string
	for _, kv := range params {
		if kv.Key == "" {
			continue
		}
		if kv.Init {
			e = append(e, kv.Key)
		} else {
			p = append(p, kv.Key)
		}
	}
	slices.Sort(p)
	slices.Sort(e)
	return toStringSlice(p), toStringSlice(e)
}

// mqlDigitaloceanFunctionActionInternal carries what the single-action read
// needs, and its answer. The access key is kept by ID only; the secret stays
// on the connection.
type mqlDigitaloceanFunctionActionInternal struct {
	apiHost     string
	owNamespace string
	accessKeyID string

	parametersLock    sync.Mutex
	parametersFetched bool
	cacheParameters   []any
	cacheEnvironment  []any
}

// fetchParameterNames reads the action's parameters once and serves both name
// fields from it. A failed read is not kept, so it is tried again.
func (r *mqlDigitaloceanFunctionAction) fetchParameterNames() error {
	r.parametersLock.Lock()
	defer r.parametersLock.Unlock()
	if r.parametersFetched {
		return nil
	}
	if r.apiHost == "" || r.owNamespace == "" {
		return fmt.Errorf("function %s carries no namespace API host to read its parameters from", r.Name.Data)
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	secret, ok := conn.FunctionsAccessKeys()[r.accessKeyID]
	if !ok {
		return llx.Unauthenticated(fmt.Errorf("reading function %s needs the namespace access key %s, which is no longer in %s",
			r.Name.Data, r.accessKeyID, connection.FunctionsAccessKeysEnv))
	}
	params, err := getOpenWhiskActionParameters(context.Background(), r.apiHost, r.owNamespace, r.Package.Data, r.Name.Data, r.accessKeyID, secret)
	if err != nil {
		return err
	}
	r.cacheParameters, r.cacheEnvironment = splitOwParameterNames(params)
	r.parametersFetched = true
	return nil
}

func (r *mqlDigitaloceanFunctionAction) parameterNames() ([]any, error) {
	if err := r.fetchParameterNames(); err != nil {
		return nil, err
	}
	return r.cacheParameters, nil
}

func (r *mqlDigitaloceanFunctionAction) environmentVariableNames() ([]any, error) {
	if err := r.fetchParameterNames(); err != nil {
		return nil, err
	}
	return r.cacheEnvironment, nil
}

// selectFunctionsAccessKey picks the configured access key that belongs to
// a namespace. Access keys are scoped to one namespace, and the namespace's
// key IDs come from the DigitalOcean API, so a key is matched by its ID.
// When the namespace's keys could not be listed (nsKeyIDs is nil), a single
// configured key is used as is.
func selectFunctionsAccessKey(namespace string, configured map[string]string, nsKeyIDs []string) (string, string, error) {
	if len(configured) == 0 {
		return "", "", llx.Unauthenticated(fmt.Errorf("listing functions in namespace %s needs a namespace access key: "+
			"DigitalOcean retired the shared namespace credentials, and an access key's secret is only shown when the key is created. "+
			"Set %s to <key-id>:<secret> (comma-separate keys for several namespaces)", namespace, connection.FunctionsAccessKeysEnv))
	}
	if nsKeyIDs == nil {
		if len(configured) == 1 {
			for id, secret := range configured {
				return id, secret, nil
			}
		}
		return "", "", fmt.Errorf("listing functions in namespace %s: cannot tell which configured access key belongs to it because the namespace's access keys could not be listed", namespace)
	}
	for _, id := range nsKeyIDs {
		if secret, ok := configured[id]; ok {
			return id, secret, nil
		}
	}
	return "", "", llx.Unauthenticated(fmt.Errorf("listing functions in namespace %s needs a namespace access key: none of the keys in %s belongs to this namespace", namespace, connection.FunctionsAccessKeysEnv))
}

func (r *mqlDigitaloceanFunctionNamespace) accessKeys() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	keys, _, err := client.Functions.ListAccessKeys(context.Background(), r.Namespace.Data)
	if err != nil {
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, err
	}

	all := make([]any, 0, len(keys))
	for _, k := range keys {
		id, err := resourceID("digitalocean.function.accessKey", r.Namespace.Data, k.ID)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.function.accessKey", map[string]*llx.RawData{
			"__id":          llx.StringData(id),
			"namespaceUuid": llx.StringData(r.Uuid.Data),
			"id":            llx.StringData(k.ID),
			"name":          llx.StringData(k.Name),
			"createdAt":     llx.TimeDataPtr(timePtr(k.CreatedAt)),
			"updatedAt":     llx.TimeDataPtr(timePtr(k.UpdatedAt)),
			"lastUsedAt":    llx.TimeDataPtr(timePtr(k.LastUsedAt)),
			"expiresAt":     llx.TimeDataPtr(timePtr(k.ExpiresAt)),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanFunctionNamespace) functions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	ctx := context.Background()

	// The namespace list returns an empty uuid, so fetch the namespace
	// directly for it and the API host. The namespace name is the
	// identifier here: requesting an empty id resolves to the collection
	// endpoint, which decodes to no namespace at all.
	ns, _, err := client.Functions.GetNamespace(ctx, r.Namespace.Data)
	if err != nil {
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, err
	}
	if ns == nil {
		return []any{}, nil
	}
	if ns.ApiHost == "" {
		// Without an API host there is nothing to list functions from.
		return []any{}, nil
	}

	// A token that cannot list the namespace's access keys leaves nsKeyIDs
	// nil, and the key choice falls back to a single configured key.
	var nsKeyIDs []string
	configured := conn.FunctionsAccessKeys()
	if len(configured) > 0 {
		if keys, _, err := client.Functions.ListAccessKeys(ctx, r.Namespace.Data); err == nil {
			nsKeyIDs = make([]string, 0, len(keys))
			for _, k := range keys {
				nsKeyIDs = append(nsKeyIDs, k.ID)
			}
		}
	}
	keyID, secret, err := selectFunctionsAccessKey(r.Namespace.Data, configured, nsKeyIDs)
	if err != nil {
		return nil, err
	}

	actions, err := listOpenWhiskActions(ctx, ns.ApiHost, r.Namespace.Data, keyID, secret)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(actions))
	for _, a := range actions {
		// The action's namespace field is "<namespace>" or
		// "<namespace>/<package>".
		nsName, pkg := a.Namespace, ""
		if idx := strings.IndexByte(a.Namespace, '/'); idx >= 0 {
			nsName, pkg = a.Namespace[:idx], a.Namespace[idx+1:]
		}

		runtime := ""
		if v, ok := owAnnotation(a.Annotations, "exec"); ok {
			runtime = owString(v)
		}
		webExported := false
		if v, ok := owAnnotation(a.Annotations, "web-export"); ok {
			webExported = owTruthy(v)
		}
		requiresApiKey := false
		if v, ok := owAnnotation(a.Annotations, "require-whisk-auth"); ok {
			requiresApiKey = owTruthy(v)
		}

		var timeoutMs, memoryMb, logSizeMb, concurrency int64
		if a.Limits != nil {
			timeoutMs = int64(a.Limits.Timeout)
			memoryMb = int64(a.Limits.Memory)
			logSizeMb = int64(a.Limits.Logs)
			concurrency = int64(a.Limits.Concurrency)
		}

		var updatedAt *time.Time
		if a.Updated > 0 {
			t := time.UnixMilli(a.Updated)
			updatedAt = &t
		}

		id, err := resourceID("digitalocean.function.action", r.Namespace.Data, pkg, a.Name)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.function.action", map[string]*llx.RawData{
			"__id": llx.StringData(id),
			// The namespace listing leaves uuid empty; the single-namespace
			// read above is where the real one comes from.
			"namespaceUuid":  llx.StringData(ns.UUID),
			"name":           llx.StringData(a.Name),
			"package":        llx.StringData(pkg),
			"version":        llx.StringData(a.Version),
			"runtime":        llx.StringData(runtime),
			"webExported":    llx.BoolData(webExported),
			"requiresApiKey": llx.BoolData(requiresApiKey),
			"webUrl":         llx.StringData(openWhiskWebUrl(ns.ApiHost, nsName, pkg, a.Name, webExported)),
			"timeoutMs":      llx.IntData(timeoutMs),
			"memoryMb":       llx.IntData(memoryMb),
			"logSizeMb":      llx.IntData(logSizeMb),
			"concurrency":    llx.IntData(concurrency),
			"updatedAt":      llx.TimeDataPtr(updatedAt),
		})
		if err != nil {
			return nil, err
		}
		action := res.(*mqlDigitaloceanFunctionAction)
		action.apiHost = ns.ApiHost
		action.owNamespace = nsName
		action.accessKeyID = keyID
		all = append(all, res)
	}
	return all, nil
}
