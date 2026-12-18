// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/twilio/connection"
)

type mqlTwilioInternal struct {
	// indexes holds the account's lists keyed for lookups, built once per
	// list and key by index.
	indexLock sync.Mutex
	indexes   map[string]map[string]plugin.Resource

	lock sync.Mutex
	// smsPumping caches the SMS pumping protection settings, read once for
	// the four fields that report them.
	smsPumping        *smsPumpingProtectionRecord
	smsPumpingFetched bool
}

func (r *mqlTwilio) id() (string, error) {
	return "twilio", nil
}

func twilioConn(runtime *plugin.Runtime) *connection.TwilioConnection {
	return runtime.Connection.(*connection.TwilioConnection)
}

// twilioRoot returns the root resource, whose list fields the runtime caches.
// References between resources resolve against those lists instead of one
// lookup per reference.
func twilioRoot(runtime *plugin.Runtime) (*mqlTwilio, error) {
	res, err := CreateResource(runtime, "twilio", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTwilio), nil
}

// parseTime reads a Twilio timestamp. The 2010-04-01 API writes RFC 2822
// dates ("Mon, 16 Aug 2010 03:45:01 +0000"), the product APIs RFC 3339. An
// empty or unparseable value is nil, never the zero time.
func parseTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC1123Z, time.RFC3339, time.RFC1123} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// allHTTPS reports whether every non-empty URL uses the https scheme. A list
// with no URL set is true: no webhook is sent in the clear.
func allHTTPS(urls ...string) bool {
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "https") {
			return false
		}
	}
	return true
}

// sidResource is any resource keyed by a Twilio SID.
type sidResource interface {
	plugin.Resource
	GetSid() *plugin.TValue[string]
}

func sidOf(r plugin.Resource) string {
	if s, ok := r.(sidResource); ok {
		return s.GetSid().Data
	}
	return ""
}

// index returns the account's list read by list, keyed by keyOf. It is built
// once per list and key, so resolving many references costs one map lookup
// each instead of a scan of the list. A list that fails is not cached, so a
// later call retries it.
func (r *mqlTwilio) index(name string, list func(*mqlTwilio) *plugin.TValue[[]any], keyOf func(plugin.Resource) string) (map[string]plugin.Resource, error) {
	r.indexLock.Lock()
	idx, ok := r.indexes[name]
	r.indexLock.Unlock()
	if ok {
		return idx, nil
	}

	items := list(r)
	if items.Error != nil {
		return nil, items.Error
	}
	idx = buildIndex(items.Data, keyOf)

	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.indexes == nil {
		r.indexes = map[string]map[string]plugin.Resource{}
	}
	if cached, ok := r.indexes[name]; ok {
		return cached, nil
	}
	r.indexes[name] = idx
	return idx, nil
}

// buildIndex keys the resources in list by keyOf. The first resource wins
// when two share a key; an empty key is skipped.
func buildIndex(list []any, keyOf func(plugin.Resource) string) map[string]plugin.Resource {
	idx := make(map[string]plugin.Resource, len(list))
	for _, item := range list {
		r, ok := item.(plugin.Resource)
		if !ok {
			continue
		}
		k := keyOf(r)
		if k == "" {
			continue
		}
		if _, dup := idx[k]; !dup {
			idx[k] = r
		}
	}
	return idx
}

// bySid returns the resource with the given sid in the account's list read
// by list, or nil when the list does not hold it.
func bySid[T plugin.Resource](runtime *plugin.Runtime, name string, list func(*mqlTwilio) *plugin.TValue[[]any], sid string) (T, error) {
	var zero T
	if sid == "" {
		return zero, nil
	}
	root, err := twilioRoot(runtime)
	if err != nil {
		return zero, err
	}
	idx, err := root.index(name+"/sid", list, sidOf)
	if err != nil {
		return zero, err
	}
	if r, ok := idx[sid].(T); ok {
		return r, nil
	}
	return zero, nil
}

// initBySid resolves `<resource>(sid: "...")` against the account's list of
// that kind, which the runtime reads once, instead of one API call per
// lookup. A sid the list does not hold is a not-found error.
func initBySid(runtime *plugin.Runtime, args map[string]*llx.RawData, resource string, list func(*mqlTwilio) *plugin.TValue[[]any]) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	return initByKey(runtime, args, resource, "sid", list, sidOf)
}

// initByKey resolves a resource whose selection key is the string field key
// against the account's list of that kind. A key the list does not hold is a
// not-found error.
func initByKey(runtime *plugin.Runtime, args map[string]*llx.RawData, resource, key string, list func(*mqlTwilio) *plugin.TValue[[]any], keyOf func(plugin.Resource) string) (map[string]*llx.RawData, plugin.Resource, error) {
	arg, ok := args[key]
	if !ok {
		return nil, nil, fmt.Errorf("%s requires %s", resource, key)
	}
	want, _ := arg.Value.(string)
	if want == "" {
		return nil, nil, fmt.Errorf("%s requires a non-empty %s", resource, key)
	}
	root, err := twilioRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	idx, err := root.index(resource+"/"+key, list, keyOf)
	if err != nil {
		return nil, nil, err
	}
	if r, ok := idx[want]; ok {
		return nil, r, nil
	}
	return nil, nil, fmt.Errorf("%s with %s %q not found", resource, key, want)
}

// setURL sets the <name>UrlHost and <name>UrlScheme fields of args from a
// webhook URL. Only the host (with its port) and the scheme are kept: the path
// and query can carry tokens and the user info a password. Both are null when
// no URL is set; the host is null when the URL has none.
func setURL(args map[string]*llx.RawData, name, raw string) {
	host, scheme := llx.NilData, llx.NilData
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if u, err := url.Parse(raw); err == nil {
			if u.Host != "" {
				host = llx.StringData(strings.ToLower(u.Host))
			}
			if u.Scheme != "" {
				scheme = llx.StringData(strings.ToLower(u.Scheme))
			}
		}
	}
	args[name+"UrlHost"] = host
	args[name+"UrlScheme"] = scheme
}

func listOf[T any](ctx context.Context, conn *connection.TwilioConnection, host, path, key string) ([]T, error) {
	items, err := connection.List[T](ctx, conn, host, path, key)
	if err != nil {
		return nil, conn.Classify(err)
	}
	return items, nil
}
