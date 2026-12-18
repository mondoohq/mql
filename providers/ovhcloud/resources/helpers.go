// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
	"go.mondoo.com/mql/types"
)

func conn(runtime *plugin.Runtime) *connection.OvhcloudConnection {
	return runtime.Connection.(*connection.OvhcloudConnection)
}

// apiGet reads path into out and classifies a refusal. action names the IAM
// action the call needs, so a 403 without details still says what is missing.
func apiGet(runtime *plugin.Runtime, path, action string, out any) error {
	if err := conn(runtime).Get(context.Background(), path, out); err != nil {
		return connection.Classify(err, action)
	}
	return nil
}

// apiGetV2List walks a paginated v2 list endpoint.
func apiGetV2List[T any](runtime *plugin.Runtime, path, action string) ([]T, error) {
	res, err := connection.GetV2List[T](context.Background(), conn(runtime), path)
	if err != nil {
		return nil, connection.Classify(err, action)
	}
	return res, nil
}

// esc escapes one path segment of an API route.
func esc(s string) string {
	return url.PathEscape(s)
}

// ovhTime decodes the timestamps the API returns. The v1 API writes
// RFC 3339 timestamps with an offset; a few routes write a date only. An
// empty string or null decodes to no time, never to year 1. A value in no
// known layout also decodes to no time, and is logged at debug level: an error
// here would fail the whole record, and on list routes the whole list.
type ovhTime struct {
	t *time.Time
}

var ovhTimeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05Z0700",
	"2006-01-02T15:04:05",
	"2006-01-02",
}

func (o *ovhTime) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		o.t = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		o.t = nil
		return nil
	}
	for _, layout := range ovhTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			o.t = &t
			return nil
		}
	}
	log.Debug().Str("value", s).Msg("ovhcloud> timestamp in an unknown layout, reading it as null")
	o.t = nil
	return nil
}

// Time returns the decoded time, or nil when the value was absent.
func (o ovhTime) Time() *time.Time {
	return o.t
}

func (o ovhTime) data() *llx.RawData {
	return llx.TimeDataPtr(o.t)
}

// toDict converts a decoded API record into the plain map MQL dicts hold.
// Numbers become float64 and absent records become nil.
func toDict(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if string(b) == "null" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// toDictList converts a slice of records into MQL dicts.
func toDictList[T any](items []T) ([]any, error) {
	res := make([]any, 0, len(items))
	for i := range items {
		d, err := toDict(items[i])
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

func strSlice(items []string) []any {
	res := make([]any, 0, len(items))
	for _, s := range items {
		res = append(res, s)
	}
	return res
}

func strMap(m map[string]string) map[string]any {
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}

// iamMetadata is the IAM block v1 routes attach to a service.
type iamMetadata struct {
	ID          string            `json:"id"`
	URN         string            `json:"urn"`
	DisplayName string            `json:"displayName"`
	Tags        map[string]string `json:"tags"`
}

// urn is the service's IAM URN, or null when the route sent no IAM block.
func (m *iamMetadata) urn() *llx.RawData {
	if m == nil || m.URN == "" {
		return llx.NilData
	}
	return llx.StringData(m.URN)
}

// displayName is the service's display name, or null when the route sent no
// IAM block.
func (m *iamMetadata) displayName() *llx.RawData {
	if m == nil || m.DisplayName == "" {
		return llx.NilData
	}
	return llx.StringData(m.DisplayName)
}

// tags are the service's IAM tags, or null when the route sent no IAM block.
// A block without tags is an empty map.
func (m *iamMetadata) tags() *llx.RawData {
	if m == nil {
		return llx.NilData
	}
	return llx.MapData(strMap(m.Tags), types.String)
}

// isAnyAddress reports whether a CIDR block admits every address.
func isAnyAddress(cidr string) bool {
	switch strings.TrimSpace(cidr) {
	case "0.0.0.0/0", "::/0", "0.0.0.0", "::":
		return true
	}
	return false
}

func setNull[T any](v *plugin.TValue[T]) {
	v.State = plugin.StateIsSet | plugin.StateIsNull
}

func itoa(i int) string {
	return strconv.Itoa(i)
}

// lazyIndex is a map built once from an already-cached list, so resolving a
// reference is a lookup instead of a scan of the list. A failed build is not
// kept: the next call builds again.
type lazyIndex[V any] struct {
	mu sync.Mutex
	m  map[string]V
}

func (ix *lazyIndex[V]) get(build func() (map[string]V, error)) (map[string]V, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.m != nil {
		return ix.m, nil
	}
	m, err := build()
	if err != nil {
		return nil, err
	}
	ix.m = m
	return m, nil
}

// indexBy maps each element of list by key; elements with an empty key are
// left out, and the first element wins on a repeated key.
func indexBy(list []any, key func(any) string) map[string]any {
	m := make(map[string]any, len(list))
	for _, x := range list {
		k := key(x)
		if k == "" {
			continue
		}
		if _, dup := m[k]; !dup {
			m[k] = x
		}
	}
	return m
}

// pick returns the elements of index named by keys, in the order of keys,
// each at most once. A key that names nothing in the index is skipped.
func pick(index map[string]any, keys []string) []any {
	res := []any{}
	seen := map[string]bool{}
	for _, k := range keys {
		if x, ok := index[k]; ok && !seen[k] {
			seen[k] = true
			res = append(res, x)
		}
	}
	return res
}
