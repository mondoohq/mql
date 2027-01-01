// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"math"
	"reflect"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/openstack/connection"
	"go.mondoo.com/mql/types"
)

func conn(runtime *plugin.Runtime) *connection.OpenstackConnection {
	return runtime.Connection.(*connection.OpenstackConnection)
}

// userOptionBool reads a Keystone user option key as a bool. Absent or
// non-bool values resolve to false, matching Keystone's default behaviour
// when an option is unset.
func userOptionBool(options map[string]any, key string) bool {
	if options == nil {
		return false
	}
	v, ok := options[key].(bool)
	return ok && v
}

func ctx() context.Context {
	return context.Background()
}

// translateOpenstackError maps 401/403/404 to "no data" so a missing
// capability (e.g. non-admin token calling Keystone list APIs) doesn't fail
// the whole query. Use this for list endpoints — for single-item Get calls,
// use translateGetError so a real "not found" surfaces. Mirrors the AWS
// Is400AccessDenied pattern.
func translateOpenstackError(err error) error {
	if err == nil {
		return nil
	}
	if resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err); ok {
		switch resp.Actual {
		case 401, 403, 404:
			log.Warn().Err(err).Int("status", resp.Actual).Msg("openstack> permission denied or not found; returning empty result")
			return nil
		}
	}
	return err
}

// translateGetError is the single-item-Get equivalent of
// translateOpenstackError: 401/403 (no permission) become nil so a non-admin
// token doesn't fail the query, but 404 (resource genuinely missing)
// propagates so callers can surface it.
func translateGetError(err error) error {
	if err == nil {
		return nil
	}
	if resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err); ok {
		switch resp.Actual {
		case 401, 403:
			log.Warn().Err(err).Int("status", resp.Actual).Msg("openstack> permission denied; returning empty result")
			return nil
		}
	}
	return err
}

// serviceMissing reports whether err indicates the service or endpoint is
// absent from the Keystone catalog — the OpenStack way of saying "this
// deployment doesn't run that service". Callers should treat this as "no
// data" rather than a failure so a Cinder-less cloud can still query Nova.
func serviceMissing(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[gophercloud.ErrServiceNotFound](err); ok {
		return true
	}
	var ep gophercloud.ErrEndpointNotFound
	return errors.As(err, &ep)
}

func stringSlice(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func stringSliceData(in []string) *llx.RawData {
	return llx.ArrayData(stringSlice(in), types.String)
}

func stringMap(in map[string]string) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func stringMapData(in map[string]string) *llx.RawData {
	return llx.MapData(stringMap(in), types.String)
}

// dictSliceData wraps a slice of map[string]any (or nil) as a []dict field.
func dictSliceData(in []any) *llx.RawData {
	return llx.ArrayData(dictSlice(in), types.Dict)
}

// dictData wraps a map (or nil) as a dict field.
func dictData(in map[string]any) *llx.RawData {
	return llx.DictData(dictMap(in))
}

// dictMap returns a copy of in that a dict field can hold. Nil becomes an
// empty map.
func dictMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = dictValue(v)
	}
	return out
}

// dictSlice returns a copy of in that a []dict field can hold. Nil becomes an
// empty slice.
func dictSlice(in []any) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = dictValue(v)
	}
	return out
}

// dictValue converts v into a value a dict can hold. A dict takes only bool,
// int64, float64, string, []any and map[string]any, and fails on anything
// else when the field is read, while the SDK structs carry int and time.Time.
// Integers of every width become int64, floats float64, and a time its
// RFC 3339 text, since a dict has no time type; a zero time is null.
func dictValue(v any) any {
	switch x := v.(type) {
	case nil, bool, int64, float64, string:
		return x
	case time.Time:
		if x.IsZero() {
			return nil
		}
		return x.UTC().Format(time.RFC3339)
	case *time.Time:
		if x == nil {
			return nil
		}
		return dictValue(*x)
	case map[string]any:
		return dictMap(x)
	case []any:
		return dictSlice(x)
	}

	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		// A value above the int64 range would flip its sign; keep its
		// magnitude as a float instead.
		if u := rv.Uint(); u > math.MaxInt64 {
			return float64(u)
		}
		return int64(rv.Uint())
	case reflect.Float32, reflect.Float64:
		return rv.Float()
	case reflect.String:
		return rv.String()
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		return dictValue(rv.Elem().Interface())
	case reflect.Slice, reflect.Array:
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = dictValue(rv.Index(i).Interface())
		}
		return out
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return v
		}
		out := make(map[string]any, rv.Len())
		for _, k := range rv.MapKeys() {
			out[k.String()] = dictValue(rv.MapIndex(k).Interface())
		}
		return out
	}
	return v
}

// timePtr returns a pointer to t, or nil if t is the zero value. OpenStack
// returns the zero time for unset timestamps (e.g. terminated_at while running).
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// expiredAt reports whether an expiry has passed at now. It returns nil for the
// zero time, which is how an unset expiry arrives, so that a credential without
// an expiry reads as unknown instead of "not expired".
func expiredAt(expiresAt, now time.Time) *bool {
	if expiresAt.IsZero() {
		return nil
	}
	expired := !expiresAt.After(now)
	return &expired
}

// stringArg returns a string argument from an init args map. Returns
// (zero-value, false) when the arg is missing or the wrong type.
func stringArg(args map[string]*llx.RawData, key string) (string, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.Value.(string)
	if !ok {
		return "", false
	}
	return s, true
}

// initSyntheticID synthesizes an `__id` of `<resource>/<idValue>` from
// args[idField] when an init function is invoked without a pre-set `__id`
// (e.g., from a cross-resource accessor that only knows the natural key).
// Without this, NewResource produces a resource with no cache key, which
// breaks runtime serialization with "cannot convert primitive with NO type
// information".
func initSyntheticID(resourceName, idField string, args map[string]*llx.RawData) {
	if v, ok := args["__id"]; ok && v != nil && v.Value != nil {
		return
	}
	id, ok := stringArg(args, idField)
	if !ok || id == "" {
		return
	}
	args["__id"] = llx.StringData(resourceName + "/" + id)
}
