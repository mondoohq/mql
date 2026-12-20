// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package recording

import (
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// A recording keeps a resource under the id its provider gave it. A query
// names a resource by arguments instead: `file("/etc/hosts")`,
// `sshd.config("/etc/ssh/custom")`, or `sshd.config` with none. Which id a
// call resolves to is decided by the provider (a default path, a lookup in a
// list), so a reader that holds only the recording cannot derive it.
//
// The recording therefore keeps one lookup entry per create call: the
// resource and its arguments on one side, the id of the resource they
// produced on the other. The entries live in the asset's id lookups, next to
// the lookups by requested id, and are told apart by their key.

// CreateLookupKey returns the id-lookup key for a resource created with these
// arguments. The key is the resource name, two separators, and the arguments
// in the order of their names, each written as
//
//	name=<tag><length>:<value>
//
// and joined by commas. The tag is s for a string, i for an integer and b for
// a boolean; the length is the value's length in bytes, so a value may hold
// any character. A create without arguments has the key "<resource><sep><sep>".
//
// It reports false when an argument is of another type (a resource, a list, a
// map, a float, null). Such a call gets no entry: a reader cannot spell its
// arguments the same way.
func CreateLookupKey(resource string, args map[string]*llx.Primitive) (string, bool) {
	names := make([]string, 0, len(args))
	for name := range args {
		names = append(names, name)
	}
	sort.Strings(names)

	var key strings.Builder
	key.WriteString(resource)
	key.WriteString(keySep)
	key.WriteString(keySep)
	for i, name := range names {
		arg := args[name]
		if arg == nil {
			return "", false
		}
		var tag, value string
		switch types.Type(arg.Type) {
		case types.String:
			v, ok := arg.RawData().Value.(string)
			if !ok {
				return "", false
			}
			tag, value = "s", v
		case types.Int:
			v, ok := arg.RawData().Value.(int64)
			if !ok {
				return "", false
			}
			tag, value = "i", strconv.FormatInt(v, 10)
		case types.Bool:
			v, ok := arg.RawData().Value.(bool)
			if !ok {
				return "", false
			}
			tag, value = "b", strconv.FormatBool(v)
		default:
			return "", false
		}
		if i > 0 {
			key.WriteByte(',')
		}
		key.WriteString(name)
		key.WriteByte('=')
		key.WriteString(tag)
		key.WriteString(strconv.Itoa(len(value)))
		key.WriteByte(':')
		key.WriteString(value)
	}
	return key.String(), true
}
