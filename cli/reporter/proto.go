// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package reporter

import (
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
)

// ToJSON converts the Report to JSON
func (r *Report) ToJSON() ([]byte, error) {
	return marshalJSON(r)
}

// JsonValue converts a structpb Value to JSON
func JsonValue(v *structpb.Value) ([]byte, error) {
	return marshalJSON(v)
}

// marshalJSON writes a message as JSON. protojson refuses a message with a
// string that is not valid UTF-8, such as the name of an asset; the invalid
// bytes are then replaced by U+FFFD in a copy.
func marshalJSON(m proto.Message) ([]byte, error) {
	b, err := protojson.Marshal(m)
	if err == nil {
		return b, nil
	}
	m = proto.Clone(m)
	if !repairStrings(m.ProtoReflect()) {
		return nil, err
	}
	return protojson.Marshal(m)
}

const replacement = string(utf8.RuneError)

// repairStrings makes every string in m valid UTF-8 and reports whether it
// changed one.
func repairStrings(m protoreflect.Message) bool {
	changed := false
	// repaired returns the value to store in place of v.
	repaired := func(kind protoreflect.Kind, v protoreflect.Value) (protoreflect.Value, bool) {
		switch kind {
		case protoreflect.StringKind:
			if s := v.String(); !utf8.ValidString(s) {
				return protoreflect.ValueOfString(strings.ToValidUTF8(s, replacement)), true
			}
		case protoreflect.MessageKind, protoreflect.GroupKind:
			if repairStrings(v.Message()) {
				changed = true
			}
		}
		return v, false
	}

	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			entries := v.Map()
			var invalidKeys []protoreflect.MapKey
			entries.Range(func(k protoreflect.MapKey, e protoreflect.Value) bool {
				if e, ok := repaired(fd.MapValue().Kind(), e); ok {
					entries.Set(k, e)
					changed = true
				}
				if fd.MapKey().Kind() == protoreflect.StringKind && !utf8.ValidString(k.String()) {
					invalidKeys = append(invalidKeys, k)
				}
				return true
			})
			for _, k := range invalidKeys {
				key := strings.ToValidUTF8(k.String(), replacement)
				// Two keys can become the same one. Keep both entries.
				for entries.Has(protoreflect.ValueOfString(key).MapKey()) {
					key += replacement
				}
				entries.Set(protoreflect.ValueOfString(key).MapKey(), entries.Get(k))
				entries.Clear(k)
				changed = true
			}
		case fd.IsList():
			list := v.List()
			for i := range list.Len() {
				if e, ok := repaired(fd.Kind(), list.Get(i)); ok {
					list.Set(i, e)
					changed = true
				}
			}
		default:
			if e, ok := repaired(fd.Kind(), v); ok {
				m.Set(fd, e)
				changed = true
			}
		}
		return true
	})
	return changed
}
