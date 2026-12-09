// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// FieldValues are the values that a field can have, for each type of raw
// value. A type with no values is not limited.
//
// A caller limits the values of a field with CompilerConfig.FieldValues. The
// compiler then fails each place where the MQL uses that field with a raw
// value that is not one of them. A raw value is a string, a regular
// expression or an integer that is written in the MQL, also as an item of a
// list.
//
//	asset.platform == "made-up"              each operator, such as == != < > <= >=
//	asset.platform == /^made-up/             a regular expression must match a value
//	asset.platform.in(["ubuntu", "made-up"]) in, notIn
//	asset.platform.contains("made-up")       a part of a string must be in a value
//	asset.family.contains("made-up")         contains, where, all, any, one, none,
//	                                         containsOnly, containsAll, containsNone
//	                                         on a field that is a list
//
// The compiler does not check a value that comes from a variable, a property
// or another field.
type FieldValues struct {
	// Strings are the values for a raw string. A raw regular expression must
	// match one of them.
	Strings []string
	// Ints are the values for a raw integer.
	Ints []int64
}

// fieldValueMatch is how a raw string must agree with the values of a field.
type fieldValueMatch int

const (
	// fieldValueIsEqual: the string is one of the values.
	fieldValueIsEqual fieldValueMatch = iota
	// fieldValueIsPart: the string is a part of one of the values.
	fieldValueIsPart
)

// checkComparedFieldValue checks the two sides of an operator: the field can
// be on the left or on the right.
func (c *compiler) checkComparedFieldValue(leftRef uint64, right *llx.Primitive) error {
	if err := c.checkFieldValues(leftRef, right, fieldValueIsEqual); err != nil {
		return err
	}

	rightRef, ok := right.RefV2()
	left := c.Result.CodeV2.Chunk(leftRef)
	if !ok || left.Call != llx.Chunk_PRIMITIVE {
		return nil
	}
	return c.checkFieldValues(rightRef, left.Primitive, fieldValueIsEqual)
}

// checkFieldValues fails when the ref is a field with limited values, and a
// raw value in the primitive does not agree with them.
func (c *compiler) checkFieldValues(ref uint64, raw *llx.Primitive, match fieldValueMatch) error {
	if len(c.FieldValues) == 0 {
		return nil
	}
	field := c.fieldOfRef(ref)
	allowed, limited := c.FieldValues[field]
	if !limited {
		return nil
	}
	data := raw.RawData()
	return checkRawValue(field, allowed, data.Type, data.Value, match)
}

// fieldOfRef returns "<resource>.<field>" when the chunk of the ref reads a
// field of a resource that the code names directly, such as asset.platform.
// It returns "" for each other chunk.
func (c *compiler) fieldOfRef(ref uint64) string {
	field := c.Result.CodeV2.Chunk(ref)
	if field.Call != llx.Chunk_FUNCTION || field.Function == nil ||
		field.Function.Binding == 0 || len(field.Function.Args) != 0 {
		return ""
	}

	resource := c.Result.CodeV2.Chunk(field.Function.Binding)
	if (resource.Function != nil && resource.Function.Binding != 0) || c.Schema.Lookup(resource.Id) == nil {
		return ""
	}
	return resource.Id + "." + field.Id
}

// checkRawValue fails when the raw value does not agree with the values that
// the field has for its type. It checks each item of a list. A value that is
// not raw, such as a reference, has another type and passes.
func checkRawValue(field string, allowed FieldValues, typ types.Type, value any, match fieldValueMatch) error {
	switch raw := value.(type) {
	case []any:
		for _, item := range raw {
			if err := checkRawValue(field, allowed, typ.Child(), item, match); err != nil {
				return err
			}
		}
	case int64:
		if len(allowed.Ints) != 0 && !slices.Contains(allowed.Ints, raw) {
			return fmt.Errorf("%d is not a value of %s", raw, field)
		}
	case string:
		return checkRawString(field, allowed.Strings, typ, raw, match)
	}
	return nil
}

func checkRawString(field string, values []string, typ types.Type, text string, match fieldValueMatch) error {
	switch {
	case len(values) == 0:
		return nil
	case typ == types.Regex:
		expression, err := regexp.Compile(text)
		if err == nil && !slices.ContainsFunc(values, expression.MatchString) {
			return fmt.Errorf("/%s/ matches no value of %s", text, field)
		}
	case match == fieldValueIsPart:
		if !slices.ContainsFunc(values, valuePart(text).isIn) {
			return fmt.Errorf("%q is not a part of a value of %s", text, field)
		}
	case !slices.Contains(values, text):
		return fmt.Errorf("%q is not a value of %s", text, field)
	}
	return nil
}

// valuePart is a raw string that must be a part of a value.
type valuePart string

func (p valuePart) isIn(value string) bool {
	return strings.Contains(value, string(p))
}
