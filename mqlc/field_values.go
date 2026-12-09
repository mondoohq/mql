// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"fmt"
	"regexp"
	"slices"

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
//	asset.platform.contains("made-up")       contains: the string must be a value,
//	                                         a part of a value is not enough
//	asset.family.contains("made-up")         contains, where, all, any, one, none,
//	                                         containsOnly, containsAll, containsNone
//	                                         on a field that is a list
//
// The compiler does not check a value that comes from a variable, a property
// or another field. For an operator, it checks the form with the field on the
// left: it does not check "made-up" == asset.platform.
type FieldValues struct {
	// Strings are the values for a raw string. A raw regular expression must
	// match one of them.
	Strings []string
	// Ints are the values for a raw integer.
	Ints []int64
}

// checkFieldValues fails when the ref is a field with limited values, and a
// raw value in the primitive does not agree with them. The name of the field
// is the label that the compiler gives its chunk, such as asset.platform.
func (c *compiler) checkFieldValues(ref uint64, raw *llx.Primitive) error {
	if len(c.FieldValues) == 0 {
		return nil
	}
	field, err := createLabel(c.Result, ref, c.Schema)
	allowed, limited := c.FieldValues[field]
	if err != nil || !limited {
		return nil
	}
	if raw == nil {
		return fmt.Errorf("cannot check the values of %s: the value to compare it with is missing", field)
	}
	data := raw.RawData()
	return checkRawValue(field, allowed, data.Type, data.Value)
}

// checkRawValue fails when the raw value does not agree with the values that
// the field has for its type. It checks each item of a list. A value that is
// not raw, such as a reference, has another type and passes.
func checkRawValue(field string, allowed FieldValues, typ types.Type, value any) error {
	switch raw := value.(type) {
	case []any:
		for _, item := range raw {
			if err := checkRawValue(field, allowed, typ.Child(), item); err != nil {
				return err
			}
		}
	case int64:
		if len(allowed.Ints) != 0 && !slices.Contains(allowed.Ints, raw) {
			return fmt.Errorf("%d is not a value of %s", raw, field)
		}
	case string:
		return checkRawString(field, allowed.Strings, typ, raw)
	}
	return nil
}

func checkRawString(field string, values []string, typ types.Type, text string) error {
	switch {
	case len(values) == 0:
		return nil
	case typ == types.Regex:
		expression, err := regexp.Compile(text)
		if err == nil && !slices.ContainsFunc(values, expression.MatchString) {
			return fmt.Errorf("/%s/ matches no value of %s", text, field)
		}
	case !slices.Contains(values, text):
		return fmt.Errorf("%q is not a value of %s", text, field)
	}
	return nil
}
