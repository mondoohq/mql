// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc/parser"
	"go.mondoo.com/mql/types"
)

// FieldValues are the values that a field can have, for each type of raw
// value. A type with no values is not limited.
type FieldValues struct {
	// Strings are the values for a raw string. A raw regular expression must
	// match one of them.
	Strings []string
	// Ints are the values for a raw integer.
	Ints []int64
}

// A caller can limit the values of a field with CompilerConfig.FieldValues.
// The compiler then fails each place where the MQL uses that field with a raw
// value that is not one of them. A raw value is a string, a regular
// expression or an integer that is written in the MQL, also as an item of a
// list.
//
//	asset.platform == "made-up"              each operator, such as == != < > <= >=
//	asset.platform == /^made-up/             a regular expression must match a value
//	asset.platform.in(["ubuntu", "made-up"]) in, notIn
//	asset.platform.contains("made-up")       a part of a string must be in a value
//	asset.family.contains("made-up")         contains, containsOnly, containsAll,
//	                                         containsNone on a field that is a list
//
// The compiler does not check a value that comes from a variable, a property
// or another field.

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
	if len(c.FieldValues) == 0 {
		return nil
	}
	if err := c.checkFieldValues(leftRef, right, fieldValueIsEqual); err != nil {
		return err
	}

	rightRef, ok := right.RefV2()
	left := c.Result.CodeV2.Chunk(leftRef)
	if !ok || left == nil || left.Call != llx.Chunk_PRIMITIVE {
		return nil
	}
	return c.checkFieldValues(rightRef, left.Primitive, fieldValueIsEqual)
}

// checkContainedFieldValue checks the argument of contains on a field that is
// a list, when the argument is a string or a regular expression.
func (c *compiler) checkContainedFieldValue(ref uint64, call *parser.Call) error {
	if len(c.FieldValues) == 0 || call == nil || len(call.Function) != 1 {
		return nil
	}
	value, ok := literalOf(call.Function[0].Value)
	if !ok {
		return nil
	}
	return c.checkFieldValues(ref, value, fieldValueIsEqual)
}

// checkFieldValues fails when the ref is a field with limited values, and a
// raw value in the primitive does not agree with them.
func (c *compiler) checkFieldValues(ref uint64, raw *llx.Primitive, match fieldValueMatch) error {
	if len(c.FieldValues) == 0 {
		return nil
	}
	field, ok := c.fieldOfRef(ref)
	if !ok {
		return nil
	}
	values, limited := c.FieldValues[field]
	if !limited {
		return nil
	}

	for _, value := range rawValuesOf(raw) {
		if err := checkRawValue(field, values, value, match); err != nil {
			return err
		}
	}
	return nil
}

// rawValuesOf returns the strings, regular expressions and integers that the
// primitive has as raw values: the primitive itself, or the items of a list.
func rawValuesOf(primitive *llx.Primitive) []*llx.Primitive {
	if primitive == nil {
		return nil
	}
	switch typ := types.Type(primitive.Type); {
	case typ == types.String || typ == types.Regex || typ == types.Int:
		return []*llx.Primitive{primitive}
	case typ.IsArray():
		var values []*llx.Primitive
		for _, item := range primitive.Array {
			values = append(values, rawValuesOf(item)...)
		}
		return values
	}
	return nil
}

// checkRawValue fails when the raw value does not agree with the values that
// the field has for its type.
func checkRawValue(field string, values FieldValues, raw *llx.Primitive, match fieldValueMatch) error {
	switch types.Type(raw.Type) {
	case types.Int:
		return checkRawInt(field, values.Ints, raw)
	case types.Regex:
		return checkRawRegex(field, values.Strings, string(raw.Value))
	}
	return checkRawString(field, values.Strings, string(raw.Value), match)
}

func checkRawString(field string, values []string, text string, match fieldValueMatch) error {
	if len(values) == 0 {
		return nil
	}
	if match == fieldValueIsPart && !isPartOfOne(values, text) {
		return fmt.Errorf("%q is not a part of a value of %s", text, field)
	}
	if match == fieldValueIsEqual && !slices.Contains(values, text) {
		return fmt.Errorf("%q is not a value of %s", text, field)
	}
	return nil
}

// checkRawRegex fails when the regular expression matches none of the values.
func checkRawRegex(field string, values []string, text string) error {
	expression, err := regexp.Compile(text)
	if err != nil || len(values) == 0 || slices.ContainsFunc(values, expression.MatchString) {
		return nil
	}
	return fmt.Errorf("/%s/ matches no value of %s", text, field)
}

func checkRawInt(field string, values []int64, raw *llx.Primitive) error {
	number, ok := raw.RawData().Value.(int64)
	if !ok || len(values) == 0 || slices.Contains(values, number) {
		return nil
	}
	return fmt.Errorf("%d is not a value of %s", number, field)
}

// isPartOfOne reports if one of the values contains the part.
func isPartOfOne(values []string, part string) bool {
	for _, value := range values {
		if strings.Contains(value, part) {
			return true
		}
	}
	return false
}

// fieldOfRef returns "<resource>.<field>" when the chunk of the ref reads a
// field of a resource that the code names directly, such as asset.platform.
func (c *compiler) fieldOfRef(ref uint64) (string, bool) {
	field := c.Result.CodeV2.Chunk(ref)
	if field == nil || field.Call != llx.Chunk_FUNCTION || field.Function == nil ||
		field.Function.Binding == 0 || len(field.Function.Args) != 0 {
		return "", false
	}

	resource := c.Result.CodeV2.Chunk(field.Function.Binding)
	if resource == nil || resource.Call != llx.Chunk_FUNCTION ||
		(resource.Function != nil && resource.Function.Binding != 0) ||
		c.Schema.Lookup(resource.Id) == nil {
		return "", false
	}
	return resource.Id + "." + field.Id, true
}

// literalOf returns the expression as a primitive when it is one string or
// one regular expression and no more.
func literalOf(expression *parser.Expression) (*llx.Primitive, bool) {
	if expression == nil || len(expression.Operations) != 0 {
		return nil, false
	}
	operand := expression.Operand
	if operand == nil || operand.Value == nil || len(operand.Calls) != 0 || len(operand.Block) != 0 {
		return nil, false
	}
	if operand.Value.String != nil {
		return llx.StringPrimitive(*operand.Value.String), true
	}
	if operand.Value.Regex != nil {
		return llx.RegexPrimitive(*operand.Value.Regex), true
	}
	return nil, false
}
