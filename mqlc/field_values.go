// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"fmt"
	"regexp"
	"slices"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc/parser"
	"go.mondoo.com/mql/types"
)

// A caller can limit the values of a field with CompilerConfig.FieldValues.
// The compiler then fails a comparison of that field with a value that is not
// one of them:
//
//	asset.platform == "made-up"          a string that is not a value
//	asset.platform == /^made-up/         a regular expression that matches no value
//	asset.family.contains("made-up")     the same for a field that is a list
//
// It checks only a string or a regular expression that is written in the
// MQL. It does not check a value that comes from a variable, a property or
// another field.

// checkComparedFieldValue checks the two sides of `==` and `!=`: the field can
// be on the left or on the right.
func (c *compiler) checkComparedFieldValue(leftRef uint64, right *llx.Primitive) error {
	if len(c.FieldValues) == 0 {
		return nil
	}
	if err := c.checkFieldValue(leftRef, right); err != nil {
		return err
	}

	rightRef, ok := right.RefV2()
	left := c.Result.CodeV2.Chunk(leftRef)
	if !ok || left == nil || left.Call != llx.Chunk_PRIMITIVE {
		return nil
	}
	return c.checkFieldValue(rightRef, left.Primitive)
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
	return c.checkFieldValue(ref, value)
}

// checkFieldValue fails when the ref is a field with limited values, and the
// value is a string that is not one of them or a regular expression that
// matches none of them.
func (c *compiler) checkFieldValue(ref uint64, value *llx.Primitive) error {
	field, ok := c.fieldOfRef(ref)
	if !ok || value == nil {
		return nil
	}
	values, limited := c.FieldValues[field]
	if !limited {
		return nil
	}

	switch types.Type(value.Type) {
	case types.String:
		if !slices.Contains(values, string(value.Value)) {
			return fmt.Errorf("%q is not a value of %s", string(value.Value), field)
		}
	case types.Regex:
		expression, err := regexp.Compile(string(value.Value))
		if err != nil {
			return nil
		}
		if !slices.ContainsFunc(values, expression.MatchString) {
			return fmt.Errorf("/%s/ matches no value of %s", string(value.Value), field)
		}
	}
	return nil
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
