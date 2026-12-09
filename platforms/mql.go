// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package platforms

import (
	"slices"

	"go.mondoo.com/mql/mqlc/parser"
)

// Reads are the places where a piece of MQL reads the platform name or the
// family of the asset.
type Reads struct {
	// Names are the strings that the MQL compares asset.platform with, by ==
	// or by !=. They are sorted and each name is there one time.
	Names []string
	// Families are the strings that the MQL looks for in asset.family, with
	// asset.family.contains("x"). They are sorted and each family is there
	// one time.
	Families []string
	// Unchecked is the number of places that read the platform name or the
	// family in another form, so that Names and Families do not show what
	// they accept. Examples are a comparison with a regular expression,
	// asset.platform.contains("x"), asset.family.contains(/x|y/) and a block
	// on asset, which can read the two.
	Unchecked int
}

// ReadsOf returns the places where the MQL reads the platform name or the
// family of the asset. It reads the syntax of the MQL only. Thus it needs no
// provider schema, and it does not follow a variable or a property that
// holds the value.
func ReadsOf(mql string) (Reads, error) {
	ast, err := parser.Parse(mql)
	if err != nil {
		return Reads{}, err
	}

	var reads Reads
	for _, expression := range ast.Expressions {
		// This step changes each operator into a call, for example
		// `a == b` into `==(a, b)`. The parser does the same for the content
		// of parentheses, so all comparisons then have one form.
		if err := expression.ProcessOperators(); err != nil {
			return Reads{}, err
		}
		reads.addExpression(expression)
	}

	slices.Sort(reads.Names)
	reads.Names = slices.Compact(reads.Names)
	slices.Sort(reads.Families)
	reads.Families = slices.Compact(reads.Families)
	return reads, nil
}

func (r *Reads) addExpression(expression *parser.Expression) {
	if expression == nil {
		return
	}
	r.addOperand(expression.Operand)
	for _, operation := range expression.Operations {
		r.addOperand(operation.Operand)
	}
}

func (r *Reads) addOperand(operand *parser.Operand) {
	if operand == nil {
		return
	}

	if name, ok := comparedPlatformName(operand); ok {
		r.Names = append(r.Names, name)
		return
	}
	if family, ok := containedFamily(operand); ok {
		r.Families = append(r.Families, family)
		return
	}
	if readsPlatformOrFamily(operand) {
		r.Unchecked++
	}

	if operand.Value != nil {
		for _, expression := range operand.Value.Array {
			r.addExpression(expression)
		}
		for _, expression := range operand.Value.Map {
			r.addExpression(expression)
		}
	}
	for _, expression := range operand.Block {
		r.addExpression(expression)
	}
	for _, call := range operand.Calls {
		r.addExpression(call.Accessor)
		for _, arg := range call.Function {
			r.addExpression(arg.Value)
		}
	}
}

// comparedPlatformName returns the string of a comparison between
// asset.platform and a string, in the two orders: `asset.platform == "x"` and
// `"x" != asset.platform`.
func comparedPlatformName(operand *parser.Operand) (string, bool) {
	if !isIdent(operand, "==") && !isIdent(operand, "!=") {
		return "", false
	}
	if len(operand.Calls) != 1 || len(operand.Calls[0].Function) != 2 {
		return "", false
	}

	left := operand.Calls[0].Function[0].Value
	right := operand.Calls[0].Function[1].Value
	if isAssetPlatform(left) {
		return stringOf(right)
	}
	if isAssetPlatform(right) {
		return stringOf(left)
	}
	return "", false
}

// containedFamily returns the string of asset.family.contains("x").
func containedFamily(operand *parser.Operand) (string, bool) {
	if !isIdent(operand, "asset") || len(operand.Calls) != 3 || len(operand.Block) != 0 {
		return "", false
	}
	calls := operand.Calls
	if !isIdentCall(calls[0], "family") || !isIdentCall(calls[1], "contains") || len(calls[2].Function) != 1 {
		return "", false
	}
	return stringOf(calls[2].Function[0].Value)
}

// readsPlatformOrFamily reports if the operand starts with asset.platform or
// asset.family, or is a block on asset.
func readsPlatformOrFamily(operand *parser.Operand) bool {
	if !isIdent(operand, "asset") {
		return false
	}
	if len(operand.Calls) == 0 {
		return len(operand.Block) > 0
	}
	return isIdentCall(operand.Calls[0], "platform") || isIdentCall(operand.Calls[0], "family")
}

// isAssetPlatform reports if the expression is asset.platform and no more.
func isAssetPlatform(expression *parser.Expression) bool {
	if expression == nil || len(expression.Operations) != 0 {
		return false
	}
	operand := expression.Operand
	return isIdent(operand, "asset") &&
		len(operand.Calls) == 1 && isIdentCall(operand.Calls[0], "platform") &&
		len(operand.Block) == 0
}

// stringOf returns the value of an expression that is one string and no more.
func stringOf(expression *parser.Expression) (string, bool) {
	if expression == nil || len(expression.Operations) != 0 {
		return "", false
	}
	operand := expression.Operand
	if operand == nil || operand.Value == nil || operand.Value.String == nil {
		return "", false
	}
	if len(operand.Calls) != 0 || len(operand.Block) != 0 {
		return "", false
	}
	return *operand.Value.String, true
}

func isIdent(operand *parser.Operand, name string) bool {
	return operand != nil && operand.Value != nil &&
		operand.Value.Ident != nil && *operand.Value.Ident == name
}

func isIdentCall(call *parser.Call, name string) bool {
	return call.Ident != nil && *call.Ident == name
}
