// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeIndex(t *testing.T) {
	// A single quoted literal is unquoted so foo['bar'] == foo.bar.
	assert.Equal(t, "bar", normalizeIndex("'bar'"))
	assert.Equal(t, "bar", normalizeIndex(`"bar"`))
	assert.Equal(t, "", normalizeIndex("''"))
	// Numeric and bare indices pass through.
	assert.Equal(t, "0", normalizeIndex("0"))
	assert.Equal(t, "foo", normalizeIndex("foo"))
	// A concatenation that merely starts and ends with a quote is NOT a single
	// literal and must be left intact (the regression this guards).
	assert.Equal(t, "'a' + suffix + 'b'", normalizeIndex("'a' + suffix + 'b'"))
	// Two adjacent literals are likewise not a single literal.
	assert.Equal(t, "'a''b'", normalizeIndex("'a''b'"))
}

func TestParseExpressionLiteral(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"single-quoted string", "'eastus'"},
		{"integer", "42"},
		{"negative integer", "-7"},
		{"bool true", "true"},
		{"bool false", "false"},
		{"null", "null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := parseExpression(tt.raw)
			assert.Equal(t, exprKindLiteral, node.kind)
			assert.Equal(t, tt.raw, node.raw)
		})
	}
}

func TestParseExpressionSymbolicRef(t *testing.T) {
	node := parseExpression("myParam")
	assert.Equal(t, exprKindSymbolicRef, node.kind)
	assert.Equal(t, "myParam", node.target)
	assert.Equal(t, "myParam", node.raw)
	assert.Empty(t, node.path)
}

func TestParseExpressionFunctionCallSimple(t *testing.T) {
	// resourceGroup().location -> propertyAccess whose base is a
	// functionCall on resourceGroup.
	node := parseExpression("resourceGroup().location")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, []string{"location"}, node.path)
	assert.Equal(t, "resourceGroup().location", node.raw)

	// The base function call is preserved as the first arg.
	require.Len(t, node.args, 1)
	base := node.args[0]
	assert.Equal(t, exprKindFunctionCall, base.kind)
	assert.Equal(t, "resourceGroup", base.functionName)
	assert.Empty(t, base.args)
}

func TestParseExpressionFunctionCallNestedArgs(t *testing.T) {
	node := parseExpression("concat('a', var, 'b')")
	require.Equal(t, exprKindFunctionCall, node.kind)
	assert.Equal(t, "concat", node.functionName)
	require.Len(t, node.args, 3)

	assert.Equal(t, exprKindLiteral, node.args[0].kind)
	assert.Equal(t, "'a'", node.args[0].raw)

	assert.Equal(t, exprKindSymbolicRef, node.args[1].kind)
	assert.Equal(t, "var", node.args[1].target)

	assert.Equal(t, exprKindLiteral, node.args[2].kind)
	assert.Equal(t, "'b'", node.args[2].raw)
}

func TestParseExpressionFunctionCallDeepNesting(t *testing.T) {
	node := parseExpression("resourceId('Microsoft.Network/virtualNetworks', concat(prefix, '-vnet'))")
	require.Equal(t, exprKindFunctionCall, node.kind)
	assert.Equal(t, "resourceId", node.functionName)
	require.Len(t, node.args, 2)

	assert.Equal(t, exprKindLiteral, node.args[0].kind)

	inner := node.args[1]
	require.Equal(t, exprKindFunctionCall, inner.kind)
	assert.Equal(t, "concat", inner.functionName)
	require.Len(t, inner.args, 2)
	assert.Equal(t, exprKindSymbolicRef, inner.args[0].kind)
	assert.Equal(t, "prefix", inner.args[0].target)
	assert.Equal(t, exprKindLiteral, inner.args[1].kind)
}

func TestParseExpressionInterpolation(t *testing.T) {
	node := parseExpression("'${prefix}-sa'")
	require.Equal(t, exprKindInterpolation, node.kind)
	assert.Equal(t, "'${prefix}-sa'", node.raw)

	// segments: leading literal "", embedded expr `prefix`, trailing "-sa"
	require.Len(t, node.segments, 3)
	assert.Equal(t, exprKindLiteral, node.segments[0].kind)
	assert.Equal(t, "", node.segments[0].raw)

	assert.Equal(t, exprKindSymbolicRef, node.segments[1].kind)
	assert.Equal(t, "prefix", node.segments[1].target)

	assert.Equal(t, exprKindLiteral, node.segments[2].kind)
	assert.Equal(t, "-sa", node.segments[2].raw)
}

func TestParseExpressionInterpolationNestedCall(t *testing.T) {
	node := parseExpression("'sa-${toLower(resourceGroup().name)}'")
	require.Equal(t, exprKindInterpolation, node.kind)
	require.Len(t, node.segments, 3)

	assert.Equal(t, exprKindLiteral, node.segments[0].kind)
	assert.Equal(t, "sa-", node.segments[0].raw)

	embedded := node.segments[1]
	require.Equal(t, exprKindFunctionCall, embedded.kind)
	assert.Equal(t, "toLower", embedded.functionName)
	require.Len(t, embedded.args, 1)
	assert.Equal(t, exprKindPropertyAccess, embedded.args[0].kind)

	assert.Equal(t, exprKindLiteral, node.segments[2].kind)
	assert.Equal(t, "", node.segments[2].raw)
}

func TestParseExpressionPropertyAccessChainWithIndex(t *testing.T) {
	node := parseExpression("vnet.properties.subnets[0].id")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, "vnet", node.target)
	assert.Equal(t, []string{"properties", "subnets", "0", "id"}, node.path)
	assert.Equal(t, "vnet.properties.subnets[0].id", node.raw)
}

func TestParseExpressionPropertyAccessQuotedKey(t *testing.T) {
	// foo['bar'] should normalize to the same segment as foo.bar.
	node := parseExpression("storageAccounts['blobServices'].properties")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, "storageAccounts", node.target)
	assert.Equal(t, []string{"blobServices", "properties"}, node.path)
}

func TestParseExpressionTernary(t *testing.T) {
	node := parseExpression("useProd ? 'prod' : 'dev'")
	require.Equal(t, exprKindTernary, node.kind)
	require.Len(t, node.args, 3)

	assert.Equal(t, exprKindSymbolicRef, node.args[0].kind)
	assert.Equal(t, "useProd", node.args[0].target)

	assert.Equal(t, exprKindLiteral, node.args[1].kind)
	assert.Equal(t, "'prod'", node.args[1].raw)

	assert.Equal(t, exprKindLiteral, node.args[2].kind)
	assert.Equal(t, "'dev'", node.args[2].raw)
}

func TestParseExpressionTernaryWithComparisonCondition(t *testing.T) {
	// The condition uses `==`, which is outside the modeled grammar, so it
	// becomes an `unknown` node — but the overall expression is still a
	// ternary with its branches parsed.
	node := parseExpression("prefix == 'prod' ? 'Premium' : 'Standard'")
	require.Equal(t, exprKindTernary, node.kind)
	require.Len(t, node.args, 3)

	assert.Equal(t, exprKindUnknown, node.args[0].kind)
	assert.Equal(t, "prefix == 'prod'", node.args[0].raw)

	assert.Equal(t, exprKindLiteral, node.args[1].kind)
	assert.Equal(t, "'Premium'", node.args[1].raw)

	assert.Equal(t, exprKindLiteral, node.args[2].kind)
	assert.Equal(t, "'Standard'", node.args[2].raw)
}

func TestParseExpressionTernaryInsideArray(t *testing.T) {
	// A ternary as an array element must not swallow the following element.
	node := parseExpression("[useProd ? 'a' : 'b', other]")
	require.Equal(t, exprKindArray, node.kind)
	require.Len(t, node.args, 2)
	assert.Equal(t, exprKindTernary, node.args[0].kind)
	require.Len(t, node.args[0].args, 3)
	assert.Equal(t, exprKindSymbolicRef, node.args[1].kind)
	assert.Equal(t, "other", node.args[1].target)
}

func TestParseExpressionArray(t *testing.T) {
	node := parseExpression("['a', 'b', myVar]")
	require.Equal(t, exprKindArray, node.kind)
	require.Len(t, node.args, 3)
	assert.Equal(t, exprKindLiteral, node.args[0].kind)
	assert.Equal(t, exprKindLiteral, node.args[1].kind)
	assert.Equal(t, exprKindSymbolicRef, node.args[2].kind)
	assert.Equal(t, "myVar", node.args[2].target)
}

func TestParseExpressionEmptyArray(t *testing.T) {
	node := parseExpression("[]")
	require.Equal(t, exprKindArray, node.kind)
	assert.Empty(t, node.args)
}

func TestParseExpressionUnknown(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"unbalanced parens", "concat('a', "},
		{"trailing garbage", "foo.bar !! baz"},
		{"unterminated string", "'no closing quote"},
		{"bare operator", "a + b"},
		{"empty", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := parseExpression(tt.raw)
			assert.Equal(t, exprKindUnknown, node.kind, "input %q", tt.raw)
			// raw is always preserved (trimmed).
			assert.NotNil(t, node)
		})
	}
}

func TestParseExpressionInterpolationWithSecureParamRef(t *testing.T) {
	// A realistic "does this name interpolate a parameter?" shape.
	node := parseExpression("'${adminPassword}'")
	require.Equal(t, exprKindInterpolation, node.kind)
	require.Len(t, node.segments, 3)
	assert.Equal(t, exprKindSymbolicRef, node.segments[1].kind)
	assert.Equal(t, "adminPassword", node.segments[1].target)
}

func TestParseExpressionRawAlwaysPopulated(t *testing.T) {
	// Whitespace around the expression is trimmed but raw is never empty
	// for a non-empty input.
	node := parseExpression("   resourceGroup().location   ")
	assert.Equal(t, "resourceGroup().location", node.raw)
	assert.Equal(t, exprKindPropertyAccess, node.kind)
}

// TestParseExpressionDeepNestingTerminates ensures deeply nested input is
// bounded by the recursion-depth guard: it must return promptly (not hang on
// super-linear rescans) and degrade to an unknown node rather than panicking
// or stack-overflowing. Regression test for the quadratic-blowup DoS.
func TestParseExpressionDeepNestingTerminates(t *testing.T) {
	cases := map[string]string{
		"nested parens":        strings.Repeat("(", 100000) + "1" + strings.Repeat(")", 100000),
		"nested arrays":        strings.Repeat("[", 100000) + strings.Repeat("]", 100000),
		"nested interpolation": strings.Repeat("'${", 50000) + "x" + strings.Repeat("}'", 50000),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan *exprNode, 1)
			go func() { done <- parseExpression(raw) }()
			select {
			case node := <-done:
				// The guarantee is prompt termination (no super-linear rescans);
				// the node is non-nil and the over-deep portion degraded to
				// unknown rather than panicking or hanging.
				require.NotNil(t, node)
			case <-time.After(5 * time.Second):
				t.Fatal("parseExpression did not terminate within 5s on deeply nested input")
			}
		})
	}
}

func TestParseExpressionResourceMethodCall(t *testing.T) {
	// Synthetic: a resource method call followed by an access chain; no target showed this.
	node := parseExpression("sa.listKeys().keys[0].value")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, []string{"keys", "0", "value"}, node.path)
	require.Len(t, node.args, 1)
	call := node.args[0]
	require.Equal(t, exprKindFunctionCall, call.kind)
	assert.Equal(t, "listKeys", call.functionName)
	assert.Equal(t, "sa", call.target)
	assert.Empty(t, call.path)
	assert.Empty(t, call.args)
	assert.Equal(t, "sa.listKeys()", call.raw)

	// Synthetic: a method reached through a property path with an argument.
	node = parseExpression("stg.properties.listSas('2023-01-01')")
	require.Equal(t, exprKindFunctionCall, node.kind)
	assert.Equal(t, "listSas", node.functionName)
	assert.Equal(t, "stg", node.target)
	assert.Equal(t, []string{"properties"}, node.path)
	require.Len(t, node.args, 1)
	assert.Equal(t, "'2023-01-01'", node.args[0].raw)

	// Synthetic: an index result cannot be called.
	assert.Equal(t, exprKindUnknown, parseExpression("a[0]()").kind)
}

func TestParseExpressionNamespacedCall(t *testing.T) {
	// Synthetic: namespace-qualified built-ins; no target showed this.
	node := parseExpression("az.resourceGroup().location")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, []string{"location"}, node.path)
	require.Len(t, node.args, 1)
	assert.Equal(t, exprKindFunctionCall, node.args[0].kind)
	assert.Equal(t, "resourceGroup", node.args[0].functionName)
	assert.Equal(t, "az", node.args[0].target)

	node = parseExpression("sys.concat('a', b)")
	require.Equal(t, exprKindFunctionCall, node.kind)
	assert.Equal(t, "concat", node.functionName)
	assert.Equal(t, "sys", node.target)
	require.Len(t, node.args, 2)
}

func TestParseExpressionNullSafeAccess(t *testing.T) {
	// Synthetic: null-safe member access; no target showed this.
	node := parseExpression("settings.?tier")
	require.Equal(t, exprKindPropertyAccess, node.kind)
	assert.Equal(t, "settings", node.target)
	assert.Equal(t, []string{"tier"}, node.path)

	// Synthetic: a null-safe `?` is not a ternary marker.
	node = parseExpression("useProd ? settings.?tier : 'basic'")
	require.Equal(t, exprKindTernary, node.kind)
	require.Len(t, node.args, 3)
	assert.Equal(t, "settings.?tier", node.args[1].raw)
	assert.Equal(t, exprKindPropertyAccess, node.args[1].kind)
}

func TestParseExpressionTernaryInsideInterpolation(t *testing.T) {
	// Synthetic: a ternary inside an interpolation hole whose branches are
	// strings; no target showed this. The `?` and `:` belong to the hole, so
	// the whole value is one interpolation, not a ternary.
	node := parseExpression("'${isProd ? 'p' : 'd'}-sa'")
	require.Equal(t, exprKindInterpolation, node.kind)
	require.Len(t, node.segments, 3)
	assert.Equal(t, exprKindTernary, node.segments[1].kind)
	assert.Equal(t, "-sa", node.segments[2].raw)

	// Synthetic: a ternary whose branch is an interpolation holding `:`.
	node = parseExpression("cond ? '${replace(u, 'a:b', '')}' : 'z'")
	require.Equal(t, exprKindTernary, node.kind)
	require.Len(t, node.args, 3)
	assert.Equal(t, exprKindInterpolation, node.args[1].kind)
	assert.Equal(t, "'z'", node.args[2].raw)
}

func TestIsSingleQuotedLiteral(t *testing.T) {
	// Synthetic: interpolated strings and concatenations; no target showed this.
	assert.True(t, isSingleQuotedLiteral("'plain'"))
	assert.True(t, isSingleQuotedLiteral("'${prefix}-sa'"))
	assert.True(t, isSingleQuotedLiteral("'${replace(u, 'a', 'b')}'"))
	assert.False(t, isSingleQuotedLiteral("'${a}' + 'b'"))
	assert.False(t, isSingleQuotedLiteral("'a' + 'b'"))
	assert.False(t, isSingleQuotedLiteral("'${a"))
}
