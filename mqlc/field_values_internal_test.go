// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

// A field with limited values and no value to compare it with is an error of
// the compiler, not a comparison that passes.
func TestCheckFieldValues_MissingValue(t *testing.T) {
	schema := &resources.Schema{Resources: map[string]*resources.ResourceInfo{
		"asset": {Id: "asset", Name: "asset", Fields: map[string]*resources.Field{
			"platform": {Name: "platform", Type: string(types.String)},
		}},
	}}
	conf := NewConfig(schema, mql.Features{})
	conf.FieldValues = map[string]FieldValues{"asset.platform": {Strings: []string{"ubuntu"}}}

	code, err := Compile(`asset.platform`, nil, conf)
	require.NoError(t, err)

	c := &compiler{CompilerConfig: conf, Result: code}
	err = c.checkFieldValues(code.CodeV2.Entrypoints()[0], nil)
	require.EqualError(t, err, "cannot check the values of asset.platform: the value to compare it with is missing")
}
