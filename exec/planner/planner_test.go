// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package planner_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
)

func compileBundle(t testing.TB, rt llx.Runtime, query string) *llx.CodeBundle {
	t.Helper()
	bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, mql.DefaultFeatures))
	require.NoError(t, err, query)
	return bundle
}
