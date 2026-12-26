// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlx

import "go.mondoo.com/mql/providers"

// Exported for the tests in package mqlx_test.
const MaxExprUses = maxExprUses

func (e *Env) AcquireExprRuntime() (*providers.Runtime, func(), error) {
	return e.acquireExprRuntime()
}
