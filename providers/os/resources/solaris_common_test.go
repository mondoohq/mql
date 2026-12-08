// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestSolarisCommandError(t *testing.T) {
	// Synthetic: Solaris prints EPERM as "Not owner" and EACCES as
	// "Permission denied" (Intro(2)); no target showed these messages from
	// auditconfig.
	err := solarisCommandError("auditconfig -getflags", 1, "auditconfig: auditon(2) failed.: Not owner\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "Not owner")

	err = solarisCommandError("coreadm", 1, "coreadm: Permission denied")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Synthetic: an unknown property is no refusal.
	err = solarisCommandError("ipadm show-prop -p nope tcp", 1, "ipadm: Unknown property\n")
	assert.False(t, errors.Is(err, llx.ErrForbidden))
	assert.Equal(t, llx.ErrorKind(0), llx.KindOf(err))
}
