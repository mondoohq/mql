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
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. stderr of auditconfig
	// run by a user without the Audit Configuration rights profile.
	err := solarisCommandError("auditconfig -getcond", 1, "Insufficient privileges to get audit condition.\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "Insufficient privileges")

	err = solarisCommandError("auditconfig -getflags", 1, "error: insufficient privileges for action\nReading the flags property in the preselection property group failed.\nCould not get configured value.\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Measured: the same host, auditconfig -getflags as the opc user, whose
	// rights reach SMF but not auditon(2).
	err = solarisCommandError("auditconfig -getflags", 1, "auditon(2) failed.\nerror: Insufficient privileges(1)\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Measured: the same host, ipadm set-prop as that user.
	err = solarisCommandError("ipadm set-prop", 1, "ipadm: set-prop: _conn_req_max_q: Insufficient user authorizations\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Synthetic: Solaris prints EPERM as "Not owner" (Intro(2)).
	err = solarisCommandError("auditconfig -getflags", 1, "auditconfig: auditon(2) failed.: Not owner\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	err = solarisCommandError("coreadm", 1, "coreadm: Permission denied")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Measured: Solaris 11.4.97, OCI, 2026-12-15. stderr of `consadm -p`
	// run by the opc user.
	err = solarisCommandError("consadm -p", 1, "consadm: must be root to run this program\n")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Measured: an unknown property is no refusal.
	err = solarisCommandError("ipadm show-prop -p nosuchprop tcp", 1, "ipadm: warning: 'nosuchprop' is not a valid property; ignoring\nipadm: no valid protocol properties specified\n")
	assert.False(t, errors.Is(err, llx.ErrForbidden))
	assert.Equal(t, llx.ErrorKind(0), llx.KindOf(err))
}
