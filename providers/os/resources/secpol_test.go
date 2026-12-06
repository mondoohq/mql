// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestSecpolExportError(t *testing.T) {
	// Measured: Windows Server 2025 en-US, fr-FR and ja-JP, 2026-12-06. As a
	// standard user `secedit /export` exits 740 and writes no file.
	err := secpolExportError(&powershellExitError{code: 740, detail: "no output"})
	assert.True(t, errors.Is(err, llx.ErrForbidden), err)

	// Synthetic: any other failure stays unclassified.
	err = secpolExportError(&powershellExitError{code: 1, detail: "something else"})
	assert.False(t, errors.Is(err, llx.ErrForbidden), err)
	assert.EqualError(t, err, "could not run secedit: powershell exited with 1: something else")
}
