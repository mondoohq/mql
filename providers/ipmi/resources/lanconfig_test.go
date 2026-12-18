// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	ipmiTransport "github.com/vmware/goipmi"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/ipmi/connection/client"
)

func TestCipherSuiteArgs(t *testing.T) {
	auth := "rakp-hmac-sha256"
	levels := map[string]string{"17": "administrator"}

	// Synthetic: a standard suite listed in the privilege levels.
	std := cipherSuiteArgs(client.CipherSuite{
		ID:                        17,
		AuthenticationAlgorithm:   &auth,
		IntegrityAlgorithms:       []string{"hmac-sha256-128"},
		ConfidentialityAlgorithms: []string{"aes-cbc-128"},
	}, levels)
	assert.Equal(t, "ipmi.cipherSuite/17", std["__id"].Value)
	assert.Equal(t, "administrator", std["privilegeLevel"].Value)
	assert.Nil(t, std["oemEnterpriseNumber"].Value)
	assert.Equal(t, []any{"hmac-sha256-128"}, std["integrityAlgorithms"].Value)

	// Synthetic: a vendor suite reusing ID 17 must not share the standard
	// suite's cache entry, and a suite missing from the privilege levels
	// reads null rather than a level.
	iana := int64(674)
	oem := cipherSuiteArgs(client.CipherSuite{ID: 17, OemEnterpriseNumber: &iana}, nil)
	assert.Equal(t, "ipmi.cipherSuite/17/oem/674", oem["__id"].Value)
	assert.Nil(t, oem["privilegeLevel"].Value)
	assert.Nil(t, oem["authenticationAlgorithm"].Value)
	assert.Equal(t, int64(674), oem["oemEnterpriseNumber"].Value)
}

func TestClassifyCompletionCode(t *testing.T) {
	assert.True(t, errors.Is(classifyCompletionCode(ipmiTransport.ErrPrivLevel), llx.ErrForbidden))
	assert.True(t, errors.Is(classifyCompletionCode(ipmiTransport.ErrInvalidCommand), llx.ErrNotApplicable))

	// Other completion codes and transport errors keep no kind.
	other := classifyCompletionCode(ipmiTransport.ErrNodeBusy)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(other))
	timeout := errors.New("i/o timeout")
	assert.Equal(t, timeout, classifyCompletionCode(timeout))
}
