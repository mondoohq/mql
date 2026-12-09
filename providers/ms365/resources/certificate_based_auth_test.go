// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
)

func TestCertificateAuthorityDetailArgs(t *testing.T) {
	// Synthetic: the test tenant has no PKI configuration; values follow the
	// certificateAuthorityDetail shape documented for Microsoft Graph.
	newCA := func(id string, caType models.CertificateAuthorityType) models.CertificateAuthorityDetailable {
		ca := models.NewCertificateAuthorityDetail()
		ca.SetId(&id)
		ca.SetCertificateAuthorityType(&caType)
		return ca
	}

	root := certificateAuthorityDetailArgs("pki-1", newCA("ca-1", models.ROOT_CERTIFICATEAUTHORITYTYPE))
	assert.Equal(t, "root", root["certificateAuthorityType"].Value)
	intermediate := certificateAuthorityDetailArgs("pki-1", newCA("ca-2", models.INTERMEDIATE_CERTIFICATEAUTHORITYTYPE))
	assert.Equal(t, "intermediate", intermediate["certificateAuthorityType"].Value)

	// The same authority id in two PKI configurations must not share a cache entry.
	other := certificateAuthorityDetailArgs("pki-2", newCA("ca-1", models.ROOT_CERTIFICATEAUTHORITYTYPE))
	assert.NotEqual(t, root["__id"].Value, other["__id"].Value)

	noType := models.NewCertificateAuthorityDetail()
	assert.Nil(t, certificateAuthorityDetailArgs("pki-1", noType)["certificateAuthorityType"].Value)
}

func TestCertificateAuthorityArgs(t *testing.T) {
	// Synthetic: the test tenant's classic store is empty.
	newCA := func(cert []byte, issuer string, root bool) models.CertificateAuthorityable {
		ca := models.NewCertificateAuthority()
		ca.SetCertificate(cert)
		ca.SetIssuer(&issuer)
		ca.SetIsRootAuthority(&root)
		return ca
	}

	der := testCertDER(t, "mqlv-root")
	rootArgs := certificateAuthorityArgs(newCA(der, "CN=mqlv-root", true))
	assert.Equal(t, true, rootArgs["isRootAuthority"].Value)
	assert.Equal(t, "CN=mqlv-root", rootArgs["issuer"].Value)

	// Two authorities without certificate data still get distinct cache keys.
	a := certificateAuthorityArgs(newCA(nil, "CN=a", true))
	b := certificateAuthorityArgs(newCA(nil, "CN=b", false))
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	assert.NotEqual(t, rootArgs["__id"].Value, a["__id"].Value)

	// The same authority read twice maps to the same cache key.
	again := certificateAuthorityArgs(newCA(der, "CN=mqlv-root", true))
	assert.Equal(t, rootArgs["__id"].Value, again["__id"].Value)
}
