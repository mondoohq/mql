// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMtlsCertificatesWalksAllPages(t *testing.T) {
	// Synthetic: an account with more mTLS certificates than one page holds;
	// no live account was checked. The page shape follows the API schema
	// (result_info.total_pages).
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/mtls_certificates", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		jsonResponse(w, fmt.Sprintf(`{"success":true,"errors":[],"messages":[],
			"result":[{"id":"mtls-p%s","name":"cert %s","ca":true}],
			"result_info":{"page":%s,"per_page":1,"total_pages":2,"count":1,"total_count":2}}`, page, page, page))
	})

	result, err := zone.mtlsCertificates()
	require.NoError(t, err)
	require.Len(t, result, 2)
	assert.Equal(t, "mtls-p1", result[0].(*mqlCloudflareMtlsCertificate).Id.Data)
	assert.Equal(t, "mtls-p2", result[1].(*mqlCloudflareMtlsCertificate).Id.Data)
}

func TestMtlsCertificatesMissingDatesAreNull(t *testing.T) {
	// Synthetic: a record without uploaded_on and expires_on; no live
	// account showed this.
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/mtls_certificates", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],
			"result":[{"id":"mtls-nodates","name":"no dates","ca":false}],
			"result_info":{"page":1,"per_page":50,"total_pages":1,"count":1,"total_count":1}}`)
	})

	result, err := zone.mtlsCertificates()
	require.NoError(t, err)
	require.Len(t, result, 1)

	cert := result[0].(*mqlCloudflareMtlsCertificate)
	assert.True(t, cert.UploadedOn.IsNull(), "absent uploaded_on reads null, not year 1")
	assert.True(t, cert.ExpiresAt.IsNull(), "absent expires_on reads null, not year 1")
	assert.True(t, cert.UpdatedAt.IsNull())
}
