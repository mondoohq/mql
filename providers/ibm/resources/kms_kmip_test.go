// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/IBM/keyprotect-go-client/ibmkeyprotectapiv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// No Key Protect instance with KMIP adapters was available to measure; the
// answers below are synthetic, shaped after the SDK's models.

func decodeKmipAdapters(t *testing.T, body string) []ibmkeyprotectapiv2.KMIPAdapter {
	t.Helper()
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	var res *ibmkeyprotectapiv2.ListKMIPAdaptersWithTotalCount
	require.NoError(t, ibmkeyprotectapiv2.UnmarshalListKMIPAdaptersWithTotalCount(m, &res))
	return res.Resources
}

func TestKmipAdapterArgs(t *testing.T) {
	// Synthetic: a native_1.0 adapter naming its root key, and an adapter
	// without profile data; no target showed this.
	adapters := decodeKmipAdapters(t, `{"metadata": {"collectionType": "application/vnd.ibm.kms.kmip_adapter+json", "collectionTotal": 2},
		"resources": [
			{"id": "a1", "name": "vsphere", "profile": "native_1.0", "description": "vCenter",
			 "profile_data": {"crk_id": "feddecaf-0000-0000-0000-1234567890ab"},
			 "created_at": "2026-03-01T10:00:00Z", "created_by": "IBMid-1", "updated_at": "2026-03-02T10:00:00Z", "updated_by": "IBMid-2"},
			{"id": "a2", "name": "bare", "profile": "native_1.0",
			 "created_at": "2026-03-01T10:00:00Z", "created_by": "IBMid-1", "updated_at": "2026-03-01T10:00:00Z", "updated_by": "IBMid-1"}
		]}`)
	require.Len(t, adapters, 2)

	assert.Equal(t, "feddecaf-0000-0000-0000-1234567890ab", kmipRootKeyID(adapters[0]))
	assert.Equal(t, "", kmipRootKeyID(adapters[1]))

	args := kmipAdapterArgs("crn:v1:kms:inst", adapters[0])
	assert.Equal(t, "ibm.kms.kmipAdapter/crn:v1:kms:inst/a1", args["__id"].Value)
	assert.Equal(t, "vsphere", args["name"].Value)
	assert.Equal(t, "native_1.0", args["profile"].Value)
	assert.Equal(t, "vCenter", args["description"].Value)
	assert.Equal(t, "IBMid-2", args["updatedBy"].Value)
	assert.Equal(t, time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC), (*args["updatedAt"].Value.(*time.Time)).UTC())

	assert.Equal(t, "", kmipAdapterArgs("crn:v1:kms:inst", adapters[1])["description"].Value)
}

func TestKmipClientCertificateArgs(t *testing.T) {
	// Synthetic: one entry of a client certificate listing, which carries no
	// PEM; no target showed this.
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(`{"metadata": {"collectionType": "application/vnd.ibm.kms.kmip_client_certificate+json", "collectionTotal": 1},
		"resources": [{"id": "c1", "name": "esx-01", "created_at": "2026-03-01T10:00:00Z", "created_by": "IBMid-1"}]}`), &m))
	var res *ibmkeyprotectapiv2.ListKMIPPartialClientCertificatesWithTotalCount
	require.NoError(t, ibmkeyprotectapiv2.UnmarshalListKMIPPartialClientCertificatesWithTotalCount(m, &res))
	require.Len(t, res.Resources, 1)

	args := kmipClientCertificateArgs("ibm.kms.kmipAdapter/crn/a1", res.Resources[0])
	assert.Equal(t, "ibm.kms.kmipClientCertificate/ibm.kms.kmipAdapter/crn/a1/c1", args["__id"].Value)
	assert.Equal(t, "esx-01", args["name"].Value)
	assert.Equal(t, "IBMid-1", args["createdBy"].Value)
}
