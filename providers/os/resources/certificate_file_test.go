// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// enableStructuredErrorsForTest turns the process-wide flag on for one test.
func enableStructuredErrorsForTest(t *testing.T) {
	t.Helper()
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

// A certificate file the scan cannot read is a refusal, not an empty list: an
// empty list passes every expiry and key-size check on a certificate nobody
// read. mongod's PEM (mode 0600, owned by mongod) is the common case for a
// non-root scan.
func TestCertificateReadError(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "/etc/ssl/mongod.pem", Err: fs.ErrPermission}
	missing := fmt.Errorf("stat /etc/ssl/missing.pem: %w", fs.ErrNotExist)

	t.Run("v13 behavior keeps the empty list", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.NoError(t, certificateReadError(denied))
	})

	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)

		err := certificateReadError(denied)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "permission denied is Forbidden")
		assert.ErrorIs(t, err, fs.ErrPermission)

		assert.NoError(t, certificateReadError(missing), "a missing file is an absence")
		assert.NoError(t, certificateReadError(nil))

		other := errors.New("connection reset")
		assert.Equal(t, other, certificateReadError(other), "other failures pass through unclassified")
	})
}

// certificatesCallback answers the certificates resource the way the runtime
// does: it creates the resource, or fails with createErr, and answers list
// with listErr.
type certificatesCallback struct {
	providerCallbacks
	createErr string
	listErr   string
}

func (c *certificatesCallback) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	if req.Field == "" {
		if c.createErr != "" {
			return &plugin.DataRes{Error: c.createErr}, nil
		}
		return c.providerCallbacks.GetData(req)
	}
	if c.listErr != "" {
		return &plugin.DataRes{Error: c.listErr}, nil
	}
	return &plugin.DataRes{Data: llx.ArrayData([]any{}, types.Resource("network.certificate")).Result().Data}, nil
}

// A PEM bundle that could not be parsed must not read as a certificate list
// with nothing in it.
func TestCertificatesFromPEM(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

	t.Run("empty content holds no certificate", func(t *testing.T) {
		runtime := &plugin.Runtime{Callback: &certificatesCallback{createErr: "must not be called"}}
		certs, err := certificatesFromPEM(runtime, "")
		require.NoError(t, err)
		assert.Equal(t, []any{}, certs)
	})

	// Measured: the error mql returns for parse.certificates on a host
	// without the network provider (Debian 13 and Ubuntu 24.04, mql 14.17,
	// 2026-12-04).
	t.Run("certificates resource unavailable", func(t *testing.T) {
		runtime := &plugin.Runtime{Callback: &certificatesCallback{createErr: "cannot find resource 'certificates' in schema"}}
		certs, err := certificatesFromPEM(runtime, pem)
		require.ErrorContains(t, err, "cannot find resource 'certificates'")
		assert.Nil(t, certs)
	})

	// Synthetic: the error network's certificates.list returns for a bundle
	// whose only certificate block is not a valid certificate.
	t.Run("unparseable bundle", func(t *testing.T) {
		runtime := &plugin.Runtime{Callback: &certificatesCallback{listErr: "certificate has invalid pem data: data does not contain any parsable certificate, 1 block(s) failed to parse"}}
		certs, err := certificatesFromPEM(runtime, pem)
		require.ErrorContains(t, err, "invalid pem data")
		assert.Nil(t, certs)
	})

	t.Run("parsed list", func(t *testing.T) {
		runtime := &plugin.Runtime{Callback: &certificatesCallback{}}
		certs, err := certificatesFromPEM(runtime, pem)
		require.NoError(t, err)
		assert.Equal(t, []any{}, certs)
	})
}

func TestPemHoldsOnlyKeys(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	ecKey := "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
	cert := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"

	// Synthetic: the shapes of the files smtpd_tls_chain_files listed on
	// Debian 13 (a key file before its certificate file).
	assert.True(t, pemHoldsOnlyKeys(key))
	assert.True(t, pemHoldsOnlyKeys(ecKey+key))
	assert.False(t, pemHoldsOnlyKeys(key+cert), "a key and its certificate in one file holds a certificate")
	assert.False(t, pemHoldsOnlyKeys(cert))
	assert.False(t, pemHoldsOnlyKeys(""), "no PEM at all is left to the parser")
	assert.False(t, pemHoldsOnlyKeys("not pem"))
}
