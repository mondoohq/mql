// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Measured: minikube, Kubernetes v1.37.0, 2026-12-09,
// `kubectl get --raw /.well-known/openid-configuration`.
const minikubeOpenIDConfiguration = `{"issuer":"https://kubernetes.default.svc.cluster.local","jwks_uri":"https://192.168.49.2:8443/openid/v1/jwks","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`

// Measured: minikube, Kubernetes v1.37.0, 2026-12-09,
// `kubectl get --raw /openid/v1/jwks`.
const minikubeJWKS = `{"keys":[{"use":"sig","kty":"RSA","kid":"O9ukQAhLHato23reaRNxfu5yXN_MFYEhIRD-IVGSyBA","alg":"RS256","n":"5qaHWuzDMTTWjXkBV6PFxSxRshkWjBiUmuUflBo3lTFvO5dkg1xiyb37TDivvOIAJDT-IfiRQhWcovneXY7hMy3IHUS35or0H-jkg0ci1yFpi-Vjd4hN76BhwPb3k4kW19xBaeeIbRPkVlsnyydaKP9LImX-POsdEZhM4MGgOG6zZlP6j5JaZpEHyCeioji0sf4ZrzDyBPbChB0_T_DIdIf-vnWmjbUdETCKv0Y9Mg-AmFvKlgZZf0I_q2zitXlp9LcHLjwuBfUTKJMpoNCwHvPqPcQzkjx1ar1J89CntHJ_NDbn8oS8Y3dBNN23VUgK8EkDxABWvIBxknyFlGCkGw","e":"AQAB"}]}`

func TestParseOpenIDConfiguration(t *testing.T) {
	// Measured: minikube, see minikubeOpenIDConfiguration.
	cfg, err := parseOpenIDConfiguration([]byte(minikubeOpenIDConfiguration))
	require.NoError(t, err)
	assert.Equal(t, "https://kubernetes.default.svc.cluster.local", cfg.Issuer)
	assert.Equal(t, "https://192.168.49.2:8443/openid/v1/jwks", cfg.JwksURI)
	assert.Equal(t, []string{"RS256"}, cfg.SigningAlgorithms)

	// Synthetic: a body that is not JSON; no target showed this.
	_, err = parseOpenIDConfiguration([]byte("<html>"))
	assert.True(t, errors.Is(err, llx.ErrMalformedData))

	// Synthetic: a document without the issuer OIDC discovery requires; no
	// target showed this.
	_, err = parseOpenIDConfiguration([]byte(`{"jwks_uri":"https://example.com/jwks"}`))
	assert.True(t, errors.Is(err, llx.ErrMalformedData))
}

func TestIssuerArgs(t *testing.T) {
	// Synthetic: a document without jwks_uri reports it as null, not "".
	args := issuerArgs(openIDConfiguration{Issuer: "https://issuer.example"})
	assert.Equal(t, llx.NilData, args["jwksUri"])
	assert.Equal(t, "https://issuer.example", args["__id"].Value)
	assert.Equal(t, []any{}, args["signingAlgorithms"].Value)
}

func TestJSONWebKeyBits(t *testing.T) {
	// Measured: minikube, see minikubeJWKS. The modulus is 256 bytes with
	// the top bit set: a 2048-bit RSA key.
	keys, err := parseJSONWebKeySet([]byte(minikubeJWKS))
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "RSA", keys[0].Kty)
	assert.Equal(t, "RS256", keys[0].Alg)
	assert.Equal(t, "sig", keys[0].Use)
	assert.Equal(t, "O9ukQAhLHato23reaRNxfu5yXN_MFYEhIRD-IVGSyBA", keys[0].Kid)
	bits, ok := keys[0].bits()
	assert.True(t, ok)
	assert.Equal(t, int64(2048), bits)

	mldsa44 := base64.RawURLEncoding.EncodeToString(make([]byte, 1312))
	tests := []struct {
		name   string
		key    jsonWebKey
		bits   int64
		hasLen bool
	}{
		// Synthetic: a padded base64url modulus, which RFC 7518 forbids but
		// some issuers write; no target showed this.
		{"RSA padded modulus", jsonWebKey{Kty: "RSA", N: base64.URLEncoding.EncodeToString([]byte{0x80, 0, 0})}, 24, true},
		// Synthetic: an API server started with an ECDSA signing key.
		{"EC P-256", jsonWebKey{Kty: "EC", Crv: "P-256"}, 256, true},
		{"EC P-521", jsonWebKey{Kty: "EC", Crv: "P-521"}, 521, true},
		// Synthetic: OKP and AKP keys, which the API server does not issue
		// today; an external signer can publish them.
		{"OKP Ed25519", jsonWebKey{Kty: "OKP", Crv: "Ed25519"}, 256, true},
		{"AKP ML-DSA-44", jsonWebKey{Kty: "AKP", Alg: "ML-DSA-44", Pub: mldsa44}, 1312 * 8, true},
		// Synthetic: keys whose size cannot be read.
		{"EC unknown curve", jsonWebKey{Kty: "EC", Crv: "brainpoolP256r1"}, 0, false},
		{"RSA bad modulus", jsonWebKey{Kty: "RSA", N: "!!"}, 0, false},
		{"RSA empty modulus", jsonWebKey{Kty: "RSA"}, 0, false},
		{"AKP no public key", jsonWebKey{Kty: "AKP"}, 0, false},
		{"unknown key type", jsonWebKey{Kty: "oct"}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bits, ok := tt.key.bits()
			assert.Equal(t, tt.hasLen, ok)
			assert.Equal(t, tt.bits, bits)
		})
	}

	// Synthetic: a body that is not JSON; no target showed this.
	_, err = parseJSONWebKeySet([]byte("not json"))
	assert.True(t, errors.Is(err, llx.ErrMalformedData))
}

func TestSigningKeyArgs(t *testing.T) {
	// Synthetic: absent optional members are null, not "".
	args := signingKeyArgs("https://issuer.example", 3, jsonWebKey{Kty: "oct"})
	assert.Equal(t, llx.NilData, args["keyId"])
	assert.Equal(t, llx.NilData, args["algorithm"])
	assert.Equal(t, llx.NilData, args["use"])
	assert.Equal(t, llx.NilData, args["curve"])
	assert.Equal(t, llx.NilData, args["bits"])
	assert.Equal(t, "oct", args["keyType"].Value)

	// Synthetic: two keys without a kid get distinct ids.
	other := signingKeyArgs("https://issuer.example", 4, jsonWebKey{Kty: "oct"})
	assert.NotEqual(t, args["__id"].Value, other["__id"].Value)

	// Synthetic: keys with a kid are keyed by it, so the order of the set
	// does not change their id.
	a := signingKeyArgs("https://issuer.example", 0, jsonWebKey{Kid: "a", Kty: "EC", Crv: "P-256"})
	b := signingKeyArgs("https://issuer.example", 1, jsonWebKey{Kid: "a", Kty: "EC", Crv: "P-256"})
	assert.Equal(t, a["__id"].Value, b["__id"].Value)
	assert.Equal(t, int64(256), a["bits"].Value)
	assert.Equal(t, "P-256", a["curve"].Value)
}

type fakeRawGetter struct {
	body map[string]string
	err  error
}

func (f fakeRawGetter) GetRaw(_ context.Context, path string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.body[path]), nil
}

func TestFetchOpenIDConfiguration(t *testing.T) {
	// Measured: minikube, see minikubeOpenIDConfiguration.
	cfg, err := fetchOpenIDConfiguration(fakeRawGetter{body: map[string]string{openIDConfigurationPath: minikubeOpenIDConfiguration}})
	require.NoError(t, err)
	assert.Equal(t, "https://kubernetes.default.svc.cluster.local", cfg.Issuer)

	// Synthetic: manifest and admission review connections have no API server.
	_, err = fetchOpenIDConfiguration(nil)
	assert.ErrorIs(t, err, errIssuerDiscoveryNotServed)

	gr := schema.GroupResource{}
	// Synthetic: an API server whose issuer is not an https URL serves no
	// discovery and answers 404.
	_, err = fetchOpenIDConfiguration(fakeRawGetter{err: apierrors.NewNotFound(gr, "")})
	assert.ErrorIs(t, err, errIssuerDiscoveryNotServed)

	// Synthetic: a user whose RBAC does not cover the non-resource URL.
	_, err = fetchOpenIDConfiguration(fakeRawGetter{err: apierrors.NewForbidden(gr, "", errors.New("denied"))})
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.NotErrorIs(t, err, errIssuerDiscoveryNotServed)
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	assert.Equal(t, []string{"get /.well-known/openid-configuration"}, lerr.Permissions)

	// Synthetic: a rejected credential.
	_, err = fetchOpenIDConfiguration(fakeRawGetter{err: apierrors.NewUnauthorized("expired")})
	assert.True(t, errors.Is(err, llx.ErrUnauthenticated))

	// Synthetic: any other failure is not classified.
	_, err = fetchOpenIDConfiguration(fakeRawGetter{err: apierrors.NewInternalError(errors.New("boom"))})
	assert.Equal(t, llx.ErrorKind(0), llx.KindOf(err))
	assert.NotErrorIs(t, err, errIssuerDiscoveryNotServed)
}
