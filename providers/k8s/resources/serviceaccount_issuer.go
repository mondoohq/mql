// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Paths of service account issuer discovery on the API server.
const (
	openIDConfigurationPath = "/.well-known/openid-configuration"
	jwksPath                = "/openid/v1/jwks"
)

// openIDConfiguration is the part of the issuer discovery document the
// resource reads.
type openIDConfiguration struct {
	Issuer            string   `json:"issuer"`
	JwksURI           string   `json:"jwks_uri"`
	SigningAlgorithms []string `json:"id_token_signing_alg_values_supported"`
}

// jsonWebKey is a public JSON Web Key (RFC 7517) as the API server publishes
// it.
type jsonWebKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	// N is the RSA modulus.
	N string `json:"n"`
	// X is the public key of an OKP key (RFC 8037).
	X string `json:"x"`
	// Pub is the public key of an AKP (ML-DSA) key.
	Pub string `json:"pub"`
}

type jsonWebKeySet struct {
	Keys []jsonWebKey `json:"keys"`
}

func parseOpenIDConfiguration(raw []byte) (openIDConfiguration, error) {
	var cfg openIDConfiguration
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, llx.MalformedData(fmt.Errorf("could not parse %s: %w", openIDConfigurationPath, err))
	}
	if cfg.Issuer == "" {
		return cfg, llx.MalformedData(fmt.Errorf("%s has no issuer", openIDConfigurationPath))
	}
	return cfg, nil
}

func parseJSONWebKeySet(raw []byte) ([]jsonWebKey, error) {
	var set jsonWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("could not parse %s: %w", jwksPath, err))
	}
	return set.Keys, nil
}

// curveBits is the size of the named EC and OKP curves (RFC 7518, RFC 8037).
// An OKP curve's size is that of its encoded public key, as for Ed25519
// certificates.
var curveBits = map[string]int64{
	"P-256":     256,
	"P-384":     384,
	"P-521":     521,
	"secp256k1": 256,
	"Ed25519":   256,
	"Ed448":     456,
}

// decodeBase64URL decodes a base64url value with or without padding.
func decodeBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// bits returns the size of the key in bits, and false when the key type or
// curve is not known or the key material does not decode.
func (k jsonWebKey) bits() (int64, bool) {
	switch k.Kty {
	case "RSA":
		n, err := decodeBase64URL(k.N)
		if err != nil {
			return 0, false
		}
		size := new(big.Int).SetBytes(n).BitLen()
		return int64(size), size > 0
	case "EC", "OKP":
		size, ok := curveBits[k.Crv]
		return size, ok
	case "AKP":
		pub, err := decodeBase64URL(k.Pub)
		if err != nil || len(pub) == 0 {
			return 0, false
		}
		return int64(len(pub) * 8), true
	default:
		return 0, false
	}
}

// issuerDiscoveryError classifies a refused issuer discovery request.
func issuerDiscoveryError(err error, path string) error {
	switch {
	case apierrors.IsUnauthorized(err):
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case apierrors.IsForbidden(err):
		// The permission as `kubectl auth can-i` takes it for a non-resource URL.
		return llx.Forbidden(err, llx.WithPermissions("get "+path))
	default:
		return fmt.Errorf("could not read %s: %w", path, err)
	}
}

// errIssuerDiscoveryNotServed is returned when the API server does not serve
// issuer discovery, as it does not for an issuer that is not an https URL.
var errIssuerDiscoveryNotServed = errors.New("the API server does not serve service account issuer discovery")

// fetchOpenIDConfiguration reads the issuer discovery document. The getter is
// nil for connections without a live API server.
func fetchOpenIDConfiguration(getter shared.RawGetter) (openIDConfiguration, error) {
	if getter == nil {
		return openIDConfiguration{}, errIssuerDiscoveryNotServed
	}
	raw, err := getter.GetRaw(context.Background(), openIDConfigurationPath)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return openIDConfiguration{}, errIssuerDiscoveryNotServed
		}
		return openIDConfiguration{}, issuerDiscoveryError(err, openIDConfigurationPath)
	}
	return parseOpenIDConfiguration(raw)
}

func rawGetter(conn plugin.Connection) (shared.RawGetter, error) {
	kt, err := k8sProvider(conn)
	if err != nil {
		return nil, err
	}
	getter, _ := kt.(shared.RawGetter)
	return getter, nil
}

func issuerArgs(cfg openIDConfiguration) map[string]*llx.RawData {
	algs := make([]any, 0, len(cfg.SigningAlgorithms))
	for _, alg := range cfg.SigningAlgorithms {
		algs = append(algs, alg)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(cfg.Issuer),
		"issuer":            llx.StringData(cfg.Issuer),
		"jwksUri":           optionalString(cfg.JwksURI),
		"signingAlgorithms": llx.ArrayData(algs, types.String),
	}
}

func optionalString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func (k *mqlK8s) serviceAccountIssuer() (*mqlK8sServiceAccountTokenIssuer, error) {
	getter, err := rawGetter(k.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}
	cfg, err := fetchOpenIDConfiguration(getter)
	if errors.Is(err, errIssuerDiscoveryNotServed) {
		k.ServiceAccountIssuer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(k.MqlRuntime, ResourceK8sServiceAccountTokenIssuer, issuerArgs(cfg))
	if err != nil {
		return nil, err
	}
	return res.(*mqlK8sServiceAccountTokenIssuer), nil
}

// initK8sServiceAccountTokenIssuer resolves k8s.serviceAccountTokenIssuer
// named as a path of its own.
func initK8sServiceAccountTokenIssuer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	getter, err := rawGetter(runtime.Connection)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := fetchOpenIDConfiguration(getter)
	if err != nil {
		return nil, nil, err
	}
	return issuerArgs(cfg), nil, nil
}

func (r *mqlK8sServiceAccountTokenIssuer) signingKeys() ([]any, error) {
	getter, err := rawGetter(r.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}
	if getter == nil {
		return nil, errIssuerDiscoveryNotServed
	}
	raw, err := getter.GetRaw(context.Background(), jwksPath)
	if err != nil {
		return nil, issuerDiscoveryError(err, jwksPath)
	}
	keys, err := parseJSONWebKeySet(raw)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(keys))
	for i, key := range keys {
		args := signingKeyArgs(r.Issuer.Data, i, key)
		k, err := CreateResource(r.MqlRuntime, ResourceK8sServiceAccountTokenIssuerSigningKey, args)
		if err != nil {
			return nil, err
		}
		res = append(res, k)
	}
	return res, nil
}

// signingKeyArgs returns the fields of the key at index i of the issuer's key
// set. A key without a kid is told apart from the others by its index.
func signingKeyArgs(issuer string, i int, key jsonWebKey) map[string]*llx.RawData {
	id := issuer + "\x00" + key.Kid
	if key.Kid == "" {
		id = issuer + "\x00#" + strconv.Itoa(i)
	}
	bits := llx.NilData
	if n, ok := key.bits(); ok {
		bits = llx.IntData(n)
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"keyId":     optionalString(key.Kid),
		"keyType":   llx.StringData(key.Kty),
		"algorithm": optionalString(key.Alg),
		"use":       optionalString(key.Use),
		"curve":     optionalString(key.Crv),
		"bits":      bits,
	}
}
