// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // DSA keys are only measured, never used
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"

	"github.com/rs/zerolog/log"
	"github.com/vmware/govmomi/vapi/rest"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vsphere/connection"
)

const (
	certPathTLS        = "/api/vcenter/certificate-management/vcenter/tls"
	certPathSigning    = "/api/vcenter/certificate-management/vcenter/signing-certificate"
	certPathTrustRoots = "/api/vcenter/certificate-management/vcenter/trusted-root-chains"
)

func (v *mqlVsphere) certificates() ([]any, error) {
	conn := v.MqlRuntime.Connection.(*connection.VsphereConnection)
	ctx := context.Background()

	rc, err := conn.RestClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to vAPI: %w", err)
	}

	certs, err := readCertificates(func(path string, out any) error { return restGet(ctx, rc, path, out) })
	if err != nil {
		return refusedCertificates(err, &v.Certificates)
	}
	seen := map[string]struct{}{}
	res := []any{}
	for _, c := range certs {
		v.appendCert(&res, seen, c.certType, c.cert)
	}
	return res, nil
}

// refusedCertificates is the answer when the certificates could not be read. A
// refusal, or a vCenter without the certificate API, is null, or the
// classified error when structured errors are on. Any other failure is
// returned as is.
func refusedCertificates(err error, field *plugin.TValue[[]any]) ([]any, error) {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE:
		if plugin.StructuredErrors() {
			return nil, err
		}
		log.Warn().Err(err).Msg("vsphere> vCenter certificates are not readable")
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return nil, err
}

// vcenterCertificate is one certificate and what vCenter uses it for.
type vcenterCertificate struct {
	certType string
	cert     *x509.Certificate
}

// readCertificates reads the certificates of vCenter with get. The list is
// complete or an error: a caller cannot tell a certificate that was not
// readable from one that does not exist. Only an endpoint this vCenter version
// does not have (404) is left out, and when it has none of them the error is
// NotApplicable.
func readCertificates(get func(path string, out any) error) ([]vcenterCertificate, error) {
	var res []vcenterCertificate
	var machineSSLIssuer string
	var missing error
	offered := 0
	// read reports whether the endpoint answered.
	read := func(path string, out any) (bool, error) {
		err := get(path, out)
		if rest.IsStatusError(err, http.StatusNotFound) {
			log.Debug().Err(err).Str("path", path).Msg("vsphere> this vCenter does not have the certificate endpoint")
			missing = err
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("cannot read %s: %w", path, classifyRestError(err))
		}
		offered++
		return true, nil
	}

	// Machine SSL certificate (the reverse-proxy certificate).
	var tlsResp struct {
		Cert string `json:"cert"`
	}
	if _, err := read(certPathTLS, &tlsResp); err != nil {
		return nil, err
	}
	for _, c := range parsePEMCerts(tlsResp.Cert) {
		machineSSLIssuer = c.Issuer.String()
		res = append(res, vcenterCertificate{"MACHINE_SSL_CERT", c})
	}

	// SSO/STS token-signing certificate (leaf of the active signing chain).
	var signingResp struct {
		ActiveCertChain struct {
			CertChain []string `json:"cert_chain"`
		} `json:"active_cert_chain"`
		SigningCertChains []struct {
			CertChain []string `json:"cert_chain"`
		} `json:"signing_cert_chains"`
	}
	if _, err := read(certPathSigning, &signingResp); err != nil {
		return nil, err
	}
	chain := signingResp.ActiveCertChain.CertChain
	if len(chain) == 0 && len(signingResp.SigningCertChains) > 0 {
		chain = signingResp.SigningCertChains[0].CertChain
	}
	for _, p := range chain {
		for _, c := range parsePEMCerts(p) {
			res = append(res, vcenterCertificate{"SIGNING_CERT", c})
		}
	}

	// Trusted root certificates (the VMCA root signs solution and host certs;
	// the root whose subject signed the machine SSL cert is the VMCA root).
	// The list endpoint returns chain identifiers; across vCenter versions
	// these come back either as plain strings (["id1","id2"]) or as summary
	// objects ([{"chain":"id1"}]), so decode each element tolerantly.
	var rootList []json.RawMessage
	if _, err := read(certPathTrustRoots, &rootList); err != nil {
		return nil, err
	}
	if offered == 0 {
		return nil, llx.NotApplicable(missing)
	}
	for _, raw := range rootList {
		chainID := decodeChainID(raw)
		if chainID == "" {
			continue
		}
		var detail struct {
			CertChain struct {
				CertChain []string `json:"cert_chain"`
			} `json:"cert_chain"`
		}
		// A chain that is gone was removed after the list was read.
		if _, err := read(certPathTrustRoots+"/"+chainID, &detail); err != nil {
			return nil, err
		}
		for _, p := range detail.CertChain.CertChain {
			for _, c := range parsePEMCerts(p) {
				certType := "TRUSTED_ROOT"
				if machineSSLIssuer != "" && c.Subject.String() == c.Issuer.String() && c.Subject.String() == machineSSLIssuer {
					certType = "VMCA_ROOT"
				}
				res = append(res, vcenterCertificate{certType, c})
			}
		}
	}
	return res, nil
}

// decodeChainID extracts a trusted-root-chain identifier from one list
// element, accepting either a plain string ("id") or a summary object
// ({"chain":"id"}) depending on the vCenter version's serialization.
func decodeChainID(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var obj struct {
		Chain string `json:"chain"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj.Chain
	}
	return ""
}

// restGet performs an authenticated GET against a vAPI path and decodes the
// JSON response into out.
func restGet(ctx context.Context, rc *rest.Client, path string, out any) error {
	req := rc.Resource(path).Request(http.MethodGet)
	return rc.Do(ctx, req, out)
}

// parsePEMCerts decodes every CERTIFICATE block in a PEM bundle into x509
// certificates, skipping blocks that fail to parse.
func parsePEMCerts(pemData string) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := []byte(pemData)
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	return certs
}

// appendCert builds a vsphere.certificate resource for the given x509
// certificate, deduplicating on the (type, thumbprint) identity.
func (v *mqlVsphere) appendCert(res *[]any, seen map[string]struct{}, certType string, c *x509.Certificate) {
	sum := sha256.Sum256(c.Raw)
	thumbprint := hex.EncodeToString(sum[:])
	id := certType + ":" + thumbprint
	if _, ok := seen[id]; ok {
		return
	}
	seen[id] = struct{}{}

	mqlCert, err := CreateResource(v.MqlRuntime, "vsphere.certificate", map[string]*llx.RawData{
		"__id":               llx.StringData(id),
		"id":                 llx.StringData(id),
		"type":               llx.StringData(certType),
		"subject":            llx.StringData(c.Subject.String()),
		"issuer":             llx.StringData(c.Issuer.String()),
		"notBefore":          llx.TimeData(c.NotBefore),
		"notAfter":           llx.TimeData(c.NotAfter),
		"serialNumber":       llx.StringData(c.SerialNumber.String()),
		"thumbprint":         llx.StringData(thumbprint),
		"signatureAlgorithm": llx.StringData(c.SignatureAlgorithm.String()),
		"publicKeyAlgorithm": llx.StringDataPtr(certPublicKeyAlgorithm(c)),
		"publicKeyBits":      llx.IntDataPtr(certPublicKeyBits(c)),
	})
	if err != nil {
		log.Debug().Err(err).Msg("vsphere> failed to create certificate resource")
		return
	}
	*res = append(*res, mqlCert)
}

// certPublicKeyAlgorithm names the certificate's public key algorithm; nil
// when Go does not recognize it.
func certPublicKeyAlgorithm(c *x509.Certificate) *string {
	if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return nil
	}
	name := c.PublicKeyAlgorithm.String()
	return &name
}

// certPublicKeyBits returns the certificate's public key size in bits: the
// modulus size for RSA and DSA, the curve size for ECDSA, and the encoded
// key size for Ed25519 (256) and ML-DSA. Nil for an unrecognized key.
func certPublicKeyBits(c *x509.Certificate) *int64 {
	var bits int64
	switch key := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = int64(key.N.BitLen())
	case *dsa.PublicKey:
		bits = int64(key.P.BitLen())
	case *ecdsa.PublicKey:
		bits = int64(key.Curve.Params().BitSize)
	case ed25519.PublicKey:
		bits = int64(len(key) * 8)
	case *mldsa.PublicKey:
		bits = int64(key.Parameters().PublicKeySize() * 8)
	default:
		return nil
	}
	return &bits
}
