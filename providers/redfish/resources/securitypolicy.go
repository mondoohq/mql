// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/redfish/connection"
	"go.mondoo.com/mql/types"
)

// tlsAlgorithmSetJSON is the Algorithms block of a TLS parameter set.
type tlsAlgorithmSetJSON struct {
	CipherSuites        []string `json:"CipherSuites"`
	SignatureAlgorithms []string `json:"SignatureAlgorithms"`
}

// tlsParameterSetJSON is the Allowed or Denied block of a TLS policy.
type tlsParameterSetJSON struct {
	Algorithms *tlsAlgorithmSetJSON `json:"Algorithms"`
	Versions   []string             `json:"Versions"`
}

// tlsPolicyJSON is the Client or Server block of the TLS policy.
// VerifyCertificate is a pointer so a property the controller leaves out
// stays distinguishable from one it reports as false.
type tlsPolicyJSON struct {
	Allowed             *tlsParameterSetJSON `json:"Allowed"`
	Denied              *tlsParameterSetJSON `json:"Denied"`
	VerifyCertificate   *bool                `json:"VerifyCertificate"`
	TrustedCertificates *odataRef            `json:"TrustedCertificates"`
}

// spdmAlgorithmSetJSON is the Algorithms block of an SPDM parameter set.
type spdmAlgorithmSetJSON struct {
	AEAD     []string `json:"AEAD"`
	BaseAsym []string `json:"BaseAsym"`
	BaseHash []string `json:"BaseHash"`
}

// spdmParameterSetJSON is the Allowed or Denied block of the SPDM policy.
type spdmParameterSetJSON struct {
	Algorithms *spdmAlgorithmSetJSON `json:"Algorithms"`
	Versions   []string              `json:"Versions"`
}

// spdmPolicyJSON is the SPDM block of a SecurityPolicy document.
type spdmPolicyJSON struct {
	Enabled                 *bool                 `json:"Enabled"`
	SecureSessionEnabled    *bool                 `json:"SecureSessionEnabled"`
	VerifyCertificate       *bool                 `json:"VerifyCertificate"`
	AllowExtendedAlgorithms *bool                 `json:"AllowExtendedAlgorithms"`
	Allowed                 *spdmParameterSetJSON `json:"Allowed"`
	Denied                  *spdmParameterSetJSON `json:"Denied"`
	TrustedCertificates     *odataRef             `json:"TrustedCertificates"`
}

// securityPolicyJSON is the subset of a SecurityPolicy document the provider
// surfaces. gofish decodes the booleans as plain values, which reports a
// setting the controller never described as one that is switched off, so the
// provider decodes the document itself with pointers.
type securityPolicyJSON struct {
	ODataID               string          `json:"@odata.id"`
	OverrideParentManager *bool           `json:"OverrideParentManager"`
	SPDM                  *spdmPolicyJSON `json:"SPDM"`
	TLS                   *struct {
		Client *tlsPolicyJSON `json:"Client"`
		Server *tlsPolicyJSON `json:"Server"`
	} `json:"TLS"`
}

// parseSecurityPolicy decodes a SecurityPolicy document.
func parseSecurityPolicy(raw []byte) (*securityPolicyJSON, error) {
	var sp securityPolicyJSON
	if err := json.Unmarshal(raw, &sp); err != nil {
		return nil, err
	}
	return &sp, nil
}

func (sp *securityPolicyJSON) tlsServer() *tlsPolicyJSON {
	if sp.TLS == nil {
		return nil
	}
	return sp.TLS.Server
}

func (sp *securityPolicyJSON) tlsClient() *tlsPolicyJSON {
	if sp.TLS == nil {
		return nil
	}
	return sp.TLS.Client
}

func (p *tlsParameterSetJSON) versions() []string {
	if p == nil {
		return nil
	}
	return p.Versions
}

func (p *tlsParameterSetJSON) cipherSuites() []string {
	if p == nil || p.Algorithms == nil {
		return nil
	}
	return p.Algorithms.CipherSuites
}

func (p *tlsParameterSetJSON) signatureAlgorithms() []string {
	if p == nil || p.Algorithms == nil {
		return nil
	}
	return p.Algorithms.SignatureAlgorithms
}

func (p *spdmParameterSetJSON) versions() []string {
	if p == nil {
		return nil
	}
	return p.Versions
}

func (p *spdmParameterSetJSON) aead() []string {
	if p == nil || p.Algorithms == nil {
		return nil
	}
	return p.Algorithms.AEAD
}

func (p *spdmParameterSetJSON) baseAsym() []string {
	if p == nil || p.Algorithms == nil {
		return nil
	}
	return p.Algorithms.BaseAsym
}

func (p *spdmParameterSetJSON) baseHash() []string {
	if p == nil || p.Algorithms == nil {
		return nil
	}
	return p.Algorithms.BaseHash
}

// stringListData returns values as a string list, or null when the controller
// does not report the list. An empty list stays empty, because Redfish gives
// it a meaning of its own (every value).
func stringListData(values []string) *llx.RawData {
	if values == nil {
		return llx.NilData
	}
	res := make([]any, 0, len(values))
	for _, v := range values {
		res = append(res, v)
	}
	return llx.ArrayData(res, types.String)
}

// tlsPolicyArgs maps one side of the TLS policy onto the resource fields named
// with prefix. A side the controller leaves out resolves every field to null.
func tlsPolicyArgs(args map[string]*llx.RawData, prefix string, p *tlsPolicyJSON) {
	if p == nil {
		p = &tlsPolicyJSON{}
	}
	args[prefix+"AllowedVersions"] = stringListData(p.Allowed.versions())
	args[prefix+"DeniedVersions"] = stringListData(p.Denied.versions())
	args[prefix+"AllowedCipherSuites"] = stringListData(p.Allowed.cipherSuites())
	args[prefix+"DeniedCipherSuites"] = stringListData(p.Denied.cipherSuites())
	args[prefix+"AllowedSignatureAlgorithms"] = stringListData(p.Allowed.signatureAlgorithms())
	args[prefix+"DeniedSignatureAlgorithms"] = stringListData(p.Denied.signatureAlgorithms())
	args[prefix+"VerifyCertificate"] = llx.BoolDataPtr(p.VerifyCertificate)
}

// securityPolicyArgs maps a decoded SecurityPolicy document onto the resource
// fields.
func securityPolicyArgs(id string, sp *securityPolicyJSON) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(id),
		"overrideParentManager": llx.BoolDataPtr(sp.OverrideParentManager),
	}
	tlsPolicyArgs(args, "tlsServer", sp.tlsServer())
	tlsPolicyArgs(args, "tlsClient", sp.tlsClient())

	spdm := sp.SPDM
	if spdm == nil {
		spdm = &spdmPolicyJSON{}
	}
	args["spdmEnabled"] = llx.BoolDataPtr(spdm.Enabled)
	args["spdmSecureSessionEnabled"] = llx.BoolDataPtr(spdm.SecureSessionEnabled)
	args["spdmVerifyCertificate"] = llx.BoolDataPtr(spdm.VerifyCertificate)
	args["spdmAllowExtendedAlgorithms"] = llx.BoolDataPtr(spdm.AllowExtendedAlgorithms)
	args["spdmAllowedVersions"] = stringListData(spdm.Allowed.versions())
	args["spdmDeniedVersions"] = stringListData(spdm.Denied.versions())
	args["spdmAllowedBaseAsymAlgorithms"] = stringListData(spdm.Allowed.baseAsym())
	args["spdmDeniedBaseAsymAlgorithms"] = stringListData(spdm.Denied.baseAsym())
	args["spdmAllowedBaseHashAlgorithms"] = stringListData(spdm.Allowed.baseHash())
	args["spdmDeniedBaseHashAlgorithms"] = stringListData(spdm.Denied.baseHash())
	args["spdmAllowedAeadAlgorithms"] = stringListData(spdm.Allowed.aead())
	args["spdmDeniedAeadAlgorithms"] = stringListData(spdm.Denied.aead())
	return args
}

// trustedCertificatesLinks returns the trusted certificate collection URIs of
// the TLS server, the TLS client, and SPDM, each empty when not linked.
func (sp *securityPolicyJSON) trustedCertificatesLinks() (tlsServer, tlsClient, spdm string) {
	if p := sp.tlsServer(); p != nil && p.TrustedCertificates != nil {
		tlsServer = p.TrustedCertificates.ODataID
	}
	if p := sp.tlsClient(); p != nil && p.TrustedCertificates != nil {
		tlsClient = p.TrustedCertificates.ODataID
	}
	if sp.SPDM != nil && sp.SPDM.TrustedCertificates != nil {
		spdm = sp.SPDM.TrustedCertificates.ODataID
	}
	return tlsServer, tlsClient, spdm
}

// mqlRedfishSecurityPolicyInternal holds the trusted certificate collection
// links, which the certificate fields fetch on demand.
type mqlRedfishSecurityPolicyInternal struct {
	tlsServerTrustedLink string
	tlsClientTrustedLink string
	spdmTrustedLink      string
}

func (r *mqlRedfishManager) securityPolicy() (*mqlRedfishSecurityPolicy, error) {
	if r.mgr == nil {
		return nil, errors.New("redfish.manager is missing its source manager reference")
	}
	link := parseManagerLink(r.mgr.RawData, "SecurityPolicy")
	if link == "" {
		r.SecurityPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	raw, err := redfishConn(r.MqlRuntime).GetRaw(link)
	if errors.Is(err, connection.ErrNotFound) {
		// The manager advertises the resource but does not serve it.
		log.Debug().Err(err).Msg("redfish: manager serves no security policy resource")
		r.SecurityPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sp, err := parseSecurityPolicy(raw)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("redfish: could not decode security policy %s: %w", link, err))
	}

	id := sp.ODataID
	if id == "" {
		id = link
	}
	o, err := CreateResource(r.MqlRuntime, "redfish.securityPolicy", securityPolicyArgs(id, sp))
	if err != nil {
		return nil, err
	}
	policy := o.(*mqlRedfishSecurityPolicy)
	policy.tlsServerTrustedLink, policy.tlsClientTrustedLink, policy.spdmTrustedLink = sp.trustedCertificatesLinks()
	return policy, nil
}

// trustedCertificates resolves the certificate collection at link. The field
// is null when the policy links no collection or the controller does not serve
// the one it links.
func (r *mqlRedfishSecurityPolicy) trustedCertificates(field *plugin.TValue[[]any], link string) ([]any, error) {
	if link == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := certificatesInCollection(r.MqlRuntime, link, map[string]struct{}{})
	if errors.Is(err, connection.ErrNotFound) {
		log.Debug().Err(err).Msg("redfish: controller serves no trusted certificate collection")
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return certs, nil
}

func (r *mqlRedfishSecurityPolicy) tlsServerTrustedCertificates() ([]any, error) {
	return r.trustedCertificates(&r.TlsServerTrustedCertificates, r.tlsServerTrustedLink)
}

func (r *mqlRedfishSecurityPolicy) tlsClientTrustedCertificates() ([]any, error) {
	return r.trustedCertificates(&r.TlsClientTrustedCertificates, r.tlsClientTrustedLink)
}

func (r *mqlRedfishSecurityPolicy) spdmTrustedCertificates() ([]any, error) {
	return r.trustedCertificates(&r.SpdmTrustedCertificates, r.spdmTrustedLink)
}
