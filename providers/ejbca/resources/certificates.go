// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ejbca/connection"
)

func int64String(i int64) string {
	return strconv.FormatInt(i, 10)
}

// certificateRecord is a certificate as the version 2 search returns it.
type certificateRecord struct {
	Fingerprint      string  `json:"fingerprint"`
	SerialNumber     string  `json:"serialNumber"`
	SubjectDN        string  `json:"subjectDN"`
	IssuerDN         string  `json:"issuerDN"`
	SubjectAltName   *string `json:"subjectAltName"`
	Username         string  `json:"username"`
	Status           int64   `json:"status"`
	Type             int64   `json:"type"`
	NotBefore        int64   `json:"notBefore"`
	ExpireDate       int64   `json:"expireDate"`
	RevocationDate   int64   `json:"revocationDate"`
	RevocationReason int64   `json:"revocationReason"`
	SubjectKeyID     string  `json:"subjectKeyId"`
	// EJBCA spells the key this way.
	UpdateTime         int64   `json:"udpateTime"`
	Base64Cert         string  `json:"base64Cert"`
	CertificateProfile *string `json:"certificateProfile"`
	EndEntityProfile   *string `json:"endEntityProfile"`
}

// Certificate statuses of EJBCA (CertificateConstants.CERT_*).
const (
	certStatusInactive                = 10
	certStatusRolloverPending         = 11
	certStatusActive                  = 20
	certStatusNotifiedAboutExpiration = 21
	certStatusRevoked                 = 40
	certStatusArchived                = 60
)

func certificateStatus(status int64) string {
	switch status {
	case certStatusInactive:
		return "inactive"
	case certStatusRolloverPending:
		return "rolloverPending"
	case certStatusActive:
		return "active"
	case certStatusNotifiedAboutExpiration:
		return "notifiedAboutExpiration"
	case certStatusRevoked:
		return "revoked"
	case certStatusArchived:
		return "archived"
	}
	return "unknown (" + int64String(status) + ")"
}

// Certificate types of EJBCA (CertificateConstants.CERTTYPE_*).
const (
	certTypeEndEntity = 1
	certTypeSubCA     = 2
	certTypeRootCA    = 8
)

func certificateType(t int64) string {
	switch t {
	case certTypeEndEntity:
		return "endEntity"
	case certTypeSubCA:
		return "subCa"
	case certTypeRootCA:
		return "rootCa"
	}
	return "unknown (" + int64String(t) + ")"
}

// revocationReasons are the CRL reason codes of RFC 5280, section 5.3.1.
// Code 7 is not assigned.
var revocationReasons = map[int64]string{
	0:  "unspecified",
	1:  "keyCompromise",
	2:  "cACompromise",
	3:  "affiliationChanged",
	4:  "superseded",
	5:  "cessationOfOperation",
	6:  "certificateHold",
	8:  "removeFromCRL",
	9:  "privilegeWithdrawn",
	10: "aACompromise",
}

// revocationReason names a reason code. ok is false for -1, which EJBCA
// writes for a certificate that is not revoked.
func revocationReason(code int64) (string, bool) {
	if code < 0 {
		return "", false
	}
	if name, ok := revocationReasons[code]; ok {
		return name, true
	}
	return "unknown (" + int64String(code) + ")", true
}

// decodeCertificate returns the DER of a certificate from a search result.
// EJBCA sends the base64 of the certificate's own base64 text.
func decodeCertificate(base64Cert string) ([]byte, error) {
	inner, err := base64.StdEncoding.DecodeString(strings.TrimSpace(base64Cert))
	if err != nil {
		return nil, err
	}
	if len(inner) == 0 {
		return nil, errors.New("the record has no certificate")
	}
	// MIME decoding skips the line breaks of the inner text.
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(inner)), ""))
	if err != nil {
		// Some responses carry the DER after one decoding.
		if _, perr := x509.ParseCertificate(inner); perr == nil {
			return inner, nil
		}
		return nil, err
	}
	return der, nil
}

type mqlEjbcaCertificateInternal struct {
	profileName string
	base64Cert  string
}

func newCertificate(runtime *plugin.Runtime, rec *certificateRecord) (plugin.Resource, error) {
	reason := llx.NilData
	if name, ok := revocationReason(rec.RevocationReason); ok && rec.Status == certStatusRevoked {
		reason = llx.StringData(name)
	}
	revokedAt := llx.NilData
	if rec.Status == certStatusRevoked {
		revokedAt = millisData(rec.RevocationDate)
	}
	item, err := CreateResource(runtime, "ejbca.certificate", map[string]*llx.RawData{
		"__id":                 llx.StringData("ejbca.certificate/" + rec.Fingerprint),
		"fingerprint":          llx.StringData(rec.Fingerprint),
		"serialNumber":         llx.StringData(rec.SerialNumber),
		"subjectDn":            llx.StringData(rec.SubjectDN),
		"issuerDn":             llx.StringData(rec.IssuerDN),
		"subjectAltName":       stringOrNil(rec.SubjectAltName),
		"username":             llx.StringData(rec.Username),
		"status":               llx.StringData(certificateStatus(rec.Status)),
		"revoked":              llx.BoolData(rec.Status == certStatusRevoked),
		"type":                 llx.StringData(certificateType(rec.Type)),
		"notBefore":            millisData(rec.NotBefore),
		"notAfter":             millisData(rec.ExpireDate),
		"revokedAt":            revokedAt,
		"revocationReason":     reason,
		"subjectKeyId":         llx.StringData(rec.SubjectKeyID),
		"updatedAt":            millisData(rec.UpdateTime),
		"endEntityProfileName": stringOrNil(rec.EndEntityProfile),
	})
	if err != nil {
		return nil, err
	}
	c := item.(*mqlEjbcaCertificate)
	if rec.CertificateProfile != nil {
		c.profileName = *rec.CertificateProfile
	}
	c.base64Cert = rec.Base64Cert
	return c, nil
}

func (c *mqlEjbcaCertificate) certificateProfile() (*mqlEjbcaCertificateProfile, error) {
	if c.profileName == "" {
		c.CertificateProfile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newCertificateProfile(c.MqlRuntime, c.profileName)
}

func (c *mqlEjbcaCertificate) certificateAuthority() (*mqlEjbcaCertificateAuthority, error) {
	root, err := rootOf(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cas := root.GetCertificateAuthorities()
	if cas.Error != nil {
		return nil, cas.Error
	}
	for _, item := range cas.Data {
		ca := item.(*mqlEjbcaCertificateAuthority)
		if ca.SubjectDn.Data == c.IssuerDn.Data {
			return ca, nil
		}
	}
	c.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (c *mqlEjbcaCertificate) certificate() (plugin.Resource, error) {
	der, err := decodeCertificate(c.base64Cert)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("ejbca certificate %s: decode: %w", c.Fingerprint.Data, err))
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("ejbca certificate %s: %w", c.Fingerprint.Data, err))
	}
	shared, err := c.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))),
	})
	if err != nil {
		return nil, err
	}
	list, err := c.MqlRuntime.GetSharedData("certificates", shared.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	if len(items) == 0 {
		return nil, llx.MalformedData(fmt.Errorf("ejbca certificate %s: no certificate parsed", c.Fingerprint.Data))
	}
	return items[0].(plugin.Resource), nil
}

type mqlEjbcaCertificateAuthorityInternal struct {
	lock    sync.Mutex
	crlDone bool
	crlErr  error
	crl     *x509.RevocationList
}

// isCA reports whether a certificate is the certificate of a CA.
func isCA(c *mqlEjbcaCertificate) bool {
	t := c.Type.Data
	return t == certificateType(certTypeSubCA) || t == certificateType(certTypeRootCA)
}

func (a *mqlEjbcaCertificateAuthority) allCertificates() ([]any, error) {
	root, err := rootOf(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	certs := root.GetCertificates()
	return certs.Data, certs.Error
}

func (a *mqlEjbcaCertificateAuthority) certificate() (*mqlEjbcaCertificate, error) {
	certs, err := a.allCertificates()
	if err != nil {
		return nil, err
	}
	var best *mqlEjbcaCertificate
	for _, item := range certs {
		c := item.(*mqlEjbcaCertificate)
		if !isCA(c) || c.SubjectDn.Data != a.SubjectDn.Data || c.Revoked.Data {
			continue
		}
		if best == nil || notBeforeOf(c).After(notBeforeOf(best)) {
			best = c
		}
	}
	if best == nil {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return best, nil
}

func notBeforeOf(c *mqlEjbcaCertificate) time.Time {
	if c.NotBefore.Data == nil {
		return time.Time{}
	}
	return *c.NotBefore.Data
}

func (a *mqlEjbcaCertificateAuthority) certificates() ([]any, error) {
	certs, err := a.allCertificates()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, item := range certs {
		c := item.(*mqlEjbcaCertificate)
		if c.IssuerDn.Data != a.SubjectDn.Data {
			continue
		}
		// A root CA is the issuer of its own certificate.
		if isCA(c) && c.SubjectDn.Data == a.SubjectDn.Data {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// errNoCRL says that a CA has no certificate revocation list.
var errNoCRL = errors.New("the CA has no CRL")

// parseCRL reads the answer of the latest-CRL call: the base64 of a DER CRL.
func parseCRL(encoded string) (*x509.RevocationList, error) {
	if strings.TrimSpace(encoded) == "" {
		return nil, errNoCRL
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil {
		return nil, err
	}
	return x509.ParseRevocationList(der)
}

// fetchCRL reads the CA's latest CRL once. It returns nil without an error
// for a CA that has none.
func (a *mqlEjbcaCertificateAuthority) fetchCRL() (*x509.RevocationList, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.crlDone {
		return a.crl, a.crlErr
	}
	a.crlDone = true

	var res struct {
		CRL string `json:"crl"`
	}
	path := "/v1/ca/" + url.PathEscape(a.SubjectDn.Data) + "/getLatestCrl"
	if err := ejbcaConn(a.MqlRuntime).Get(context.Background(), path, &res); err != nil {
		a.crlErr = connection.Classify(err)
		return nil, a.crlErr
	}
	crl, err := parseCRL(res.CRL)
	if errors.Is(err, errNoCRL) {
		return nil, nil
	}
	if err != nil {
		a.crlErr = llx.MalformedData(fmt.Errorf("ejbca CRL of %s: %w", a.Name.Data, err))
		return nil, a.crlErr
	}
	a.crl = crl
	return crl, nil
}

func (a *mqlEjbcaCertificateAuthority) crlNumber() (int64, error) {
	crl, err := a.fetchCRL()
	if err != nil {
		return 0, err
	}
	if crl == nil || crl.Number == nil {
		a.CrlNumber.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return crl.Number.Int64(), nil
}

func (a *mqlEjbcaCertificateAuthority) crlIssuedAt() (*time.Time, error) {
	crl, err := a.fetchCRL()
	if err != nil {
		return nil, err
	}
	if crl == nil || crl.ThisUpdate.IsZero() {
		a.CrlIssuedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := crl.ThisUpdate.UTC()
	return &t, nil
}

func (a *mqlEjbcaCertificateAuthority) crlNextUpdateAt() (*time.Time, error) {
	crl, err := a.fetchCRL()
	if err != nil {
		return nil, err
	}
	if crl == nil || crl.NextUpdate.IsZero() {
		a.CrlNextUpdateAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := crl.NextUpdate.UTC()
	return &t, nil
}

func (a *mqlEjbcaCertificateAuthority) crlEntryCount() (int64, error) {
	crl, err := a.fetchCRL()
	if err != nil {
		return 0, err
	}
	if crl == nil {
		a.CrlEntryCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(len(crl.RevokedCertificateEntries)), nil
}

// profileRecord is a certificate profile as the version 2 API returns it.
type profileRecord struct {
	ID      int64    `json:"certificate_profile_id"`
	KeyAlgs []string `json:"available_key_algs"`
	// EJBCA spells the key this way.
	BitLengths        []int64  `json:"available_bit_lenghts"`
	ECCurves          []string `json:"available_ecdsa_curves"`
	CAs               []string `json:"available_cas"`
	KeyUsages         []int64  `json:"key_usages"`
	ExtendedKeyUsages []string `json:"extended_key_usages"`
	Validity          string   `json:"validity"`
}

// keyUsageNames are the key usage bits of RFC 5280, section 4.2.1.3, by the
// position EJBCA lists them with.
var keyUsageNames = []string{
	"digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
	"keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly",
}

func keyUsageName(bit int64) string {
	if bit >= 0 && int(bit) < len(keyUsageNames) {
		return keyUsageNames[bit]
	}
	return "unknown (" + int64String(bit) + ")"
}

type mqlEjbcaCertificateProfileInternal struct {
	lock       sync.Mutex
	detailDone bool
	detailErr  error
	detail     *profileRecord
}

func newCertificateProfile(runtime *plugin.Runtime, name string) (*mqlEjbcaCertificateProfile, error) {
	item, err := CreateResource(runtime, "ejbca.certificateProfile", map[string]*llx.RawData{
		"__id": llx.StringData("ejbca.certificateProfile/" + name),
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return item.(*mqlEjbcaCertificateProfile), nil
}

func (p *mqlEjbcaCertificateProfile) fetchDetail() (*profileRecord, error) {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.detailDone {
		return p.detail, p.detailErr
	}
	p.detailDone = true
	var rec profileRecord
	path := "/v2/certificate/profile/" + url.PathEscape(p.Name.Data)
	if err := ejbcaConn(p.MqlRuntime).Get(context.Background(), path, &rec); err != nil {
		p.detailErr = connection.Classify(err)
		return nil, p.detailErr
	}
	p.detail = &rec
	return p.detail, nil
}

func (p *mqlEjbcaCertificateProfile) validity() (string, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return "", err
	}
	return d.Validity, nil
}

func (p *mqlEjbcaCertificateProfile) keyAlgorithms() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsAsAny(d.KeyAlgs), nil
}

func (p *mqlEjbcaCertificateProfile) keySizesBits() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	out := make([]any, len(d.BitLengths))
	for i, n := range d.BitLengths {
		out[i] = n
	}
	return out, nil
}

func (p *mqlEjbcaCertificateProfile) ecCurves() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsAsAny(d.ECCurves), nil
}

func (p *mqlEjbcaCertificateProfile) certificateAuthorityNames() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsAsAny(d.CAs), nil
}

// anyCA is the name a profile lists when every CA may issue with it.
const anyCA = "ANY_CA"

func (p *mqlEjbcaCertificateProfile) certificateAuthorities() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	root, err := rootOf(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cas := root.GetCertificateAuthorities()
	if cas.Error != nil {
		return nil, cas.Error
	}
	return casNamed(d.CAs, cas.Data), nil
}

// casNamed returns the CAs of the instance that a profile's CA names select,
// in the order of the instance's list. A name no listed CA has selects
// nothing: the roles of the client certificate do not show that CA.
func casNamed(names []string, cas []any) []any {
	out := []any{}
	if slices.Contains(names, anyCA) {
		return append(out, cas...)
	}
	for _, item := range cas {
		ca, ok := item.(*mqlEjbcaCertificateAuthority)
		if ok && slices.Contains(names, ca.Name.Data) {
			out = append(out, item)
		}
	}
	return out
}

func (p *mqlEjbcaCertificateProfile) keyUsages() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	out := make([]any, len(d.KeyUsages))
	for i, bit := range d.KeyUsages {
		out[i] = keyUsageName(bit)
	}
	return out, nil
}

func (p *mqlEjbcaCertificateProfile) extendedKeyUsages() ([]any, error) {
	d, err := p.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsAsAny(d.ExtendedKeyUsages), nil
}
