// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

const (
	// LabelIntuneDeviceID is the platform label holding the Microsoft Intune
	// managed device ID, taken from the device's Intune MDM certificate.
	LabelIntuneDeviceID = "microsoft.com/intune-device-id"
	// LabelEntraTenantID is the platform label holding the Microsoft Entra
	// tenant ID the device is enrolled in.
	LabelEntraTenantID = "microsoft.com/entra-tenant-id"
	// LabelEntraDeviceID is the platform label holding the Microsoft Entra
	// device ID, taken from the device's Entra device certificate.
	LabelEntraDeviceID = "microsoft.com/entra-device-id"
	// LabelEntraJoinType is the platform label holding how the device is
	// attached to Microsoft Entra ID, one of the EntraJoinType values.
	LabelEntraJoinType = "microsoft.com/entra-join-type"

	// intuneMDMIssuerCN is the issuing CA of the Intune MDM device certificate.
	// Matched exactly: other Intune-issued certificates on a device carry
	// similar names and are not the enrollment identity.
	intuneMDMIssuerCN = "Microsoft Intune MDM Device CA"
	// entraDeviceIssuerCN is the issuer common name of the Entra device
	// certificate created when a device joins Entra.
	entraDeviceIssuerCN = "MS-Organization-Access"
)

var (
	// oidIntuneTenantID is the Intune MDM certificate extension carrying the
	// tenant ID as a 16-byte GUID.
	oidIntuneTenantID = asn1.ObjectIdentifier{1, 2, 840, 113556, 5, 14}
	// oidEntraTenantID is the Entra device certificate extension carrying the
	// tenant ID as a 16-byte GUID.
	oidEntraTenantID = asn1.ObjectIdentifier{1, 2, 840, 113556, 1, 5, 284, 5}
)

// How a device is attached to Microsoft Entra ID, following the device states
// of dsregcmd /status: AzureAdJoined without DomainJoined is an Entra join,
// AzureAdJoined with DomainJoined is a hybrid join. See
// https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd#device-state
const (
	// EntraJoinTypeJoined is a device joined to Microsoft Entra ID only.
	EntraJoinTypeJoined = "joined"
	// EntraJoinTypeHybrid is a device joined to both an on-premises Active
	// Directory domain and Microsoft Entra ID (Microsoft Entra hybrid join).
	EntraJoinTypeHybrid = "hybrid"
)

// EntraJoinType derives how the device is attached to Microsoft Entra ID from
// the machine's join state, or "" when that cannot be told.
//
// hasDeviceCert is whether the local machine store holds the Entra device
// certificate, which Windows creates for an Entra join and a hybrid join
// alike. entraJoined is whether the machine has an Entra join record
// (CloudDomainJoin\JoinInfo), and domainJoined whether it is a member of an
// Active Directory domain, nil when that was not read.
//
// A device certificate without a join record is left open rather than
// guessed: that is not a state dsregcmd reports as joined. An Entra
// registration (workplace join) is per user; its device certificate lives in
// the user's store, not the machine's, so it is not derived here.
func EntraJoinType(hasDeviceCert bool, entraJoined bool, domainJoined *bool) string {
	if !hasDeviceCert || !entraJoined || domainJoined == nil {
		return ""
	}
	if *domainJoined {
		return EntraJoinTypeHybrid
	}
	return EntraJoinTypeJoined
}

// DeviceIdentity is the Microsoft identity of a Windows device, as read from
// the public device certificates in the local machine's personal store.
type DeviceIdentity struct {
	IntuneDeviceID string
	EntraTenantID  string
	EntraDeviceID  string
	// EntraJoinType is how the device is attached to Microsoft Entra ID, one
	// of the EntraJoinType values, or "" when unknown.
	EntraJoinType string
}

// Empty reports whether no identity was found.
func (d DeviceIdentity) Empty() bool {
	return d.IntuneDeviceID == "" && d.EntraTenantID == "" && d.EntraDeviceID == ""
}

// SetLabels writes the non-empty identity fields as platform labels.
func (d DeviceIdentity) SetLabels(pf *inventory.Platform) {
	if pf.Labels == nil {
		pf.Labels = map[string]string{}
	}
	if d.IntuneDeviceID != "" {
		pf.Labels[LabelIntuneDeviceID] = d.IntuneDeviceID
	}
	if d.EntraTenantID != "" {
		pf.Labels[LabelEntraTenantID] = d.EntraTenantID
	}
	if d.EntraDeviceID != "" {
		pf.Labels[LabelEntraDeviceID] = d.EntraDeviceID
	}
	if d.EntraJoinType != "" {
		pf.Labels[LabelEntraJoinType] = d.EntraJoinType
	}
}

// IntunePlatformID returns the Intune platform ID for the device, or "" when
// the device ID or the tenant ID is unknown. The ID is scoped by tenant because
// an Intune device ID is only meaningful within its tenant.
func (d DeviceIdentity) IntunePlatformID() string {
	if d.IntuneDeviceID == "" || d.EntraTenantID == "" {
		return ""
	}
	return "//platformid.api.mondoo.app/runtime/intune/tenants/" + d.EntraTenantID + "/devices/" + d.IntuneDeviceID
}

// IdentityDetectable reports whether the Microsoft device identity is read on
// this Windows system: every edition whose product type is known, that is
// workstations (product-type "1"), domain controllers ("2") and servers
// ("3", which also covers Windows 11 Enterprise Multi-Session). A server can
// be joined to Microsoft Entra ID and enrolled in Intune just like a
// workstation.
//
// Domain controllers are included although they cannot be Entra-joined: the
// read is cheap, and a measured "not joined" is more honest there than null.
// Keeping the rule to the product type avoids matching on edition titles.
//
// Callers need this to tell "not a member" from "never looked". Where it is
// true the identity was asked for, so absent identity labels mean the device is
// not joined or enrolled. Where it is false (an unknown product type, or no
// platform) we never looked, and a consumer must report null rather than a
// measured false.
func IdentityDetectable(pf *inventory.Platform) bool {
	if pf == nil {
		return false
	}
	switch pf.Labels["windows.mondoo.com/product-type"] {
	case "1", "2", "3":
		return true
	}
	return false
}

// DeviceIdentityFromLabels reads a previously detected identity from the
// platform labels.
func DeviceIdentityFromLabels(pf *inventory.Platform) DeviceIdentity {
	if pf == nil || pf.Labels == nil {
		return DeviceIdentity{}
	}
	return DeviceIdentity{
		IntuneDeviceID: pf.Labels[LabelIntuneDeviceID],
		EntraTenantID:  pf.Labels[LabelEntraTenantID],
		EntraDeviceID:  pf.Labels[LabelEntraDeviceID],
		EntraJoinType:  pf.Labels[LabelEntraJoinType],
	}
}

// ParseDeviceCertificates derives the device identity from DER-encoded
// certificates of the local machine's personal store. Certificates that are
// not an Intune MDM or Entra device certificate are ignored, as are malformed
// ones. preferIntuneID, when set, picks the Intune certificate matching the
// device's enrollment ID if several are present (e.g. during renewal).
func ParseDeviceCertificates(ders [][]byte, preferIntuneID string) DeviceIdentity {
	var intune []parsedCert
	var entra []parsedCert
	for _, der := range ders {
		c, err := parseCert(der)
		if err != nil {
			continue
		}
		switch c.issuerCN {
		case intuneMDMIssuerCN:
			intune = append(intune, c)
		case entraDeviceIssuerCN:
			entra = append(entra, c)
		}
	}

	var id DeviceIdentity
	if c, ok := pickCert(intune, strings.ToLower(preferIntuneID)); ok {
		id.IntuneDeviceID = c.subjectGUID
		id.EntraTenantID = c.extGUID(oidIntuneTenantID)
	}
	if c, ok := pickCert(entra, ""); ok {
		id.EntraDeviceID = c.subjectGUID
		if id.EntraTenantID == "" {
			id.EntraTenantID = c.extGUID(oidEntraTenantID)
		}
	}
	return id
}

// pickCert returns the only distinct identity among certs, or the one matching
// prefer. Several distinct identities without a match are ambiguous, and no
// identity is reported rather than a guessed one.
func pickCert(certs []parsedCert, prefer string) (parsedCert, bool) {
	distinct := map[string]parsedCert{}
	for _, c := range certs {
		if c.subjectGUID == "" {
			continue
		}
		distinct[c.subjectGUID] = c
	}
	if c, ok := distinct[prefer]; ok && prefer != "" {
		return c, true
	}
	if len(distinct) == 1 {
		for _, c := range distinct {
			return c, true
		}
	}
	return parsedCert{}, false
}

type parsedCert struct {
	issuerCN    string
	subjectGUID string
	extensions  []pkix.Extension
}

func (c parsedCert) extGUID(oid asn1.ObjectIdentifier) string {
	for _, e := range c.extensions {
		if e.Id.Equal(oid) {
			return guidFromExtension(e.Value)
		}
	}
	return ""
}

// The structures below decode only the fields needed here. crypto/x509 is not
// used because it rejects certificates with a negative serial number, which
// some Microsoft device certificate chains contain; the serial is irrelevant
// for reading the subject, issuer and extensions.
type rawCertificate struct {
	TBS                rawTBSCertificate
	SignatureAlgorithm asn1.RawValue
	Signature          asn1.BitString
}

type rawTBSCertificate struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       asn1.RawValue
	SignatureAlgorithm asn1.RawValue
	Issuer             asn1.RawValue
	Validity           asn1.RawValue
	Subject            asn1.RawValue
	PublicKey          asn1.RawValue
	IssuerUniqueID     asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueID    asn1.BitString   `asn1:"optional,tag:2"`
	Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

func parseCert(der []byte) (parsedCert, error) {
	var raw rawCertificate
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil {
		return parsedCert{}, err
	}
	if len(rest) != 0 {
		return parsedCert{}, errors.New("trailing data after certificate")
	}
	issuer, err := commonName(raw.TBS.Issuer.FullBytes)
	if err != nil {
		return parsedCert{}, err
	}
	subject, err := commonName(raw.TBS.Subject.FullBytes)
	if err != nil {
		return parsedCert{}, err
	}
	return parsedCert{
		issuerCN:    issuer,
		subjectGUID: normalizeGUID(subject),
		extensions:  raw.TBS.Extensions,
	}, nil
}

func commonName(name []byte) (string, error) {
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(name, &rdns); err != nil {
		return "", err
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdns)
	return n.CommonName, nil
}

// guidFromExtension decodes a 16-byte GUID from an extension value. The value
// is either the 16 raw bytes or an OCTET STRING wrapping them; Microsoft uses
// both, and sometimes a non-minimal length encoding that encoding/asn1 rejects.
func guidFromExtension(v []byte) string {
	if len(v) == 16 {
		return guidFromMicrosoftBytes(v)
	}
	if len(v) < 2 || v[0] != 0x04 {
		return ""
	}
	n, off := int(v[1]), 2
	if v[1]&0x80 != 0 {
		lenBytes := int(v[1] & 0x7f)
		if lenBytes == 0 || lenBytes > 2 || len(v) < 2+lenBytes {
			return ""
		}
		n = 0
		for _, b := range v[2 : 2+lenBytes] {
			n = n<<8 | int(b)
		}
		off = 2 + lenBytes
	}
	if n != 16 || len(v) != off+16 {
		return ""
	}
	return guidFromMicrosoftBytes(v[off:])
}

// guidFromMicrosoftBytes formats a GUID stored in Microsoft byte order: the
// first three fields are little-endian, the last two are big-endian.
func guidFromMicrosoftBytes(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	o := []byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
	return normalizeGUID(formatGUID(o))
}

func formatGUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// normalizeGUID returns s as a lowercase dashed GUID, or "" when s is not a
// GUID or is the all-zero GUID.
func normalizeGUID(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.Trim(s, "{}")))
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ""
	}
	raw := strings.ReplaceAll(s, "-", "")
	if _, err := hex.DecodeString(raw); err != nil || len(raw) != 32 {
		return ""
	}
	if strings.Trim(raw, "0") == "" {
		return ""
	}
	return s
}
