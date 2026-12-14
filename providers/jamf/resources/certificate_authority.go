// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	"github.com/deploymenttheory/go-api-sdk-jamfpro/sdk/jamfpro"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/jamf/connection"
	"go.mondoo.com/mql/types"
)

func (c *mqlJamfCertificateAuthority) id() (string, error) {
	return "jamf.certificateAuthority", nil
}

func (r *mqlJamf) certificateAuthority() (*mqlJamfCertificateAuthority, error) {
	conn := r.MqlRuntime.Connection.(*connection.JamfConnection)

	info, err := conn.Client.GetActiveCertificateAuthority()
	if err != nil {
		return nil, err
	}
	if info == nil {
		r.CertificateAuthority.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(r.MqlRuntime, "jamf.certificateAuthority", certificateAuthorityArgs(info))
	if err != nil {
		return nil, err
	}
	return res.(*mqlJamfCertificateAuthority), nil
}

// certificateAuthorityArgs builds the CreateResource argument map from the
// GET /api/v1/pki/certificate-authority/active response.
func certificateAuthorityArgs(info *jamfpro.ResponseActiveCertificateAuthority) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("jamf.certificateAuthority"),
		"subject":               optionalString(info.SubjectX500Principal),
		"issuer":                optionalString(info.IssuerX500Principal),
		"serialNumber":          optionalString(info.SerialNumber),
		"notBefore":             llx.TimeDataPtr(jamfEpochTime(info.NotBefore)),
		"notAfter":              llx.TimeDataPtr(jamfEpochTime(info.NotAfter)),
		"signatureAlgorithm":    optionalString(info.Signature.Algorithm),
		"signatureAlgorithmOid": optionalString(info.Signature.AlgorithmOID),
		"keyUsage":              optionalStrings(info.KeyUsage),
		"extendedKeyUsage":      optionalStrings(info.KeyUsageExtended),
		"sha256Fingerprint":     optionalString(info.SHA256Fingerprint),
	}
}

// epochMillisThreshold separates epoch seconds from epoch milliseconds.
// 1e11 seconds is the year 5138, while 1e11 milliseconds is March 1973, so
// any certificate date at or above it can only be milliseconds.
const epochMillisThreshold = 100_000_000_000

// jamfEpochTime converts a Jamf PKI timestamp to a time. The Jamf Pro API
// documents these as integers without a unit; its examples are epoch
// seconds. Zero means the field was absent and yields nil.
func jamfEpochTime(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	var t time.Time
	if v >= epochMillisThreshold {
		t = time.UnixMilli(v).UTC()
	} else {
		t = time.Unix(v, 0).UTC()
	}
	return &t
}

func optionalString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

// optionalStrings keeps an absent list (JSON null or missing key) null and
// an empty list empty.
func optionalStrings(in []string) *llx.RawData {
	if in == nil {
		return llx.NilData
	}
	return llx.ArrayData(convert.SliceAnyToInterface(in), types.String)
}
