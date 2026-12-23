// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// routerOSTimeLayouts are the timestamp shapes RouterOS uses for certificate
// validity dates. RouterOS 7 reports ISO-style dates while RouterOS 6 reports
// the abbreviated-month form, and either may or may not carry a time zone.
// The month names RouterOS emits are lowercase; time.Parse matches month names
// case-insensitively, but only when the layout spells the chunk as "Jan", so a
// lowercase layout would silently degrade to a literal match on January.
var routerOSTimeLayouts = []string{
	"2006-01-02 15:04:05",
	"2006-01-02 15:04:05 MST",
	"2006-01-02T15:04:05Z07:00",
	"Jan/02/2006 15:04:05",
	"Jan/02/2006 15:04:05 MST",
}

// parseRouterOSTime converts a RouterOS timestamp to a time, returning nil for
// a value the device did not report or that none of the known layouts match.
// A nil result must stay null in the schema: coercing it to the zero time
// would report the year 1 as a real certificate date.
func parseRouterOSTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range routerOSTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// commonNameOf extracts the CN component of a distinguished name as RouterOS
// reports it, for example "C=US,O=Example,CN=Example CA".
func commonNameOf(dn string) string {
	for part := range strings.SplitSeq(dn, ",") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// certificateExpired reports whether a certificate's validity window has
// closed, or nil when the device did not report a date that could be read.
func certificateExpired(invalidAfter string, now time.Time) *bool {
	t := parseRouterOSTime(invalidAfter)
	if t == nil {
		return nil
	}
	expired := now.After(*t)
	return &expired
}

// certificateSelfSigned reports whether a certificate was issued by its own
// subject, or nil when either the issuer or the subject common name is
// missing, since neither absence proves the certificate has a real issuer.
func certificateSelfSigned(issuer, commonName string) *bool {
	issuerCN := commonNameOf(issuer)
	if issuerCN == "" || commonName == "" {
		return nil
	}
	self := issuerCN == commonName
	return &self
}

// rowSelfSigned reports whether the certificate of a `/certificate` row is
// self-signed. RouterOS names no issuer for a certificate the device made
// itself. One signed by a CA in the device store names it in `ca`, and one
// that is an authority and names none signed itself. A template that is not
// signed yet has no fingerprint, and is neither.
func rowSelfSigned(row map[string]string) *bool {
	if row["issuer"] == "" && row["fingerprint"] != "" {
		if row["ca"] != "" {
			return new(false)
		}
		if parseBool(row["authority"]) {
			return new(true)
		}
	}
	return certificateSelfSigned(row["issuer"], row["common-name"])
}

// ecCurveBits maps the curve names RouterOS accepts as a certificate
// `key-size` or an SSH `host-key-type` to the curve size in bits.
var ecCurveBits = map[string]int64{
	"prime256v1": 256,
	"secp256r1":  256,
	"secp384r1":  384,
	"secp521r1":  521,
}

// certificateKeySize returns the key size of a certificate in bits. RouterOS
// reports `key-size` as the bit count for an RSA key and as the curve name for
// an EC key, so a curve is mapped to its size. Any other word is null.
func certificateKeySize(row map[string]string) *llx.RawData {
	if bits, ok := ecCurveBits[strings.TrimSpace(row["key-size"])]; ok {
		return llx.IntData(bits)
	}
	return intField(row, "key-size")
}

// certificateKeyCurve returns the elliptic curve of a certificate key, which
// RouterOS reports in `key-size` in place of a bit count. A bit count, or no
// key size at all, is null.
func certificateKeyCurve(row map[string]string) *llx.RawData {
	v := strings.TrimSpace(row["key-size"])
	if v == "" {
		return llx.NilData
	}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		return llx.NilData
	}
	return llx.StringData(v)
}

func certificateArgs(row map[string]string, now time.Time) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":            llx.StringData(rowID("mikrotik.certificate/", row, row["name"])),
		"name":            llx.StringData(row["name"]),
		"commonName":      llx.StringData(row["common-name"]),
		"subjectAltName":  llx.StringData(row["subject-alt-name"]),
		"issuer":          llx.StringData(row["issuer"]),
		"serialNumber":    llx.StringData(row["serial-number"]),
		"fingerprint":     llx.StringData(row["fingerprint"]),
		"keyType":         llx.StringData(row["key-type"]),
		"keySize":         certificateKeySize(row),
		"keyCurve":        certificateKeyCurve(row),
		"digestAlgorithm": llx.StringData(row["digest-algorithm"]),
		"keyUsage":        listField(row, "key-usage"),
		"invalidBefore":   llx.TimeDataPtr(parseRouterOSTime(row["invalid-before"])),
		"invalidAfter":    llx.TimeDataPtr(parseRouterOSTime(row["invalid-after"])),
		"expiresAfter":    llx.StringData(row["expires-after"]),
		"expired":         llx.BoolDataPtr(certificateExpired(row["invalid-after"], now)),
		"selfSigned":      llx.BoolDataPtr(rowSelfSigned(row)),
		// the private key itself is never read; only whether the device has one
		"hasPrivateKey": boolField(row, "private-key"),
		"trusted":       boolField(row, "trusted"),
		"crl":           boolField(row, "crl"),
		"smartCardKey":  boolField(row, "smart-card-key"),
		"akid":          llx.StringData(row["akid"]),
		"skid":          llx.StringData(row["skid"]),
	}
}

func newMikrotikCertificate(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	return CreateResource(runtime, "mikrotik.certificate", certificateArgs(row, time.Now()))
}

func (r *mqlMikrotik) certificates() ([]any, error) {
	rows, err := mikrotikConn(r.MqlRuntime).Print("/certificate")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, rows, newMikrotikCertificate)
}

// initMikrotikCertificate resolves a certificate looked up by name against the
// already-cached /certificate listing, so a service cross-reference costs a map
// scan rather than a device round-trip per service.
func initMikrotikCertificate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 || args["name"] == nil {
		return args, nil, nil
	}
	name, ok := args["name"].Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}
	rows, err := mikrotikConn(runtime).Print("/certificate")
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if row["name"] == name {
			return certificateArgs(row, time.Now()), nil, nil
		}
	}
	return nil, nil, fmt.Errorf("mikrotik.certificate %q is not in the device certificate store", name)
}

// certificateByName resolves a certificate reference carried by another
// resource. RouterOS writes "none" into a certificate property that has no
// certificate bound, so that sentinel resolves to null rather than to a
// certificate literally named "none".
func certificateByName(runtime *plugin.Runtime, name string) (*mqlMikrotikCertificate, error) {
	res, err := NewResource(runtime, "mikrotik.certificate", map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMikrotikCertificate), nil
}

// certificateRefName normalizes the RouterOS "none" sentinel used by a
// certificate property with nothing bound to it.
func certificateRefName(v string) string {
	if v == "none" {
		return ""
	}
	return strings.TrimSpace(v)
}

// --- ip.service.certificateRef ---

type mqlMikrotikIpServiceInternal struct {
	cacheCertificate string
}

func (r *mqlMikrotikIpService) certificateRef() (*mqlMikrotikCertificate, error) {
	if r.cacheCertificate == "" {
		r.CertificateRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certificateByName(r.MqlRuntime, r.cacheCertificate)
}
