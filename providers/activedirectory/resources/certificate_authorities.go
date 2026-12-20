// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/activedirectory/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlActivedirectory) certificateAuthorities() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.ActiveDirectoryConnection)
	baseDN := fmt.Sprintf("CN=Enrollment Services,CN=Public Key Services,CN=Services,%s", conn.ConfigDN())

	attrs := []string{
		"cn",
		"distinguishedName",
		"dNSHostName",
		"certificateTemplates",
		"cACertificate",
		"nTSecurityDescriptor",
		"msPKI-Enrollment-Servers",
		"msPKI-RA-Policies",
	}

	sdCtrl := ldap.NewControlMicrosoftSDFlags()
	sdCtrl.ControlValue = 0x7 // Owner + Group + DACL

	entries, err := connection.PagedSearch(conn.LDAPConn(), ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=pKIEnrollmentService)",
		attrs,
		[]ldap.Control{sdCtrl},
	))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			log.Warn().Msg("ADCS Enrollment Services container not found, ADCS may not be installed")
			return []any{}, nil
		}
		return nil, fmt.Errorf("failed to query certificate authorities: %w", err)
	}

	res := make([]any, 0, len(entries))
	for _, entry := range entries {
		name := connection.GetStringAttr(entry, "cn")
		dn := connection.GetStringAttr(entry, "distinguishedName")
		dnsHostname := connection.GetStringAttr(entry, "dNSHostName")

		caType, certExpiration := parseCACertificate(name, entry.GetRawAttributeValue("cACertificate"))

		// Template names are CN values, not full DNs.
		templates := connection.GetStringSliceAttr(entry, "certificateTemplates")
		templatesRaw := make([]any, len(templates))
		for i, v := range templates {
			templatesRaw[i] = v
		}

		// ESC7: Check for principals with ManageCA or ManageCertificates rights.
		// The CA enrollment service object uses CA-specific access mask bits:
		//   0x01 = ManageCA (allows reconfiguring EDITF_ATTRIBUTESUBJECTALTNAME2)
		//   0x02 = ManageCertificates (allows issuing/denying pending requests)
		// We also flag generic dangerous rights (GenericAll, WriteDACL, WriteOwner)
		// which implicitly include the CA-specific rights.
		const (
			rightManageCA           uint32 = 0x01
			rightManageCertificates uint32 = 0x02
		)
		var dangerousCAPerms []string
		isVulnerableESC7 := false
		rawSD := connection.GetBinaryAttr(entry, "nTSecurityDescriptor")
		if len(rawSD) > 0 {
			parsed := parseSecurityDescriptor(rawSD)
			seen := make(map[string]bool)
			for _, ace := range parsed.aces {
				if ace.aceType == 0x01 { // DENY — skip
					continue
				}
				const inheritedACE = 0x10
				if ace.aceFlags&inheritedACE != 0 {
					continue
				}
				hasCARight := ace.mask&rightManageCA != 0 || ace.mask&rightManageCertificates != 0
				if hasCARight || hasDangerousACE(ace) {
					if !seen[ace.sid] {
						dangerousCAPerms = append(dangerousCAPerms, ace.sid)
						seen[ace.sid] = true
					}
					if isLowPrivSID(ace.sid) {
						isVulnerableESC7 = true
					}
				}
			}
		}
		dangerousCAPermsRaw := make([]any, len(dangerousCAPerms))
		for i, v := range dangerousCAPerms {
			dangerousCAPermsRaw[i] = v
		}

		// ESC8: Check for HTTP enrollment endpoints.
		// msPKI-Enrollment-Servers is multi-valued; each value is a newline-separated
		// record containing priority, auth type, and URL. Extract URLs and flag HTTP.
		enrollmentServers := connection.GetStringSliceAttr(entry, "msPKI-Enrollment-Servers")
		var httpEndpoints []string
		hasHTTPEnrollment := false
		for _, srv := range enrollmentServers {
			// Each value may contain newline-delimited fields; extract URL lines.
			lines := strings.SplitSeq(srv, "\n")
			for line := range lines {
				trimmed := strings.TrimSpace(line)
				lower := strings.ToLower(trimmed)
				if strings.HasPrefix(lower, "http://") {
					httpEndpoints = append(httpEndpoints, trimmed)
					hasHTTPEnrollment = true
				} else if strings.HasPrefix(lower, "https://") {
					httpEndpoints = append(httpEndpoints, trimmed)
				}
			}
		}
		httpEndpointsRaw := make([]any, len(httpEndpoints))
		for i, v := range httpEndpoints {
			httpEndpointsRaw[i] = v
		}

		enrollmentAgentRestrictions := enrollmentAgentRestrictionsData(
			connection.GetStringSliceAttr(entry, "msPKI-RA-Policies"))

		resource, err := CreateResource(a.MqlRuntime, "activedirectory.certificateAuthority",
			map[string]*llx.RawData{
				"name":                                  llx.StringData(name),
				"distinguishedName":                     llx.StringData(dn),
				"dnsHostname":                           llx.StringData(dnsHostname),
				"caType":                                llx.StringData(caType),
				"certificateTemplates":                  llx.ArrayData(templatesRaw, types.String),
				"certificateExpiration":                 llx.TimeDataPtr(certExpiration),
				"isVulnerableESC7":                      llx.BoolData(isVulnerableESC7),
				"dangerousCAPermissions":                llx.ArrayData(dangerousCAPermsRaw, types.String),
				"httpEnrollmentEndpoints":               llx.ArrayData(httpEndpointsRaw, types.String),
				"hasHttpEnrollment":                     llx.BoolData(hasHTTPEnrollment),
				"enrollmentAgentRestrictionsConfigured": enrollmentAgentRestrictions,
			})
		if err != nil {
			return nil, err
		}
		resource.(*mqlActivedirectoryCertificateAuthority).cacheCACertificate = entry.GetRawAttributeValue("cACertificate")

		res = append(res, resource)
	}

	return res, nil
}

// enrollmentAgentRestrictionsData reports whether enrollment agent
// restrictions are configured on a CA. A CA keeps them in its registry
// (EnrollmentAgentRights under CertSvc\Configuration\<CA name>), not in the
// directory: the schema does not allow msPKI-RA-Policies on a
// pKIEnrollmentService object, so its absence says nothing and the answer
// is null. A value there, should a directory hold one, still counts.
func enrollmentAgentRestrictionsData(raPolicies []string) *llx.RawData {
	if len(raPolicies) == 0 {
		return llx.NilData
	}
	return llx.BoolTrue
}

type mqlActivedirectoryCertificateAuthorityInternal struct {
	cacheCACertificate []byte
}

func (a *mqlActivedirectoryCertificateAuthority) certificate() (plugin.Resource, error) {
	if len(a.cacheCACertificate) == 0 {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	items, err := derCertificatesToResources(a.MqlRuntime, [][]byte{a.cacheCACertificate})
	if err != nil {
		return nil, fmt.Errorf("cACertificate of CA %q: %w", a.Name.Data, err)
	}
	if len(items) == 0 {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cert, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return cert, nil
}

// derCertificatesToResources hands DER certificates, as AD stores them in
// cACertificate, to the network provider's certificates resource and returns
// its parsed certificate list. Values that do not parse are skipped; an error
// is returned only when none of them parses.
func derCertificatesToResources(runtime *plugin.Runtime, ders [][]byte) ([]any, error) {
	bundle, err := derCertificatesToPEM(ders)
	if err != nil {
		return nil, err
	}
	if bundle == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	if list.Error != nil {
		return nil, list.Error
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// derCertificatesToPEM encodes each non-empty DER value as a CERTIFICATE PEM
// block, in order. No values yields an empty string.
func derCertificatesToPEM(ders [][]byte) (string, error) {
	var b strings.Builder
	for _, der := range ders {
		if len(der) == 0 {
			continue
		}
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

// parseCACertificate infers whether an Enterprise CA is a root or subordinate
// CA from its published DER certificate and returns the certificate's
// expiration. A missing or unparseable certificate yields "Enterprise" and a
// nil expiration.
//
// The role is decided from the certificate names and key identifiers, not by
// verifying the self-signature: Go refuses SHA-1 signatures and signature
// algorithms it does not implement, which would report such a root as
// subordinate.
func parseCACertificate(caName string, raw []byte) (string, *time.Time) {
	if len(raw) == 0 {
		return "Enterprise", nil
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		log.Warn().Err(err).Str("ca", caName).Msg("failed to parse cACertificate")
		return "Enterprise", nil
	}
	notAfter := cert.NotAfter.UTC()
	if isSelfIssuedCertificate(cert) {
		return "Enterprise Root", &notAfter
	}
	return "Enterprise Subordinate", &notAfter
}

// isSelfIssuedCertificate reports whether the certificate names itself as its
// issuer and, when both key identifiers are present, was issued by its own key.
func isSelfIssuedCertificate(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	if len(cert.AuthorityKeyId) > 0 && len(cert.SubjectKeyId) > 0 {
		return bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId)
	}
	return true
}
