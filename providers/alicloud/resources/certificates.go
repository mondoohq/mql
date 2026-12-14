// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pemCertificates parses a PEM bundle into network.certificate resources
// through the network provider. A block that does not parse is skipped; a
// bundle with no parseable certificate is an error.
func pemCertificates(runtime *plugin.Runtime, bundle string) ([]any, error) {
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
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// certificateBundle turns certificate text into a PEM bundle. The APIs return
// either PEM, possibly with escaped line breaks, or bare base64 DER, which is
// wrapped into a CERTIFICATE block. Blank input yields "".
func certificateBundle(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "-----BEGIN") {
		s = strings.ReplaceAll(s, `\r\n`, "\n")
		s = strings.ReplaceAll(s, `\n`, "\n")
		return s + "\n"
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		// handed to the parser as is, which reports the bundle as malformed
		return s
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// certificateBundles joins several certificate texts into one PEM bundle, so a
// single unparseable entry is skipped rather than failing the others.
func certificateBundles(raws []string) string {
	var b strings.Builder
	for _, raw := range raws {
		if pemText := certificateBundle(raw); pemText != "" {
			b.WriteString(pemText)
			if !strings.HasSuffix(pemText, "\n") {
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

// certificateList parses certificate text into network.certificate resources.
// Blank input is an empty list.
func certificateList(runtime *plugin.Runtime, raw string) ([]any, error) {
	bundle := certificateBundle(raw)
	if bundle == "" {
		return []any{}, nil
	}
	return pemCertificates(runtime, bundle)
}

// leafAndChain parses certificate text and splits it into the leaf (the first
// certificate) and the certificates that follow it. The leaf is nil for blank
// input.
func leafAndChain(runtime *plugin.Runtime, raw string) (plugin.Resource, []any, error) {
	certs, err := certificateList(runtime, raw)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, []any{}, nil
	}
	leaf, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, nil, errors.New("unexpected certificate data type")
	}
	return leaf, certs[1:], nil
}

// samlMetadataCertificates returns the signing certificates of a base64
// encoded SAML metadata document, as the base64 DER text the metadata holds.
// A KeyDescriptor marked use="encryption" is skipped; one without a use
// attribute serves both purposes and is kept. Duplicates are dropped.
func samlMetadataCertificates(encoded string) ([]string, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return []string{}, nil
	}
	doc, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil {
		return nil, llx.MalformedData(errors.New("SAML metadata is not valid base64: " + err.Error()))
	}

	res := []string{}
	seen := map[string]struct{}{}
	dec := xml.NewDecoder(bytes.NewReader(doc))
	// use of each open KeyDescriptor, innermost last
	uses := []string{}
	inCert := false
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, llx.MalformedData(errors.New("SAML metadata is not valid XML: " + err.Error()))
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "KeyDescriptor":
				use := ""
				for _, a := range t.Attr {
					if a.Name.Local == "use" {
						use = strings.TrimSpace(a.Value)
					}
				}
				uses = append(uses, use)
			case "X509Certificate":
				inCert = true
				text.Reset()
			}
		case xml.CharData:
			if inCert {
				text.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "KeyDescriptor":
				if len(uses) > 0 {
					uses = uses[:len(uses)-1]
				}
			case "X509Certificate":
				inCert = false
				if len(uses) == 0 || strings.EqualFold(uses[len(uses)-1], "encryption") {
					continue
				}
				cert := strings.Join(strings.Fields(text.String()), "")
				if cert == "" {
					continue
				}
				if _, dup := seen[cert]; dup {
					continue
				}
				seen[cert] = struct{}{}
				res = append(res, cert)
			}
		}
	}
	return res, nil
}

// casCertificateID reads the Certificate Management Service id out of a
// certificate reference. Load balancers and WAF name a certificate as the
// numeric id followed by the region, for example 12345-cn-hangzhou; a bare
// numeric id is accepted too. Anything else is not a CAS reference.
func casCertificateID(ref string) (int64, bool) {
	ref = strings.TrimSpace(ref)
	idPart, _, _ := strings.Cut(ref, "-")
	if idPart == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// casCertificatesByID indexes the account's certificates, which
// alicloud.cas.certificates fetches once for the scan, by id.
func casCertificatesByID(runtime *plugin.Runtime) (map[int64]*mqlAlicloudCasCertificate, error) {
	cas, err := CreateResource(runtime, "alicloud.cas", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	certs := cas.(*mqlAlicloudCas).GetCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	res := make(map[int64]*mqlAlicloudCasCertificate, len(certs.Data))
	for _, entry := range certs.Data {
		if c, ok := entry.(*mqlAlicloudCasCertificate); ok {
			res[c.CertificateId.Data] = c
		}
	}
	return res, nil
}

// resolveCasCertificates turns certificate references into the account's
// alicloud.cas.certificate resources, in the order given. A reference that
// names no certificate in the account is left out.
func resolveCasCertificates(runtime *plugin.Runtime, refs []string) ([]any, error) {
	res := []any{}
	if len(refs) == 0 {
		return res, nil
	}
	byID, err := casCertificatesByID(runtime)
	if err != nil {
		return nil, err
	}
	seen := map[int64]struct{}{}
	for _, ref := range refs {
		id, ok := casCertificateID(ref)
		if !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if c, found := byID[id]; found {
			res = append(res, c)
		}
	}
	return res, nil
}

// resolveCasCertificate is the single-reference form of
// resolveCasCertificates. It returns nil when the reference is blank or names
// no certificate in the account.
func resolveCasCertificate(runtime *plugin.Runtime, ref string) (*mqlAlicloudCasCertificate, error) {
	if strings.TrimSpace(ref) == "" {
		return nil, nil
	}
	res, err := resolveCasCertificates(runtime, []string{ref})
	if err != nil || len(res) == 0 {
		return nil, err
	}
	return res[0].(*mqlAlicloudCasCertificate), nil
}

// anyStrings converts a list of string values, skipping blanks and non-strings.
func anyStrings(in []any) []string {
	res := make([]string, 0, len(in))
	for _, v := range in {
		if s, ok := v.(string); ok && s != "" {
			res = append(res, s)
		}
	}
	return res
}
