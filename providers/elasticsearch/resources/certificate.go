// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	"github.com/elastic/go-elasticsearch/v9/typedapi/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
)

func (r *mqlElasticsearchCluster) certificates() ([]any, error) {
	certs, err := esConnection(r.MqlRuntime).SSLCertificates()
	if err != nil {
		return refusedList(err, "monitor")
	}

	list := make([]any, 0, len(certs))
	for _, c := range certs {
		args := certificateArgs(c)
		args["__id"] = llx.StringData(certificateID(r.__id, c))
		res, err := CreateResource(r.MqlRuntime, "elasticsearch.certificate", args)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// certificateID identifies a certificate by its file, keystore alias, and
// serial number. A PEM bundle holds several certificates under one path, a
// keystore alias holds a whole chain, and one CA certificate appears in
// several files, so none of the three is unique alone.
func certificateID(clusterID string, c types.CertificateInformation) string {
	return clusterID + "/certificate/" + c.Path + "/" + optionalString(c.Alias) + "/" + c.SerialNumber
}

// certificateArgs maps one entry of GET /_ssl/certificates to the fields of
// elasticsearch.certificate. Alias, issuer, and expiry are null when the
// cluster does not report them.
func certificateArgs(c types.CertificateInformation) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"path":          llx.StringData(c.Path),
		"format":        llx.StringData(c.Format),
		"subjectDn":     llx.StringData(c.SubjectDn),
		"serialNumber":  llx.StringData(c.SerialNumber),
		"hasPrivateKey": llx.BoolData(c.HasPrivateKey),
		"alias":         llx.NilData,
		"issuerDn":      llx.NilData,
		"expiresAt":     llx.NilData,
	}
	if s := optionalString(c.Alias); s != "" {
		args["alias"] = llx.StringData(s)
	}
	if s := optionalString(c.Issuer); s != "" {
		args["issuerDn"] = llx.StringData(s)
	}
	if t, ok := parseCertificateExpiry(c.Expiry); ok {
		args["expiresAt"] = llx.TimeData(t)
	} else if c.Expiry != nil {
		log.Warn().Str("path", c.Path).Interface("expiry", c.Expiry).Msg("elasticsearch> could not parse certificate expiry")
	}
	return args
}

// optionalString reads a nullable string of the typed API. The SDK decodes a
// JSON null into a pointer to the text "null", so that reads as absent too.
func optionalString(s *string) string {
	if s == nil || *s == "null" {
		return ""
	}
	return *s
}

// parseCertificateExpiry reads the ISO 8601 expiry the API returns, for
// example "2029-12-10T09:12:43.000Z".
func parseCertificateExpiry(v types.DateTime) (time.Time, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
