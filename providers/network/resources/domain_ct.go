// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/ctlog"
	"go.mondoo.com/mql/types"
)

// ctTimeout bounds one CT log search or download, retries included.
const ctTimeout = 3 * time.Minute

// ctSource returns the CT log search service. Tests replace it.
var ctSource = ctlog.DefaultSource

type mqlDomainNameCtCertificateInternal struct {
	source ctlog.Source
}

func (d *mqlDomainName) ctCertificates() ([]any, error) {
	host := d.Fqdn.Data
	if host == "" || net.ParseIP(host) != nil {
		d.CtCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	domain, err := ctlog.NormalizeDomain(host)
	if err != nil {
		return nil, err
	}

	src := ctSource()
	ctx, cancel := context.WithTimeout(context.Background(), ctTimeout)
	defer cancel()
	entries, err := src.Search(ctx, domain)
	if err != nil {
		return nil, classifyCTError(src.Name(), domain, err)
	}

	out := make([]any, 0, len(entries))
	for _, e := range entries {
		res, err := CreateResource(d.MqlRuntime, "domainName.ctCertificate", map[string]*llx.RawData{
			"__id":           llx.StringData("domainName.ctCertificate/" + src.Name() + "/" + strconv.FormatInt(e.ID, 10)),
			"id":             llx.IntData(e.ID),
			"issuerCaId":     llx.IntDataPtr(e.IssuerCAID),
			"issuerName":     llx.StringData(e.IssuerName),
			"commonName":     llx.StringData(e.CommonName),
			"nameValue":      llx.ArrayData(llx.TArr2Raw(e.NameValue), types.String),
			"serialNumber":   llx.StringData(e.SerialNumber),
			"notBefore":      llx.TimeDataPtr(e.NotBefore),
			"notAfter":       llx.TimeDataPtr(e.NotAfter),
			"entryTimestamp": llx.TimeDataPtr(e.EntryTimestamp),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDomainNameCtCertificate).source = src
		out = append(out, res)
	}
	return out, nil
}

func (c *mqlDomainNameCtCertificate) certificate() (*mqlCertificate, error) {
	src := c.source
	if src == nil {
		src = ctSource()
	}
	ctx, cancel := context.WithTimeout(context.Background(), ctTimeout)
	defer cancel()
	body, err := src.CertificatePEM(ctx, c.Id.Data)
	if err != nil {
		return nil, classifyCTError(src.Name(), "certificate "+strconv.FormatInt(c.Id.Data, 10), err)
	}

	block, _ := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, llx.MalformedData(errors.New(src.Name() + " returned no PEM certificate for id " + strconv.FormatInt(c.Id.Data, 10)))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	certs, err := CertificatesToMqlCertificates(c.MqlRuntime, []*x509.Certificate{cert})
	if err != nil {
		return nil, err
	}
	return certs[0].(*mqlCertificate), nil
}

// classifyCTError maps a search failure to an error kind (ADR 046). An
// outage is Unavailable so a check over the list fails instead of passing on
// an empty one.
func classifyCTError(source, subject string, err error) error {
	var httpErr *ctlog.HTTPError
	if errors.As(err, &httpErr) {
		var opts []llx.ErrorOption
		if httpErr.RetryAfter > 0 {
			opts = append(opts, llx.WithRetryAfter(httpErr.RetryAfter))
		}
		wrapped := errors.New(source + " could not answer for " + subject + ": " + err.Error())
		switch {
		case httpErr.StatusCode == http.StatusTooManyRequests:
			return llx.TooManyRequests(wrapped, opts...)
		case httpErr.StatusCode == http.StatusForbidden:
			return llx.Forbidden(wrapped)
		case httpErr.StatusCode == http.StatusNotFound || httpErr.StatusCode >= 500:
			// crt.sh answers an empty search with 200 and []; a 404 comes
			// from its backend failing
			return llx.Unavailable(wrapped, opts...)
		}
		return err
	}
	var malformed *ctlog.MalformedError
	if errors.As(err, &malformed) {
		return llx.MalformedData(err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return llx.Unavailable(err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return llx.Unavailable(err)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return llx.Unavailable(err)
	}
	return err
}
