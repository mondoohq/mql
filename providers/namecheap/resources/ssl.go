// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// sslEntry is one <SSL> of namecheap.ssl.getList.
type sslEntry struct {
	CertificateID        string `xml:"CertificateID,attr"`
	HostName             string `xml:"HostName,attr"`
	SSLType              string `xml:"SSLType,attr"`
	PurchaseDate         string `xml:"PurchaseDate,attr"`
	ExpireDate           string `xml:"ExpireDate,attr"`
	ActivationExpireDate string `xml:"ActivationExpireDate,attr"`
	Status               string `xml:"Status,attr"`
}

type sslListResponse struct {
	Certificates []sslEntry `xml:"SSLListResult>SSL"`
	Paging       paging     `xml:"Paging"`
}

// listSSLCertificates walks namecheap.ssl.getList over all pages.
func listSSLCertificates(ctx context.Context, conn *connection.NamecheapConnection) ([]sslEntry, error) {
	return walkPages("SSL certificate", func(page int) ([]sslEntry, paging, error) {
		res, err := connection.Call[sslListResponse](ctx, conn, "namecheap.ssl.getList", url.Values{
			"ListType": {"ALL"},
			"Page":     {strconv.Itoa(page)},
			"PageSize": {strconv.Itoa(pageSize)},
		})
		if err != nil {
			return nil, paging{}, err
		}
		return res.Certificates, res.Paging, nil
	})
}

// sslResourceID identifies a certificate. Namecheap gives every certificate
// an id; one without falls back to its host name and purchase date.
func sslResourceID(c sslEntry) string {
	if id := strings.TrimSpace(c.CertificateID); id != "" {
		return "namecheap.sslCertificate/" + id
	}
	return "namecheap.sslCertificate/" + c.HostName + "/" + c.SSLType + "/" + c.PurchaseDate
}

func (r *mqlNamecheap) sslCertificates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.NamecheapConnection)
	list, err := listSSLCertificates(context.Background(), conn)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, c := range list {
		obj, err := CreateResource(r.MqlRuntime, "namecheap.sslCertificate", map[string]*llx.RawData{
			"__id":                llx.StringData(sslResourceID(c)),
			"id":                  intData(c.CertificateID),
			"hostName":            llx.StringData(c.HostName),
			"type":                llx.StringData(c.SSLType),
			"status":              llx.StringData(c.Status),
			"purchasedAt":         llx.TimeDataPtr(parseDate(c.PurchaseDate)),
			"expiresAt":           llx.TimeDataPtr(parseDate(c.ExpireDate)),
			"activationExpiresAt": llx.TimeDataPtr(parseDate(c.ActivationExpireDate)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
