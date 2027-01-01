// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	ssl "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/ssl/v20191205"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

// fetchSslCertificates lists the certificates of the account. Only the list
// API is called: the detail API returns the private key, which is never read.
// sslPageSize is the documented maximum Limit of DescribeCertificates.
const sslPageSize = 1000

func fetchSslCertificates(c *ssl.Client) ([]*ssl.Certificates, error) {
	return pageAll(sslPageSize, func(cert *ssl.Certificates) string { return strVal(cert.CertificateId) },
		func(page, size uint64) ([]*ssl.Certificates, uint64, error) {
			req := ssl.NewDescribeCertificatesRequest()
			req.Offset, req.Limit = common.Uint64Ptr(offsetPage(page, size)), common.Uint64Ptr(size)
			resp, err := c.DescribeCertificates(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.Certificates), u64(resp.Response.TotalCount), nil
		})
}

func (r *mqlTencentcloudSsl) id() (string, error) {
	return "tencentcloud.ssl", nil
}

type mqlTencentcloudSslInternal struct {
	certIdx idIndex[*mqlTencentcloudSslCertificate]
}

func (r *mqlTencentcloudSsl) certificates() ([]any, error) {
	client, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).SSL()
	if err != nil {
		return nil, err
	}
	certs, err := fetchSslCertificates(client)
	if err != nil {
		return nil, classifyError(err, "ssl:DescribeCertificates")
	}
	res := make([]any, 0, len(certs))
	for _, c := range certs {
		cert, err := CreateResource(r.MqlRuntime, "tencentcloud.ssl.certificate", sslCertificateArgs(c))
		if err != nil {
			return nil, err
		}
		res = append(res, cert)
	}
	return res, nil
}

// sslStatusNames names the documented certificate status codes.
var sslStatusNames = map[uint64]string{
	0:  "pending-review",
	1:  "issued",
	2:  "review-failed",
	3:  "expired",
	4:  "adding-dns-record",
	5:  "pending-documents",
	6:  "cancelling",
	7:  "cancelled",
	8:  "pending-confirmation-letter",
	9:  "revoking",
	10: "revoked",
	11: "reissuing",
	12: "pending-revocation-letter",
	13: "pending-free-documents",
	14: "refunded",
	15: "migrating",
}

// sslStatus names a status code; an undocumented code is reported as its number.
func sslStatus(v *uint64) string {
	if v == nil {
		return ""
	}
	if name, ok := sslStatusNames[*v]; ok {
		return name
	}
	return strconv.FormatUint(*v, 10)
}

// autoRenewData reads the AutoRenewFlag (1 on, 0 off); an absent flag is null.
func autoRenewData(flag *int64) *llx.RawData {
	if flag == nil {
		return llx.NilData
	}
	return llx.BoolData(*flag == 1)
}

func sslCertificateArgs(c *ssl.Certificates) map[string]*llx.RawData {
	var projectID int64
	if p, err := strconv.ParseInt(strVal(c.ProjectId), 10, 64); err == nil {
		projectID = p
	}
	sans := strSlice(c.SubjectAltName)
	if len(sans) == 0 {
		sans = strSlice(c.CertSANs)
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData("tencentcloud.ssl.certificate/" + strVal(c.CertificateId)),
		"certificateId":    llx.StringDataPtr(c.CertificateId),
		"alias":            llx.StringDataPtr(c.Alias),
		"type":             llx.StringDataPtr(c.CertificateType),
		"domain":           llx.StringDataPtr(c.Domain),
		"subjectAltNames":  llx.ArrayData(sans, types.String),
		"status":           llx.StringData(sslStatus(c.Status)),
		"source":           llx.StringDataPtr(c.From),
		"notBefore":        llx.TimeDataPtr(parseTencentTime(c.CertBeginTime)),
		"notAfter":         llx.TimeDataPtr(parseTencentTime(c.CertEndTime)),
		"expiring":         llx.BoolDataPtr(c.IsExpiring),
		"wildcard":         llx.BoolDataPtr(c.IsWildcard),
		"encryptAlgorithm": llx.StringDataPtr(c.EncryptAlgorithm),
		"autoRenewEnabled": autoRenewData(c.AutoRenewFlag),
		"projectId":        llx.IntData(projectID),
		"createdAt":        llx.TimeDataPtr(parseTencentTime(c.InsertTime)),
		"tags":             llx.MapData(tagMap(c.Tags, func(t *ssl.Tags) (*string, *string) { return t.TagKey, t.TagValue }), types.String),
	}
}

// sslCertificateByID resolves a certificate ID through the cached list.
func sslCertificateByID(runtime *plugin.Runtime, id string) (*mqlTencentcloudSslCertificate, error) {
	if id == "" {
		return nil, nil
	}
	res, err := CreateResource(runtime, "tencentcloud.ssl", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := res.(*mqlTencentcloudSsl)
	idx, err := root.certIdx.get(root.GetCertificates(), func(c *mqlTencentcloudSslCertificate) string { return c.CertificateId.Data })
	if err != nil {
		return nil, err
	}
	return idx[id], nil
}

// sslCertificatesByID looks certificates up in the cached list, in the order
// of the IDs. An ID that is not in the list is left out.
func sslCertificatesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res := []any{}
	for _, id := range ids {
		c, err := sslCertificateByID(runtime, id)
		if err != nil {
			return nil, err
		}
		if c != nil {
			res = append(res, c)
		}
	}
	return res, nil
}

// initTencentcloudSslCertificate resolves a certificate by certificateId
// through the cached certificate list.
func initTencentcloudSslCertificate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.ssl.certificate", args,
		rootList(runtime, "tencentcloud.ssl", (*mqlTencentcloudSsl).GetCertificates),
		selector[*mqlTencentcloudSslCertificate]{"certificateId", func(c *mqlTencentcloudSslCertificate) any { return c.CertificateId.Data }},
	)
}
