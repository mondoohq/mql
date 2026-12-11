// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	casclient "github.com/alibabacloud-go/cas-20200407/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// casPageSize is the page size used for ListUserCertificateOrder.
const casPageSize = 100

func (r *mqlAlicloudCas) id() (string, error) {
	return "alicloud.cas", nil
}

// certificates lists the account's SSL certificates. Certificates are held in
// the center that owns the account, which is not knowable in advance, so both
// centers are read and a certificate reported by both is kept once. The
// listing fails only when neither center can be read.
func (r *mqlAlicloudCas) certificates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)

	res := []any{}
	seen := map[int64]bool{}
	var lastErr error
	answered := false
	for _, center := range alicloudCenterRegions {
		certs, err := casCertificatesIn(conn, center)
		if err != nil {
			lastErr = err
			logSkippedRegion(err, "Certificate Management Service", center)
			continue
		}
		answered = true
		for _, c := range certs {
			id := tea.Int64Value(c.CertificateId)
			if c.CertificateId == nil || seen[id] {
				continue
			}
			seen[id] = true
			cert, err := newCasCertificate(r.MqlRuntime, c)
			if err != nil {
				return nil, err
			}
			if mqlCert, ok := cert.(*mqlAlicloudCasCertificate); ok {
				mqlCert.center = center
			}
			res = append(res, cert)
		}
	}
	if !answered && lastErr != nil {
		return nil, classifyAlicloudError(lastErr, "yundun-cert:ListUserCertificateOrder")
	}
	return res, nil
}

// casCertificatesIn walks every page of one center's certificate list. The
// CERT order type returns issued and uploaded certificates, not purchase
// orders.
func casCertificatesIn(conn *connection.AlicloudConnection, center string) ([]*casclient.ListUserCertificateOrderResponseBodyCertificateOrderList, error) {
	client, err := conn.CasClient(center)
	if err != nil {
		return nil, err
	}
	res := []*casclient.ListUserCertificateOrderResponseBodyCertificateOrderList{}
	page := int64(1)
	for {
		resp, err := client.ListUserCertificateOrder(&casclient.ListUserCertificateOrderRequest{
			OrderType:   new("CERT"),
			CurrentPage: new(page),
			ShowSize:    tea.Int64(casPageSize),
		})
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.Body == nil {
			break
		}
		items := resp.Body.CertificateOrderList
		res = append(res, items...)
		if casPageDone(len(items), page, casPageSize, resp.Body.TotalCount) {
			break
		}
		page++
	}
	return res, nil
}

// casPageDone reports whether a certificate listing is complete: the page came
// back short or empty, or every certificate the total announces has been read.
func casPageDone(itemCount int, page int64, pageSize int64, total *int64) bool {
	if itemCount == 0 || int64(itemCount) < pageSize {
		return true
	}
	if total != nil && page*pageSize >= *total {
		return true
	}
	return false
}

func newCasCertificate(runtime *plugin.Runtime, c *casclient.ListUserCertificateOrderResponseBodyCertificateOrderList) (plugin.Resource, error) {
	return CreateResource(runtime, "alicloud.cas.certificate", map[string]*llx.RawData{
		"__id":                    llx.StringData("alicloud.cas.certificate/" + strconv.FormatInt(tea.Int64Value(c.CertificateId), 10)),
		"certificateId":           llx.IntDataPtr(c.CertificateId),
		"name":                    llx.StringDataPtr(c.Name),
		"commonName":              llx.StringDataPtr(c.CommonName),
		"subjectAlternativeNames": llx.ArrayData(stringsToAny(splitCommaList(c.Sans)), types.String),
		"issuer":                  llx.StringDataPtr(c.Issuer),
		"algorithm":               llx.StringDataPtr(c.Algorithm),
		"fingerprint":             llx.StringDataPtr(c.Fingerprint),
		"serialNumber":            llx.StringDataPtr(c.SerialNo),
		"notBefore":               llx.TimeDataPtr(casCertificateTime(c.StartDate, c.CertStartTime)),
		"notAfter":                llx.TimeDataPtr(casCertificateTime(c.EndDate, c.CertEndTime)),
		"expired":                 llx.BoolDataPtr(c.Expired),
		"status":                  llx.StringDataPtr(c.Status),
		"uploaded":                llx.BoolDataPtr(c.Upload),
		"resourceGroupId":         llx.StringDataPtr(c.ResourceGroupId),
	})
}

// casCertificateTime reads a certificate validity bound. The CERT listing
// reports it as a YYYY-MM-DD date, while some responses carry only the epoch
// value, so the epoch is the fallback.
func casCertificateTime(date *string, epoch *int64) *time.Time {
	if t := parseAlicloudTime(date); t != nil {
		return t
	}
	return epochAuto(epoch)
}

func (r *mqlAlicloudCasCertificate) resourceGroup() (*mqlAlicloudResourceManagerResourceGroup, error) {
	return resolveResourceGroup(r.MqlRuntime, r.ResourceGroupId.Data, &r.ResourceGroup)
}

// mqlAlicloudCasCertificateInternal keeps the center the certificate was
// listed from and the certificate content read from it.
type mqlAlicloudCasCertificateInternal struct {
	center string

	contentLock    sync.Mutex
	contentFetched bool
	content        casCertificateContent
	contentErr     error
}

// casCertificateContent is the part of GetUserCertificateDetail the resource
// keeps: the certificate text, whether a private key is stored, and the owning
// account. The private keys in the response are never kept.
type casCertificateContent struct {
	cert          string
	hasPrivateKey bool
	ownerUserID   *int64
}

// casContentFromDetail extracts the certificate text from a
// GetUserCertificateDetail response. A ShangMi certificate carries its
// signing certificate in SignCert and leaves Cert empty.
func casContentFromDetail(body *casclient.GetUserCertificateDetailResponseBody) casCertificateContent {
	if body == nil {
		return casCertificateContent{}
	}
	cert := strings.TrimSpace(tea.StringValue(body.Cert))
	if cert == "" {
		cert = strings.TrimSpace(tea.StringValue(body.SignCert))
	}
	return casCertificateContent{
		cert: cert,
		hasPrivateKey: strings.TrimSpace(tea.StringValue(body.Key)) != "" ||
			strings.TrimSpace(tea.StringValue(body.SignPrivateKey)) != "" ||
			strings.TrimSpace(tea.StringValue(body.EncryptPrivateKey)) != "",
		ownerUserID: body.OwnerUserId,
	}
}

// fetchContent reads the certificate content once. The API returns the
// certificate only together with its private keys (CertFilter false), so the
// response is reduced to the certificate text and a has-key flag right away.
func (r *mqlAlicloudCasCertificate) fetchContent() (casCertificateContent, error) {
	r.contentLock.Lock()
	defer r.contentLock.Unlock()
	if r.contentFetched {
		return r.content, r.contentErr
	}
	r.contentFetched = true

	center := r.center
	if center == "" {
		center = alicloudCenterRegions[0]
	}
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.CasClient(center)
	if err != nil {
		r.contentErr = err
		return r.content, err
	}
	resp, err := client.GetUserCertificateDetail(&casclient.GetUserCertificateDetailRequest{
		CertId:     new(r.CertificateId.Data),
		CertFilter: tea.Bool(false),
	})
	if err != nil {
		r.contentErr = classifyAlicloudError(err, "yundun-cert:GetUserCertificateDetail")
		return r.content, r.contentErr
	}
	if resp != nil {
		r.content = casContentFromDetail(resp.Body)
	}
	return r.content, nil
}

func (r *mqlAlicloudCasCertificate) certificate() (plugin.Resource, error) {
	content, err := r.fetchContent()
	if err != nil {
		return nil, err
	}
	leaf, _, err := leafAndChain(r.MqlRuntime, content.cert)
	if err != nil {
		return nil, fmt.Errorf("certificate %d: %w", r.CertificateId.Data, err)
	}
	if leaf == nil {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return leaf, nil
}

func (r *mqlAlicloudCasCertificate) certificateChain() ([]any, error) {
	content, err := r.fetchContent()
	if err != nil {
		return nil, err
	}
	_, chain, err := leafAndChain(r.MqlRuntime, content.cert)
	if err != nil {
		return nil, fmt.Errorf("certificate %d: %w", r.CertificateId.Data, err)
	}
	return chain, nil
}

func (r *mqlAlicloudCasCertificate) hasPrivateKey() (bool, error) {
	content, err := r.fetchContent()
	if err != nil {
		return false, err
	}
	return content.hasPrivateKey, nil
}

// ownerUserId reads the owning account from the certificate detail. The
// listing (ListUserCertificateOrder) does not carry it.
func (r *mqlAlicloudCasCertificate) ownerUserId() (int64, error) {
	content, err := r.fetchContent()
	if err != nil {
		return 0, err
	}
	if content.ownerUserID == nil {
		r.OwnerUserId.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *content.ownerUserID, nil
}
