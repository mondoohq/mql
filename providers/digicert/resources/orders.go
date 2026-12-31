// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digicert/connection"
	"go.mondoo.com/mql/types"
)

// idRef decodes a reference to another record by its id. CertCentral writes
// an absent organization as an empty array instead of leaving the key out or
// writing null, so anything that is not an object is no reference.
type idRef struct {
	ID int64
}

func (r *idRef) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	var obj struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	r.ID = obj.ID
	return nil
}

// looseInt decodes a number that CertCentral writes as a JSON number in one
// place and as a string in another ("purchased_dns_names": "1"). A value that
// is neither is zero.
type looseInt int64

func (n *looseInt) UnmarshalJSON(b []byte) error {
	s := string(bytes.Trim(bytes.TrimSpace(b), `"`))
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		*n = looseInt(v)
	}
	return nil
}

// looseBool decodes a flag that CertCentral writes as true/false, as 0/1 or
// as "0"/"1". Anything else is false.
type looseBool bool

func (f *looseBool) UnmarshalJSON(b []byte) error {
	switch string(bytes.Trim(bytes.TrimSpace(b), `"`)) {
	case "true", "1":
		*f = true
	}
	return nil
}

// orderRecord is one entry of the order list.
type orderRecord struct {
	ID          int64 `json:"id"`
	Certificate struct {
		ID            int64     `json:"id"`
		CommonName    string    `json:"common_name"`
		DNSNames      []string  `json:"dns_names"`
		ValidTill     timestamp `json:"valid_till"`
		SignatureHash string    `json:"signature_hash"`
	} `json:"certificate"`
	Status        string    `json:"status"`
	IsRenewed     bool      `json:"is_renewed"`
	DateCreated   timestamp `json:"date_created"`
	Organization  idRef     `json:"organization"`
	ValidityYears looseInt  `json:"validity_years"`
	Product       struct {
		NameID string `json:"name_id"`
		Name   string `json:"name"`
		Type   string `json:"type"`
	} `json:"product"`
}

// hasCertificate reports whether the order names a certificate. An order
// that has not got as far as a certificate request has none.
func (o orderRecord) hasCertificate() bool {
	return o.Certificate.ID != 0 || o.Certificate.CommonName != ""
}

// orderDetail is the single order, which carries what the list leaves out.
type orderDetail struct {
	Certificate struct {
		Thumbprint        string    `json:"thumbprint"`
		SerialNumber      string    `json:"serial_number"`
		DateIssued        timestamp `json:"date_issued"`
		ValidFrom         timestamp `json:"valid_from"`
		OrganizationUnits []string  `json:"organization_units"`
		KeySize           looseInt  `json:"key_size"`
		CACert            struct {
			Name string `json:"name"`
		} `json:"ca_cert"`
	} `json:"certificate"`
	Product struct {
		ValidationType string `json:"validation_type"`
	} `json:"product"`
	User           idRef     `json:"user"`
	AutoRenew      looseBool `json:"auto_renew"`
	DCVMethod      string    `json:"dcv_method"`
	OrderValidTill timestamp `json:"order_valid_till"`
}

type mqlDigicertOrderInternal struct {
	cacheRecord orderRecord

	detailLock    sync.Mutex
	detailFetched bool
	detail        *orderDetail
	detailErr     error
}

func (r *mqlDigicert) orders() ([]any, error) {
	recs, err := connection.GetPaged[orderRecord](context.Background(), conn(r.MqlRuntime), "/order/certificate", nil, "orders")
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(r.MqlRuntime, "digicert.order", map[string]*llx.RawData{
			"id":            llx.IntData(rec.ID),
			"status":        llx.StringData(rec.Status),
			"productNameId": llx.StringData(rec.Product.NameID),
			"productName":   llx.StringData(rec.Product.Name),
			"productType":   llx.StringData(rec.Product.Type),
			"validityYears": llx.IntData(int64(rec.ValidityYears)),
			"renewed":       llx.BoolData(rec.IsRenewed),
			"createdAt":     llx.TimeDataPtr(rec.DateCreated.Time()),
		})
		if err != nil {
			return nil, err
		}
		order := res.(*mqlDigicertOrder)
		order.cacheRecord = rec
		out = append(out, order)
	}
	return out, nil
}

func (r *mqlDigicertOrder) id() (string, error) {
	return fmt.Sprintf("digicert.order/%d", r.Id.Data), nil
}

// fetchDetail reads the single order once and keeps the answer, or the
// error, for every field that needs it.
func (r *mqlDigicertOrder) fetchDetail() (*orderDetail, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, r.detailErr
	}
	var detail orderDetail
	path := "/order/certificate/" + strconv.FormatInt(r.Id.Data, 10)
	if err := conn(r.MqlRuntime).Get(context.Background(), path, nil, &detail); err != nil {
		r.detailErr = connection.Classify(err)
	} else {
		r.detail = &detail
	}
	r.detailFetched = true
	return r.detail, r.detailErr
}

func (r *mqlDigicertOrder) validationType() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Product.ValidationType == "" {
		// The order has no value yet: null, not an empty one.
		r.ValidationType.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.Product.ValidationType, nil
}

func (r *mqlDigicertOrder) autoRenewEnabled() (bool, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	return bool(d.AutoRenew), nil
}

func (r *mqlDigicertOrder) dcvMethod() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.DCVMethod == "" {
		// The order has no value yet: null, not an empty one.
		r.DcvMethod.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.DCVMethod, nil
}

func (r *mqlDigicertOrder) expiresAt() (*time.Time, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.OrderValidTill.Time(), nil
}

func (r *mqlDigicertOrder) organization() (*mqlDigicertOrganization, error) {
	org, err := organizationByID(r.MqlRuntime, r.cacheRecord.Organization.ID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		r.Organization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}

func (r *mqlDigicertOrder) createdBy() (*mqlDigicertUser, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	user, err := userByID(r.MqlRuntime, d.User.ID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

type mqlDigicertCertificateInternal struct {
	cacheOrder *mqlDigicertOrder
}

func (r *mqlDigicertOrder) certificate() (*mqlDigicertCertificate, error) {
	rec := r.cacheRecord
	if !rec.hasCertificate() {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "digicert.certificate", map[string]*llx.RawData{
		// The order is part of the key: an order without an issued
		// certificate has no certificate id to tell it from the next one.
		"__id":          llx.StringData(fmt.Sprintf("digicert.certificate/%d/%d", rec.ID, rec.Certificate.ID)),
		"id":            llx.IntData(rec.Certificate.ID),
		"commonName":    llx.StringData(rec.Certificate.CommonName),
		"dnsNames":      llx.ArrayData(strSliceToAny(rec.Certificate.DNSNames), types.String),
		"signatureHash": llx.StringData(rec.Certificate.SignatureHash),
		"notAfter":      llx.TimeDataPtr(rec.Certificate.ValidTill.Time()),
	})
	if err != nil {
		return nil, err
	}
	cert := res.(*mqlDigicertCertificate)
	cert.cacheOrder = r
	return cert, nil
}

func (r *mqlDigicert) certificates() ([]any, error) {
	orders := r.GetOrders()
	if orders.Error != nil {
		return nil, orders.Error
	}
	out := make([]any, 0, len(orders.Data))
	for _, o := range orders.Data {
		cert := o.(*mqlDigicertOrder).GetCertificate()
		if cert.Error != nil {
			return nil, cert.Error
		}
		if cert.Data != nil {
			out = append(out, cert.Data)
		}
	}
	return out, nil
}

func (r *mqlDigicertCertificate) order() (*mqlDigicertOrder, error) {
	return r.cacheOrder, nil
}

func (r *mqlDigicertCertificate) keySizeBits() (int64, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.Certificate.KeySize == 0 {
		// The order has no value yet: null, not an empty one.
		r.KeySizeBits.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return int64(d.Certificate.KeySize), nil
}

func (r *mqlDigicertCertificate) thumbprint() (string, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Certificate.Thumbprint == "" {
		// The order has no value yet: null, not an empty one.
		r.Thumbprint.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.Certificate.Thumbprint, nil
}

func (r *mqlDigicertCertificate) serialNumber() (string, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Certificate.SerialNumber == "" {
		// The order has no value yet: null, not an empty one.
		r.SerialNumber.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.Certificate.SerialNumber, nil
}

func (r *mqlDigicertCertificate) issuerName() (string, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Certificate.CACert.Name == "" {
		// The order has no value yet: null, not an empty one.
		r.IssuerName.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.Certificate.CACert.Name, nil
}

func (r *mqlDigicertCertificate) organizationUnits() ([]any, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return nil, err
	}
	return strSliceToAny(d.Certificate.OrganizationUnits), nil
}

func (r *mqlDigicertCertificate) issuedAt() (*time.Time, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.Certificate.DateIssued.Time(), nil
}

func (r *mqlDigicertCertificate) notBefore() (*time.Time, error) {
	d, err := r.cacheOrder.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.Certificate.ValidFrom.Time(), nil
}
