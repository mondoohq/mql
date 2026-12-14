// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/proxmox/connection"
	"go.mondoo.com/mql/types"
)

// daysBetween returns the number of full 24-hour periods from `from` to
// `to`, truncated toward zero. A 5-hour gap reports 0, a 25-hour gap
// reports 1, and an already-expired certificate reports a negative
// number so audits can write `daysUntilExpiry < 30` (warn) and
// `daysUntilExpiry < 0` (already expired) against the same field.
func daysBetween(from, to time.Time) int64 {
	return int64(to.Sub(from) / (24 * time.Hour))
}

// unixTimePtr converts an optional UNIX epoch to an optional UTC time.
func unixTimePtr(v *int64) *time.Time {
	if v == nil {
		return nil
	}
	t := time.Unix(*v, 0).UTC()
	return &t
}

// certificateArgs builds the proxmox.certificate fields for one entry of
// /nodes/{node}/certificates/info. Values PVE left out stay null.
func certificateArgs(node string, c connection.CertInfo) map[string]*llx.RawData {
	san := make([]any, 0, len(c.San))
	for _, s := range c.San {
		san = append(san, s)
	}
	return map[string]*llx.RawData{
		"__id":          llx.StringData("proxmox.certificate/" + node + "/" + c.Fingerprint),
		"filename":      llx.StringData(c.Filename),
		"fingerprint":   llx.StringData(c.Fingerprint),
		"issuer":        llx.StringData(c.Issuer),
		"notAfter":      llx.TimeDataPtr(unixTimePtr(c.NotAfter)),
		"notBefore":     llx.TimeDataPtr(unixTimePtr(c.NotBefore)),
		"publicKeyBits": llx.IntDataPtr(c.PublicKeyBits),
		"publicKeyType": llx.StringDataPtr(c.PublicKeyType),
		"san":           llx.ArrayData(san, types.String),
		"subject":       llx.StringData(c.Subject),
		"pem":           llx.StringData(c.Pem),
	}
}

func (r *mqlProxmoxCertificate) daysUntilExpiry() (int64, error) {
	if r.NotAfter.Data == nil {
		r.DaysUntilExpiry.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return daysBetween(time.Now(), *r.NotAfter.Data), nil
}

// x509Certificate parses the pem field into the network provider's
// certificate resource. PVE fills pem with the one certificate it read from
// the file, so the first parsed certificate is the answer. An empty value is
// null. A value with no certificate that parses fails with the network
// provider's parse error, so a damaged certificate does not read as none.
func (r *mqlProxmoxCertificate) x509Certificate() (plugin.Resource, error) {
	if strings.TrimSpace(r.Pem.Data) == "" {
		r.X509Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := r.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(r.Pem.Data),
	})
	if err != nil {
		return nil, err
	}
	list, err := r.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	if len(items) == 0 {
		r.X509Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
