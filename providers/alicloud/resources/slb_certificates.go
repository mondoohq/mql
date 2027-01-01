// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	slbclient "github.com/alibabacloud-go/slb-20140515/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// mqlAlicloudSlbServerCertificateInternal keeps the Certificate Management
// Service id the certificate was taken from, for casCertificate.
type mqlAlicloudSlbServerCertificateInternal struct {
	cacheCasCertificateID string
}

func (r *mqlAlicloudSlbServerCertificate) id() (string, error) {
	return r.RegionId.Data + "/" + r.ServerCertificateId.Data, nil
}

func (r *mqlAlicloudSlbCaCertificate) id() (string, error) {
	return r.RegionId.Data + "/" + r.CaCertificateId.Data, nil
}

// slbCertificateTime reads a CLB certificate timestamp, preferring the epoch
// value and falling back to the RFC 3339 string.
func slbCertificateTime(epoch *int64, text *string) *time.Time {
	if t := epochAuto(epoch); t != nil {
		return t
	}
	return slbParseTime(text)
}

// slbTagMap flattens CLB certificate tags into a string map, skipping entries
// without a key.
func slbTagMap(keys, values []*string) map[string]any {
	res := map[string]any{}
	for i, k := range keys {
		if k == nil || *k == "" {
			continue
		}
		v := ""
		if i < len(values) && values[i] != nil {
			v = *values[i]
		}
		res[*k] = v
	}
	return res
}

// slbServerCertificateArgs builds the alicloud.slb.serverCertificate arguments
// for one record of DescribeServerCertificates.
func slbServerCertificateArgs(region string, c *slbclient.DescribeServerCertificatesResponseBodyServerCertificatesServerCertificate) map[string]*llx.RawData {
	sans := []any{}
	if c.SubjectAlternativeNames != nil {
		sans = strPtrsToAny(c.SubjectAlternativeNames.SubjectAlternativeName)
	}
	var keys, values []*string
	if c.Tags != nil {
		for _, t := range c.Tags.Tag {
			if t != nil {
				keys = append(keys, t.TagKey)
				values = append(values, t.TagValue)
			}
		}
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringData(region + "/" + tea.StringValue(c.ServerCertificateId)),
		"regionId":                  llx.StringData(region),
		"serverCertificateId":       llx.StringDataPtr(c.ServerCertificateId),
		"serverCertificateName":     llx.StringDataPtr(c.ServerCertificateName),
		"commonName":                llx.StringDataPtr(c.CommonName),
		"subjectAlternativeNames":   llx.ArrayData(sans, types.String),
		"fingerprint":               llx.StringDataPtr(c.Fingerprint),
		"createTime":                llx.TimeDataPtr(slbCertificateTime(c.CreateTimeStamp, c.CreateTime)),
		"expireTime":                llx.TimeDataPtr(slbCertificateTime(c.ExpireTimeStamp, c.ExpireTime)),
		"fromCertificateManagement": llx.BoolData(tea.Int32Value(c.IsAliCloudCertificate) == 1),
		"resourceGroupId":           llx.StringDataPtr(c.ResourceGroupId),
		"tags":                      llx.MapData(slbTagMap(keys, values), types.String),
	}
}

// slbCaCertificateArgs builds the alicloud.slb.caCertificate arguments for one
// record of DescribeCACertificates.
func slbCaCertificateArgs(region string, c *slbclient.DescribeCACertificatesResponseBodyCACertificatesCACertificate) map[string]*llx.RawData {
	var keys, values []*string
	if c.Tags != nil {
		for _, t := range c.Tags.Tag {
			if t != nil {
				keys = append(keys, t.TagKey)
				values = append(values, t.TagValue)
			}
		}
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(region + "/" + tea.StringValue(c.CACertificateId)),
		"regionId":          llx.StringData(region),
		"caCertificateId":   llx.StringDataPtr(c.CACertificateId),
		"caCertificateName": llx.StringDataPtr(c.CACertificateName),
		"commonName":        llx.StringDataPtr(c.CommonName),
		"fingerprint":       llx.StringDataPtr(c.Fingerprint),
		"createTime":        llx.TimeDataPtr(slbCertificateTime(c.CreateTimeStamp, c.CreateTime)),
		"expireTime":        llx.TimeDataPtr(slbCertificateTime(c.ExpireTimeStamp, c.ExpireTime)),
		"resourceGroupId":   llx.StringDataPtr(c.ResourceGroupId),
		"tags":              llx.MapData(slbTagMap(keys, values), types.String),
	}
}

// serverCertificates lists the CLB server certificates of every scanned
// region. The API returns a region's certificates in one response. A region
// that is not activated, or that the credentials may not read, is skipped.
func (r *mqlAlicloudSlb) serverCertificates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("CLB server certificate", "slb:DescribeServerCertificates")
	for _, region := range regions {
		client, err := conn.SlbClient(region)
		if err != nil {
			return nil, err
		}
		resp, err := client.DescribeServerCertificates(&slbclient.DescribeServerCertificatesRequest{
			RegionId: new(region),
		})
		if err != nil {
			if err := sweep.failed(region, err); err != nil {
				return nil, err
			}
			continue
		}
		sweep.answered(region)
		if resp == nil || resp.Body == nil || resp.Body.ServerCertificates == nil {
			continue
		}
		for _, c := range resp.Body.ServerCertificates.ServerCertificate {
			if c == nil || tea.StringValue(c.ServerCertificateId) == "" {
				continue
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.slb.serverCertificate", slbServerCertificateArgs(region, c))
			if err != nil {
				return nil, err
			}
			resource.(*mqlAlicloudSlbServerCertificate).cacheCasCertificateID = tea.StringValue(c.AliCloudCertificateId)
			res = append(res, resource)
		}
	}
	return sweep.result(res, &r.ServerCertificates)
}

// caCertificates lists the CLB CA certificates of every scanned region, with
// the same region handling as serverCertificates.
func (r *mqlAlicloudSlb) caCertificates() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}

	res := []any{}
	sweep := newRegionSweep("CLB CA certificate", "slb:DescribeCACertificates")
	for _, region := range regions {
		client, err := conn.SlbClient(region)
		if err != nil {
			return nil, err
		}
		resp, err := client.DescribeCACertificates(&slbclient.DescribeCACertificatesRequest{
			RegionId: new(region),
		})
		if err != nil {
			if err := sweep.failed(region, err); err != nil {
				return nil, err
			}
			continue
		}
		sweep.answered(region)
		if resp == nil || resp.Body == nil || resp.Body.CACertificates == nil {
			continue
		}
		for _, c := range resp.Body.CACertificates.CACertificate {
			if c == nil || tea.StringValue(c.CACertificateId) == "" {
				continue
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.slb.caCertificate", slbCaCertificateArgs(region, c))
			if err != nil {
				return nil, err
			}
			res = append(res, resource)
		}
	}
	return sweep.result(res, &r.CaCertificates)
}

func (r *mqlAlicloudSlbServerCertificate) casCertificate() (*mqlAlicloudCasCertificate, error) {
	if !r.FromCertificateManagement.Data || r.cacheCasCertificateID == "" {
		r.CasCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cert, err := resolveCasCertificate(r.MqlRuntime, r.cacheCasCertificateID)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		r.CasCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

func (r *mqlAlicloudSlbServerCertificate) resourceGroup() (*mqlAlicloudResourceManagerResourceGroup, error) {
	return resolveResourceGroup(r.MqlRuntime, r.ResourceGroupId.Data, &r.ResourceGroup)
}

func (r *mqlAlicloudSlbCaCertificate) resourceGroup() (*mqlAlicloudResourceManagerResourceGroup, error) {
	return resolveResourceGroup(r.MqlRuntime, r.ResourceGroupId.Data, &r.ResourceGroup)
}

// matchesSlbCertificate reports whether a certificate listed in certRegion
// with certID is the one a listener in listenerRegion names. A listener whose
// region is unknown matches on the id alone.
func matchesSlbCertificate(certRegion, certID, listenerRegion, wanted string) bool {
	if wanted == "" || certID != wanted {
		return false
	}
	return listenerRegion == "" || certRegion == listenerRegion
}

func (r *mqlAlicloudSlbListener) listenerRegion() string {
	if r.parentLoadBalancer != nil {
		return r.parentLoadBalancer.region
	}
	return ""
}

// serverCertificate resolves the listener's server certificate in
// alicloud.slb.serverCertificates, which is fetched once for the scan.
func (r *mqlAlicloudSlbListener) serverCertificate() (*mqlAlicloudSlbServerCertificate, error) {
	wanted := r.ServerCertificateId.Data
	if wanted == "" {
		r.ServerCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	slb, err := CreateResource(r.MqlRuntime, "alicloud.slb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	certs := slb.(*mqlAlicloudSlb).GetServerCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	region := r.listenerRegion()
	for _, entry := range certs.Data {
		c, ok := entry.(*mqlAlicloudSlbServerCertificate)
		if ok && matchesSlbCertificate(c.RegionId.Data, c.ServerCertificateId.Data, region, wanted) {
			return c, nil
		}
	}
	r.ServerCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// caCertificate resolves the listener's client CA certificate in
// alicloud.slb.caCertificates, which is fetched once for the scan.
func (r *mqlAlicloudSlbListener) caCertificate() (*mqlAlicloudSlbCaCertificate, error) {
	wanted := r.CaCertificateId.Data
	if wanted == "" {
		r.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	slb, err := CreateResource(r.MqlRuntime, "alicloud.slb", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	certs := slb.(*mqlAlicloudSlb).GetCaCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	region := r.listenerRegion()
	for _, entry := range certs.Data {
		c, ok := entry.(*mqlAlicloudSlbCaCertificate)
		if ok && matchesSlbCertificate(c.RegionId.Data, c.CaCertificateId.Data, region, wanted) {
			return c, nil
		}
	}
	r.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
