// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/keyprotect-go-client/ibmkeyprotectapiv2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// kmipPageSize is the page size for KMIP adapter and client certificate
// listings; the API accepts up to 200.
const kmipPageSize = 200

type mqlIbmKmsKmipAdapterInternal struct {
	cacheInstance *mqlIbmKmsInstance
	cacheRootKey  string
}

type mqlIbmKmsKmipClientCertificateInternal struct {
	cacheAdapter *mqlIbmKmsKmipAdapter
}

// kmipRootKeyID is the root key an adapter's profile data names, empty when
// it names none.
func kmipRootKeyID(a ibmkeyprotectapiv2.KMIPAdapter) string {
	switch p := a.ProfileData.(type) {
	case *ibmkeyprotectapiv2.KMIPProfileDataBody:
		return derefStr(p.CrkID)
	case *ibmkeyprotectapiv2.KMIPProfileDataBodyKMIPProfileDataNative:
		return derefStr(p.CrkID)
	}
	return ""
}

func kmipAdapterArgs(instanceCRN string, a ibmkeyprotectapiv2.KMIPAdapter) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("ibm.kms.kmipAdapter/" + instanceCRN + "/" + derefStr(a.ID)),
		"id":          strData(a.ID),
		"name":        strData(a.Name),
		"profile":     strData(a.Profile),
		"description": strData(a.Description),
		"createdAt":   dateTimeData(a.CreatedAt),
		"createdBy":   strData(a.CreatedBy),
		"updatedAt":   dateTimeData(a.UpdatedAt),
		"updatedBy":   strData(a.UpdatedBy),
	}
}

func (r *mqlIbmKmsInstance) kmipAdapters() ([]any, error) {
	svc, err := r.client()
	if err != nil {
		return nil, err
	}
	var all []ibmkeyprotectapiv2.KMIPAdapter
	offset := int64(0)
	for {
		res, _, err := svc.GetKmipAdapters(&ibmkeyprotectapiv2.GetKmipAdaptersOptions{
			BluemixInstance: new(r.Guid.Data),
			Limit:           core.Int64Ptr(kmipPageSize),
			Offset:          new(offset),
		})
		if err != nil {
			return nil, classifyError(err, "")
		}
		if res == nil {
			break
		}
		all = append(all, res.Resources...)
		if len(res.Resources) < kmipPageSize {
			break
		}
		offset += int64(len(res.Resources))
	}
	out := make([]any, 0, len(all))
	for _, a := range all {
		res, err := CreateResource(r.MqlRuntime, "ibm.kms.kmipAdapter", kmipAdapterArgs(r.Id.Data, a))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmKmsKmipAdapter)
		m.cacheInstance = r
		m.cacheRootKey = kmipRootKeyID(a)
		out = append(out, m)
	}
	return out, nil
}

// rootKey resolves the adapter's root key through the instance's listed keys.
func (r *mqlIbmKmsKmipAdapter) rootKey() (*mqlIbmKmsKey, error) {
	if r.cacheRootKey == "" || r.cacheInstance == nil {
		nullResource(&r.RootKey)
		return nil, nil
	}
	return resolveOne(&r.RootKey, r.cacheInstance.GetKeys(), r.cacheRootKey, func(k *mqlIbmKmsKey) string { return k.Id.Data })
}

func kmipClientCertificateArgs(adapterID string, c ibmkeyprotectapiv2.KMIPClientPartialCertificate) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData("ibm.kms.kmipClientCertificate/" + adapterID + "/" + derefStr(c.ID)),
		"id":        strData(c.ID),
		"name":      strData(c.Name),
		"createdAt": dateTimeData(c.CreatedAt),
		"createdBy": strData(c.CreatedBy),
	}
}

func (r *mqlIbmKmsKmipAdapter) clientCertificates() ([]any, error) {
	if r.cacheInstance == nil {
		return []any{}, nil
	}
	svc, err := r.cacheInstance.client()
	if err != nil {
		return nil, err
	}
	var all []ibmkeyprotectapiv2.KMIPClientPartialCertificate
	offset := int64(0)
	for {
		res, _, err := svc.GetKmipClientCertificates(&ibmkeyprotectapiv2.GetKmipClientCertificatesOptions{
			AdapterID:       new(r.Id.Data),
			BluemixInstance: new(r.cacheInstance.Guid.Data),
			Limit:           core.Int64Ptr(kmipPageSize),
			Offset:          new(offset),
		})
		if err != nil {
			return nil, classifyError(err, "")
		}
		if res == nil {
			break
		}
		all = append(all, res.Resources...)
		if len(res.Resources) < kmipPageSize {
			break
		}
		offset += int64(len(res.Resources))
	}
	out := make([]any, 0, len(all))
	for _, c := range all {
		res, err := CreateResource(r.MqlRuntime, "ibm.kms.kmipClientCertificate", kmipClientCertificateArgs(r.__id, c))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmKmsKmipClientCertificate)
		m.cacheAdapter = r
		out = append(out, m)
	}
	return out, nil
}

// pem reads the client certificate's PEM, which the listing leaves out.
func (r *mqlIbmKmsKmipClientCertificate) pem() (string, error) {
	if r.cacheAdapter == nil || r.cacheAdapter.cacheInstance == nil {
		return "", nil
	}
	inst := r.cacheAdapter.cacheInstance
	svc, err := inst.client()
	if err != nil {
		return "", err
	}
	res, _, err := svc.GetKmipClientCertificate(&ibmkeyprotectapiv2.GetKmipClientCertificateOptions{
		AdapterID:       new(r.cacheAdapter.Id.Data),
		ID:              new(r.Id.Data),
		BluemixInstance: new(inst.Guid.Data),
	})
	if err != nil {
		return "", classifyError(err, "")
	}
	if res == nil || len(res.Resources) == 0 {
		return "", nil
	}
	return derefStr(res.Resources[0].Certificate), nil
}

func (r *mqlIbmKmsKmipClientCertificate) certificate() (plugin.Resource, error) {
	p, err := r.pem()
	if err != nil {
		return nil, err
	}
	return parsedCertificate(r.MqlRuntime, p, &r.Certificate)
}
