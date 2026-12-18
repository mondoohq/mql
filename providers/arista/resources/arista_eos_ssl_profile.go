// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/arista/resources/eos"
	"go.mondoo.com/mql/types"
)

func (a *mqlAristaEos) sslProfiles() ([]any, error) {
	rc, err := fetchRunningConfig(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	profiles := eos.ParseSslProfiles(rc)
	res := make([]any, 0, len(profiles))
	for i := range profiles {
		r, err := newSslProfileResource(a.MqlRuntime, &profiles[i])
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func newSslProfileResource(runtime *plugin.Runtime, p *eos.SslProfile) (*mqlAristaEosSslProfile, error) {
	res, err := CreateResource(runtime, "arista.eos.sslProfile", map[string]*llx.RawData{
		"__id":                    llx.StringData("arista.eos.sslProfile/" + p.Name),
		"name":                    llx.StringData(p.Name),
		"tlsVersions":             llx.ArrayData(stringSliceToAny(p.TlsVersions), types.String),
		"cipherList":              llx.StringData(p.CipherList),
		"tls13CipherSuites":       llx.ArrayData(stringSliceToAny(p.Tls13CipherSuites), types.String),
		"fipsRestrictions":        llx.BoolData(p.FipsRestrictions),
		"certificateFile":         llx.StringData(p.CertificateFile),
		"keyFile":                 llx.StringData(p.KeyFile),
		"trustedCertificateFiles": llx.ArrayData(stringSliceToAny(p.TrustedCertificateFiles), types.String),
		"chainCertificateFiles":   llx.ArrayData(stringSliceToAny(p.ChainCertificateFiles), types.String),
		"crlFiles":                llx.ArrayData(stringSliceToAny(p.CrlFiles), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAristaEosSslProfile), nil
}

// sslProfile resolves the profile eAPI binds against the profiles of
// `management security`, so it is the same cached resource sslProfiles
// returns.
func (a *mqlAristaEosEapi) sslProfile() (*mqlAristaEosSslProfile, error) {
	rc, err := fetchRunningConfig(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	name := eos.EapiSslProfile(rc)
	if name == "" {
		a.SslProfile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	profiles := eos.ParseSslProfiles(rc)
	for i := range profiles {
		if profiles[i].Name == name {
			return newSslProfileResource(a.MqlRuntime, &profiles[i])
		}
	}
	return nil, llx.NotFound(fmt.Errorf("eAPI binds ssl profile %q, which management security does not configure", name))
}

func (a *mqlAristaEosSslProfile) certificate() (plugin.Resource, error) {
	if a.CertificateFile.Data == "" {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := sslProfileCertificates(a.MqlRuntime, a.CertificateFile.Data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, llx.MalformedData(fmt.Errorf("certificate file %s holds no parseable certificate", a.CertificateFile.Data))
	}
	res, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

func (a *mqlAristaEosSslProfile) trustedCertificates() ([]any, error) {
	return sslProfileCertificateList(a.MqlRuntime, a.TrustedCertificateFiles.Data)
}

func (a *mqlAristaEosSslProfile) chainCertificates() ([]any, error) {
	return sslProfileCertificateList(a.MqlRuntime, a.ChainCertificateFiles.Data)
}

func sslProfileCertificateList(runtime *plugin.Runtime, files []any) ([]any, error) {
	res := []any{}
	for _, f := range files {
		name, ok := f.(string)
		if !ok || name == "" {
			continue
		}
		certs, err := sslProfileCertificates(runtime, name)
		if err != nil {
			return nil, err
		}
		res = append(res, certs...)
	}
	return res, nil
}

// sslProfileCertificates reads one file of the `certificate:` filesystem and
// returns every certificate it holds.
func sslProfileCertificates(runtime *plugin.Runtime, name string) ([]any, error) {
	pem, err := aristaClient(runtime).SslCertificate(name)
	if err != nil {
		return nil, err
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(strings.TrimSpace(pem) + "\n"),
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
