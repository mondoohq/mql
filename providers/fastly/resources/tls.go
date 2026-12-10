// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/fastly/go-fastly/v10/fastly"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlFastlyTlsActivationInternal struct {
	// cert is the certificate the activation serves, pulled inline with the
	// activation so the certificate accessor needs no extra request.
	cert *fastly.CustomTLSCertificate
	// configurationID is the ID of the TLS configuration the activation uses.
	configurationID string
}

type mqlFastlyTlsSubscriptionInternal struct {
	// configurationID is the ID of the TLS configuration the subscription uses.
	configurationID string
}

func newTLSSubscription(runtime *plugin.Runtime, s *fastly.TLSSubscription) (*mqlFastlyTlsSubscription, error) {
	commonName := ""
	if s.CommonName != nil {
		commonName = s.CommonName.ID
	}

	res, err := CreateResource(runtime, ResourceFastlyTlsSubscription, map[string]*llx.RawData{
		"__id":                 llx.StringData(s.ID),
		"id":                   llx.StringData(s.ID),
		"state":                llx.StringData(s.State),
		"certificateAuthority": llx.StringData(s.CertificateAuthority),
		"commonName":           llx.StringData(commonName),
		"domains":              stringSlice(tlsDomainNames(s.Domains)),
		"createdAt":            llx.TimeDataPtr(s.CreatedAt),
		"updatedAt":            llx.TimeDataPtr(s.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	sub := res.(*mqlFastlyTlsSubscription)
	sub.configurationID = tlsConfigurationID(s.Configuration)
	return sub, nil
}

// configuration resolves the TLS configuration the subscription uses from the
// account's configuration list.
func (r *mqlFastlyTlsSubscription) configuration() (*mqlFastlyTlsConfiguration, error) {
	cfg, err := lookupTLSConfiguration(r.MqlRuntime, r.configurationID)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		r.Configuration.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cfg, nil
}

func (r *mqlFastlyTlsSubscription) id() (string, error) {
	return r.Id.Data, nil
}

func newTLSCertificate(runtime *plugin.Runtime, c *fastly.CustomTLSCertificate) (*mqlFastlyTlsCertificate, error) {
	res, err := CreateResource(runtime, ResourceFastlyTlsCertificate, map[string]*llx.RawData{
		"__id":               llx.StringData(c.ID),
		"id":                 llx.StringData(c.ID),
		"name":               llx.StringData(c.Name),
		"issuedTo":           llx.StringData(c.IssuedTo),
		"issuer":             llx.StringData(c.Issuer),
		"serialNumber":       llx.StringData(c.SerialNumber),
		"signatureAlgorithm": llx.StringData(c.SignatureAlgorithm),
		"notBefore":          llx.TimeDataPtr(c.NotBefore),
		"notAfter":           llx.TimeDataPtr(c.NotAfter),
		"replace":            llx.BoolData(c.Replace),
		"domains":            stringSlice(tlsDomainNames(c.Domains)),
		"createdAt":          llx.TimeDataPtr(c.CreatedAt),
		"updatedAt":          llx.TimeDataPtr(c.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFastlyTlsCertificate), nil
}

func (r *mqlFastlyTlsCertificate) id() (string, error) {
	return r.Id.Data, nil
}

func newTLSPrivateKey(runtime *plugin.Runtime, k *fastly.PrivateKey) (*mqlFastlyTlsPrivateKey, error) {
	res, err := CreateResource(runtime, ResourceFastlyTlsPrivateKey, map[string]*llx.RawData{
		"__id":          llx.StringData(k.ID),
		"id":            llx.StringData(k.ID),
		"name":          llx.StringData(k.Name),
		"keyType":       llx.StringData(k.KeyType),
		"keyLength":     keyLengthData(k.KeyLength),
		"publicKeySha1": llx.StringData(k.PublicKeySHA1),
		"replace":       llx.BoolData(k.Replace),
		"createdAt":     llx.TimeDataPtr(k.CreatedAt),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFastlyTlsPrivateKey), nil
}

func (r *mqlFastlyTlsPrivateKey) id() (string, error) {
	return r.Id.Data, nil
}

// keyLengthData returns a key length in bits as MQL data. The API leaves
// key_length out when it does not report a length, which decodes as 0; no key
// has a length of 0 bits, so that reads as null.
func keyLengthData(bits int) *llx.RawData {
	if bits <= 0 {
		return llx.NilData
	}
	return llx.IntData(bits)
}

func newTLSActivation(runtime *plugin.Runtime, a *fastly.TLSActivation) (*mqlFastlyTlsActivation, error) {
	domain := ""
	if a.Domain != nil {
		domain = a.Domain.ID
	}

	res, err := CreateResource(runtime, ResourceFastlyTlsActivation, map[string]*llx.RawData{
		"__id":      llx.StringData(a.ID),
		"id":        llx.StringData(a.ID),
		"domain":    llx.StringData(domain),
		"createdAt": llx.TimeDataPtr(a.CreatedAt),
	})
	if err != nil {
		return nil, err
	}
	act := res.(*mqlFastlyTlsActivation)
	act.cert = a.Certificate
	act.configurationID = tlsConfigurationID(a.Configuration)
	return act, nil
}

func (r *mqlFastlyTlsActivation) id() (string, error) {
	return r.Id.Data, nil
}

// certificate resolves the certificate the activation serves from the data
// pulled inline with the activation.
func (r *mqlFastlyTlsActivation) certificate() (*mqlFastlyTlsCertificate, error) {
	if r.cert == nil {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newTLSCertificate(r.MqlRuntime, r.cert)
}

// configuration resolves the TLS configuration the activation uses from the
// account's configuration list.
func (r *mqlFastlyTlsActivation) configuration() (*mqlFastlyTlsConfiguration, error) {
	cfg, err := lookupTLSConfiguration(r.MqlRuntime, r.configurationID)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		r.Configuration.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cfg, nil
}

func newTLSConfiguration(runtime *plugin.Runtime, c *fastly.CustomTLSConfiguration) (*mqlFastlyTlsConfiguration, error) {
	res, err := CreateResource(runtime, ResourceFastlyTlsConfiguration, map[string]*llx.RawData{
		"__id":          llx.StringData(c.ID),
		"id":            llx.StringData(c.ID),
		"name":          llx.StringData(c.Name),
		"tlsProtocols":  stringSlice(c.TLSProtocols),
		"httpProtocols": stringSlice(c.HTTPProtocols),
		"default":       llx.BoolData(c.Default),
		"bulk":          llx.BoolData(c.Bulk),
		"createdAt":     llx.TimeDataPtr(c.CreatedAt),
		"updatedAt":     llx.TimeDataPtr(c.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFastlyTlsConfiguration), nil
}

func (r *mqlFastlyTlsConfiguration) id() (string, error) {
	return r.Id.Data, nil
}

// lookupTLSConfiguration finds a TLS configuration by ID in the account's
// configuration list, which is fetched once and cached on the root resource, so
// resolving many activations costs one list walk rather than a request each.
// It returns nil when id is empty or the list has no such configuration.
func lookupTLSConfiguration(runtime *plugin.Runtime, id string) (*mqlFastlyTlsConfiguration, error) {
	if id == "" {
		return nil, nil
	}
	res, err := CreateResource(runtime, ResourceFastly, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	configs := res.(*mqlFastly).GetTlsConfigurations()
	if configs.Error != nil {
		return nil, configs.Error
	}
	return findTLSConfiguration(configs.Data, id), nil
}

// findTLSConfiguration returns the configuration with the given ID from a list
// of fastly.tls.configuration resources, or nil when none matches.
func findTLSConfiguration(configs []any, id string) *mqlFastlyTlsConfiguration {
	for _, c := range configs {
		cfg, ok := c.(*mqlFastlyTlsConfiguration)
		if ok && cfg.Id.Data == id {
			return cfg
		}
	}
	return nil
}

// tlsConfigurationID returns the ID of a TLS configuration relation, or empty
// when the relation is absent.
func tlsConfigurationID(c *fastly.TLSConfiguration) string {
	if c == nil {
		return ""
	}
	return c.ID
}

// tlsDomainNames extracts the hostnames from a list of TLS domains. A TLS
// domain's ID is the domain name.
func tlsDomainNames(domains []*fastly.TLSDomain) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		if d == nil {
			continue
		}
		out = append(out, d.ID)
	}
	return out
}
