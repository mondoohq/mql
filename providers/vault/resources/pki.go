// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

type mqlVaultPkiInternal struct {
	crl           once[*connection.PKICRLConfig]
	urls          once[*connection.PKIURLs]
	issuersConfig once[*connection.PKIIssuersConfig]
	autoTidy      once[*connection.PKIAutoTidy]

	// The records of the stored certificates. Vault has no endpoint that
	// returns them in bulk, so the first certificate field read in the engine
	// fetches every record of the list at once, a few requests in parallel.
	certMu      sync.Mutex
	certSerials []string
	certRecords map[string]certResult
}

// certFetchWorkers bounds the parallel requests for certificate records.
const certFetchWorkers = 8

// fetchWorkers bounds the parallel requests for the records of a list, such
// as the keys of a transit engine or the roles of an auth method.
const fetchWorkers = certFetchWorkers

type certResult = fetchResult[*connection.PKICertificate]

// fetchResult is the answer of one request of fetchAll.
type fetchResult[T any] struct {
	rec T
	err error
}

// fetchAll calls fetch for every key, at most workers at a time, and
// returns each result by key. One failure does not stop the others.
func fetchAll[T any](keys []string, workers int, fetch func(string) (T, error)) map[string]fetchResult[T] {
	res := make(map[string]fetchResult[T], len(keys))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(workers, 1))
	for _, key := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			rec, err := fetch(key)
			mu.Lock()
			res[key] = fetchResult[T]{rec: rec, err: err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return res
}

// prefetchedCertificate returns the record of a stored certificate from the
// engine's batch, fetching the batch on the first call. ok is false when
// the batch has no successful record for the serial, and the caller reads it
// on its own, which retries a failed request.
func (r *mqlVaultPki) prefetchedCertificate(serial string) (*connection.PKICertificate, bool) {
	r.certMu.Lock()
	defer r.certMu.Unlock()
	if r.certRecords == nil && len(r.certSerials) > 0 {
		client := vaultClient(r.MqlRuntime)
		r.certRecords = fetchAll(r.certSerials, certFetchWorkers, func(serial string) (*connection.PKICertificate, error) {
			return client.PKICertificate(context.Background(), r.Path.Data, serial)
		})
	}
	res, ok := r.certRecords[serial]
	if !ok || res.err != nil {
		return nil, false
	}
	return res.rec, true
}

// pkiID builds the cache id of a PKI engine or of an object below it. The
// parts after the mount are the path of the object in the Vault API, so an
// issuer is "issuer/<id>", a role "roles/<name>" and a stored certificate
// "cert/<serial>", the way Vault itself spells them. The mount is reduced to
// its name and the separators are added here, so two mounts whose names share
// a prefix ("pki" and "pki2") cannot produce the same id, whether or not the
// path arrives with its trailing slash.
func pkiID(mount string, parts ...string) string {
	id := "vault.pki/" + strings.Trim(mount, "/")
	for _, part := range parts {
		id += "/" + part
	}
	return id
}

// newPki returns the resource of the PKI engine mounted at path. The runtime
// keeps one instance per path, so every reference to an engine shares its
// cached issuers and settings.
func newPki(runtime *plugin.Runtime, path string) (*mqlVaultPki, error) {
	res, err := CreateResource(runtime, ResourceVaultPki, map[string]*llx.RawData{
		"__id": llx.StringData(pkiID(path)),
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlVaultPki), nil
}

func (r *mqlVaultPki) secretsEngine() (*mqlVaultSecretsEngine, error) {
	mounts, err := vaultConnection(r.MqlRuntime).SecretsEngines()
	if err != nil {
		return nil, err
	}
	for i := range mounts {
		if mounts[i].Path == r.Path.Data {
			return newSecretsEngine(r.MqlRuntime, &mounts[i])
		}
	}
	return nil, fmt.Errorf("vault.secretsEngine with path %q not found", r.Path.Data)
}

func (r *mqlVaultPki) crlConfig() (*connection.PKICRLConfig, error) {
	return r.crl.get(func() (*connection.PKICRLConfig, error) {
		return vaultClient(r.MqlRuntime).PKICRLConfig(context.Background(), r.Path.Data)
	})
}

func (r *mqlVaultPki) crlDisabled() (bool, error) {
	c, err := r.crlConfig()
	if err != nil {
		return false, err
	}
	return c.Disable, nil
}

func (r *mqlVaultPki) crlExpirySeconds() (int64, error) {
	c, err := r.crlConfig()
	if err != nil {
		return 0, err
	}
	return int64(c.Expiry), nil
}

func (r *mqlVaultPki) crlAutoRebuild() (bool, error) {
	c, err := r.crlConfig()
	if err != nil {
		return false, err
	}
	return c.AutoRebuild, nil
}

func (r *mqlVaultPki) crlDeltaEnabled() (bool, error) {
	c, err := r.crlConfig()
	if err != nil {
		return false, err
	}
	return c.EnableDelta, nil
}

func (r *mqlVaultPki) ocspDisabled() (bool, error) {
	c, err := r.crlConfig()
	if err != nil {
		return false, err
	}
	return c.OCSPDisable, nil
}

func (r *mqlVaultPki) ocspExpirySeconds() (int64, error) {
	c, err := r.crlConfig()
	if err != nil {
		return 0, err
	}
	return int64(c.OCSPExpiry), nil
}

func (r *mqlVaultPki) urlConfig() (*connection.PKIURLs, error) {
	return r.urls.get(func() (*connection.PKIURLs, error) {
		return vaultClient(r.MqlRuntime).PKIURLs(context.Background(), r.Path.Data)
	})
}

func (r *mqlVaultPki) issuingCertificateUrls() ([]any, error) {
	u, err := r.urlConfig()
	if err != nil {
		return nil, err
	}
	return stringList(u.IssuingCertificates), nil
}

func (r *mqlVaultPki) crlDistributionPoints() ([]any, error) {
	u, err := r.urlConfig()
	if err != nil {
		return nil, err
	}
	return stringList(u.CRLDistributionPoints), nil
}

func (r *mqlVaultPki) ocspServers() ([]any, error) {
	u, err := r.urlConfig()
	if err != nil {
		return nil, err
	}
	return stringList(u.OCSPServers), nil
}

func (r *mqlVaultPki) autoTidyConfig() (*connection.PKIAutoTidy, error) {
	return r.autoTidy.get(func() (*connection.PKIAutoTidy, error) {
		return vaultClient(r.MqlRuntime).PKIAutoTidy(context.Background(), r.Path.Data)
	})
}

func (r *mqlVaultPki) autoTidyEnabled() (bool, error) {
	t, err := r.autoTidyConfig()
	if err != nil {
		return false, err
	}
	return t.Enabled, nil
}

func (r *mqlVaultPki) autoTidyIntervalSeconds() (int64, error) {
	t, err := r.autoTidyConfig()
	if err != nil {
		return 0, err
	}
	return int64(t.IntervalDuration), nil
}

func (r *mqlVaultPki) tidyCertStore() (bool, error) {
	t, err := r.autoTidyConfig()
	if err != nil {
		return false, err
	}
	return t.TidyCertStore, nil
}

func (r *mqlVaultPki) tidyRevokedCerts() (bool, error) {
	t, err := r.autoTidyConfig()
	if err != nil {
		return false, err
	}
	return t.TidyRevokedCerts, nil
}

func (r *mqlVaultPki) defaultIssuerConfig() (*connection.PKIIssuersConfig, error) {
	return r.issuersConfig.get(func() (*connection.PKIIssuersConfig, error) {
		return vaultClient(r.MqlRuntime).PKIIssuersConfig(context.Background(), r.Path.Data)
	})
}

func (r *mqlVaultPki) defaultFollowsLatestIssuer() (bool, error) {
	c, err := r.defaultIssuerConfig()
	if err != nil {
		return false, err
	}
	return c.DefaultFollowsLatestIssuer, nil
}

type mqlVaultPkiIssuerInternal struct {
	mount  string
	record *connection.PKIIssuer
}

// The issuers, roles and certificates of an engine are only reachable through
// the lists of vault.pki: the mount and the API record they read from are set
// there. Built on its own, one would answer every field with an error or, for
// an issuer, dereference a nil record, so the init refuses it.
func initVaultPkiIssuer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.pki.issuer", "pkiEngines { issuers }")
}

func initVaultPkiRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.pki.role", "pkiEngines { roles }")
}

func initVaultPkiKey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.pki.key", "pkiEngines { keys }")
}

func initVaultPkiCertificate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.pki.certificate", "pkiEngines { certificates }")
}

// errNotStandalone is the error of a resource that is only built from the
// list of its parent. query is the path to that list below vault, for
// example "pkiEngines { issuers }".
func errNotStandalone(resource, query string) error {
	return fmt.Errorf("%s cannot be created on its own, use vault.%s", resource, query)
}

// issuerRecord is the API record of an issuer, an error for an issuer that
// was not built from the list of its engine.
func (r *mqlVaultPkiIssuer) issuerRecord() (*connection.PKIIssuer, error) {
	if r.record == nil {
		return nil, errNotStandalone("vault.pki.issuer", "pkiEngines { issuers }")
	}
	return r.record, nil
}

func (r *mqlVaultPki) issuers() ([]any, error) {
	ctx := context.Background()
	client := vaultClient(r.MqlRuntime)
	ids, err := client.PKIIssuerIDs(ctx, r.Path.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		rec, err := client.PKIIssuer(ctx, r.Path.Data, id)
		if err != nil {
			return nil, err
		}
		issuer, err := CreateResource(r.MqlRuntime, ResourceVaultPkiIssuer, map[string]*llx.RawData{
			"__id":                         llx.StringData(pkiID(r.Path.Data, "issuer", rec.ID)),
			"id":                           llx.StringData(rec.ID),
			"name":                         llx.StringData(rec.Name),
			"keyId":                        llx.StringData(rec.KeyID),
			"usage":                        llx.ArrayData(stringList(splitUsage(rec.Usage)), types.String),
			"leafNotAfterBehavior":         llx.StringData(rec.LeafNotAfterBehavior),
			"revocationSignatureAlgorithm": llx.StringData(rec.RevocationSignatureAlgorithm),
			"revoked":                      llx.BoolData(rec.Revoked),
			"revokedAt":                    llx.TimeDataPtr(parseTime(rec.RevocationTimeRFC3339)),
			"issuingCertificateUrls":       llx.ArrayData(stringList(rec.IssuingCertificates), types.String),
			"crlDistributionPoints":        llx.ArrayData(stringList(rec.CRLDistributionPoints), types.String),
			"ocspServers":                  llx.ArrayData(stringList(rec.OCSPServers), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlIssuer := issuer.(*mqlVaultPkiIssuer)
		mqlIssuer.mount = r.Path.Data
		mqlIssuer.record = rec
		res = append(res, mqlIssuer)
	}
	return res, nil
}

// isDefault reads the default of the engine on its own, so a token that may
// list the issuers but not read config/issuers still gets the issuers, and
// only this field reports the refusal.
func (r *mqlVaultPkiIssuer) isDefault() (bool, error) {
	if r.mount == "" {
		return false, errNotStandalone("vault.pki.issuer", "pkiEngines { issuers }")
	}
	pki, err := newPki(r.MqlRuntime, r.mount)
	if err != nil {
		return false, err
	}
	conf, err := pki.defaultIssuerConfig()
	if err != nil {
		return false, err
	}
	return r.Id.Data == conf.Default, nil
}

// splitUsage splits the comma-separated usage list of an issuer.
func splitUsage(usage string) []string {
	res := []string{}
	for _, part := range strings.Split(usage, ",") {
		if part = strings.TrimSpace(part); part != "" {
			res = append(res, part)
		}
	}
	return res
}

// issuerList returns the issuers of the engine as resources, from the field
// cache after the first call.
func (r *mqlVaultPki) issuerList() ([]*mqlVaultPkiIssuer, error) {
	list := r.GetIssuers()
	if list.Error != nil {
		return nil, list.Error
	}
	res := make([]*mqlVaultPkiIssuer, 0, len(list.Data))
	for _, item := range list.Data {
		if issuer, ok := item.(*mqlVaultPkiIssuer); ok {
			res = append(res, issuer)
		}
	}
	return res, nil
}

func (r *mqlVaultPki) defaultIssuer() (*mqlVaultPkiIssuer, error) {
	conf, err := r.defaultIssuerConfig()
	if err != nil {
		return nil, err
	}
	issuers, err := r.issuerList()
	if err != nil {
		return nil, err
	}
	for _, issuer := range issuers {
		if issuer.Id.Data == conf.Default {
			return issuer, nil
		}
	}
	// An engine without a CA has no default issuer.
	r.DefaultIssuer.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlVaultPkiIssuer) pki() (*mqlVaultPki, error) {
	return newPki(r.MqlRuntime, r.mount)
}

// key resolves the key of the issuer from the key list of its engine. An
// issuer without a key, or whose key is not in the list, has none.
func (r *mqlVaultPkiIssuer) key() (*mqlVaultPkiKey, error) {
	if r.mount == "" {
		return nil, errNotStandalone("vault.pki.issuer", "pkiEngines { issuers }")
	}
	if r.KeyId.Data != "" {
		pki, err := newPki(r.MqlRuntime, r.mount)
		if err != nil {
			return nil, err
		}
		keys, err := pki.keyList()
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			if key.Id.Data == r.KeyId.Data {
				return key, nil
			}
		}
	}
	r.Key.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlVaultPkiIssuer) certificate() (plugin.Resource, error) {
	rec, err := r.issuerRecord()
	if err != nil {
		return nil, err
	}
	certs, err := certificateResources(r.MqlRuntime, rec.Certificate)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certs[0].(plugin.Resource), nil
}

func (r *mqlVaultPkiIssuer) caChain() ([]any, error) {
	rec, err := r.issuerRecord()
	if err != nil {
		return nil, err
	}
	return certificateResources(r.MqlRuntime, strings.Join(rec.CAChain, "\n"))
}

// certificateResources parses PEM certificates into the certificate
// resources of the network provider.
func certificateResources(runtime *plugin.Runtime, pemData string) ([]any, error) {
	if strings.TrimSpace(pemData) == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pemData),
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
		return []any{}, nil
	}
	return items, nil
}

type mqlVaultPkiKeyInternal struct {
	mount string
}

func (r *mqlVaultPki) keys() ([]any, error) {
	ctx := context.Background()
	client := vaultClient(r.MqlRuntime)
	list, err := client.PKIKeys(ctx, r.Path.Data)
	if err != nil {
		return nil, err
	}
	records := fetchAll(list.Keys, fetchWorkers, func(id string) (*connection.PKIKey, error) {
		return client.PKIKey(ctx, r.Path.Data, id)
	})
	if err := firstError(list.Keys, records); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list.Keys))
	for _, id := range list.Keys {
		rec := records[id].rec
		key, err := CreateResource(r.MqlRuntime, ResourceVaultPkiKey, map[string]*llx.RawData{
			"__id":           llx.StringData(pkiID(r.Path.Data, "key", rec.ID)),
			"id":             llx.StringData(rec.ID),
			"name":           llx.StringData(rec.Name),
			"type":           llx.StringData(rec.Type),
			"parameterSet":   llx.StringData(mlDsaParameterSet(rec.Type, rec.ParameterSet)),
			"subjectKeyId":   llx.StringData(rec.SubjectKeyID),
			"managedKeyName": managedKeyName(rec),
			"isDefault":      llx.BoolData(list.KeyInfo[id].IsDefault),
		})
		if err != nil {
			return nil, err
		}
		mqlKey := key.(*mqlVaultPkiKey)
		mqlKey.mount = r.Path.Data
		res = append(res, mqlKey)
	}
	return res, nil
}

// managedKeyName is the name of the managed key behind a PKI key, null for
// a key whose private key Vault stores itself.
func managedKeyName(rec *connection.PKIKey) *llx.RawData {
	if rec.ManagedKeyName == "" {
		return llx.NilData
	}
	return llx.StringData(rec.ManagedKeyName)
}

// mlDsaParameterSet is the parameter set of a key or role of type ml-dsa,
// empty for any other type. Vault 2.2 reports ml-dsa-44 for the keys of
// every type, so the value only counts for ml-dsa.
func mlDsaParameterSet(keyType, parameterSet string) string {
	if keyType != "ml-dsa" {
		return ""
	}
	return parameterSet
}

// keyList returns the keys of the engine as resources, from the field
// cache after the first call.
func (r *mqlVaultPki) keyList() ([]*mqlVaultPkiKey, error) {
	list := r.GetKeys()
	if list.Error != nil {
		return nil, list.Error
	}
	res := make([]*mqlVaultPkiKey, 0, len(list.Data))
	for _, item := range list.Data {
		if key, ok := item.(*mqlVaultPkiKey); ok {
			res = append(res, key)
		}
	}
	return res, nil
}

func (r *mqlVaultPkiKey) pki() (*mqlVaultPki, error) {
	return newPki(r.MqlRuntime, r.mount)
}

func (r *mqlVaultPkiKey) issuers() ([]any, error) {
	pki, err := newPki(r.MqlRuntime, r.mount)
	if err != nil {
		return nil, err
	}
	issuers, err := pki.issuerList()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, issuer := range issuers {
		if issuer.KeyId.Data == r.Id.Data {
			res = append(res, issuer)
		}
	}
	return res, nil
}

type mqlVaultPkiRoleInternal struct {
	mount     string
	issuerRef string
}

func (r *mqlVaultPki) roles() ([]any, error) {
	ctx := context.Background()
	client := vaultClient(r.MqlRuntime)
	names, err := client.PKIRoleNames(ctx, r.Path.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		rec, err := client.PKIRole(ctx, r.Path.Data, name)
		if err != nil {
			return nil, err
		}
		role, err := CreateResource(r.MqlRuntime, ResourceVaultPkiRole, map[string]*llx.RawData{
			"__id":                      llx.StringData(pkiID(r.Path.Data, "roles", rec.Name)),
			"name":                      llx.StringData(rec.Name),
			"keyType":                   llx.StringData(rec.KeyType),
			"keyBits":                   llx.IntData(rec.KeyBits),
			"signatureBits":             llx.IntData(rec.SignatureBits),
			"usePss":                    llx.BoolData(rec.UsePSS),
			"ttlSeconds":                llx.IntData(int64(rec.TTL)),
			"maxTtlSeconds":             llx.IntData(int64(rec.MaxTTL)),
			"notBeforeSeconds":          llx.IntData(int64(rec.NotBeforeDuration)),
			"allowedDomains":            llx.ArrayData(stringList(rec.AllowedDomains), types.String),
			"allowAnyName":              llx.BoolData(rec.AllowAnyName),
			"allowBareDomains":          llx.BoolData(rec.AllowBareDomains),
			"allowSubdomains":           llx.BoolData(rec.AllowSubdomains),
			"allowGlobDomains":          llx.BoolData(rec.AllowGlobDomains),
			"allowWildcardCertificates": llx.BoolData(roleAllowsWildcards(rec)),
			"parameterSet":              llx.StringData(mlDsaParameterSet(rec.KeyType, rec.ParameterSet)),
			"allowLocalhost":            llx.BoolData(rec.AllowLocalhost),
			"allowIpSans":               llx.BoolData(rec.AllowIPSANs),
			"enforceHostnames":          llx.BoolData(rec.EnforceHostnames),
			"serverFlag":                llx.BoolData(rec.ServerFlag),
			"clientFlag":                llx.BoolData(rec.ClientFlag),
			"codeSigningFlag":           llx.BoolData(rec.CodeSigningFlag),
			"emailProtectionFlag":       llx.BoolData(rec.EmailProtectionFlag),
			"keyUsage":                  llx.ArrayData(stringList(rec.KeyUsage), types.String),
			"extKeyUsage":               llx.ArrayData(stringList(rec.ExtKeyUsage), types.String),
			"noStore":                   llx.BoolData(rec.NoStore),
			"requireCn":                 llx.BoolData(rec.RequireCN),
		})
		if err != nil {
			return nil, err
		}
		mqlRole := role.(*mqlVaultPkiRole)
		mqlRole.mount = r.Path.Data
		mqlRole.issuerRef = rec.IssuerRef
		res = append(res, mqlRole)
	}
	return res, nil
}

// roleAllowsWildcards reports whether a role issues wildcard certificates.
// Vault treats a role without the setting as allowing them, which is what a
// role written before the setting existed is.
func roleAllowsWildcards(rec *connection.PKIRole) bool {
	return rec.AllowWildcardCertificates == nil || *rec.AllowWildcardCertificates
}

func (r *mqlVaultPkiRole) pki() (*mqlVaultPki, error) {
	return newPki(r.MqlRuntime, r.mount)
}

func (r *mqlVaultPkiRole) issuer() (*mqlVaultPkiIssuer, error) {
	pki, err := newPki(r.MqlRuntime, r.mount)
	if err != nil {
		return nil, err
	}
	// A role names its issuer by id, by name, or as "default". An empty
	// reference is a role from before issuers existed, which uses the default.
	if r.issuerRef == "" || r.issuerRef == "default" {
		issuer := pki.GetDefaultIssuer()
		if issuer.Error != nil {
			return nil, issuer.Error
		}
		if issuer.Data == nil {
			r.Issuer.State = plugin.StateIsSet | plugin.StateIsNull
		}
		return issuer.Data, nil
	}
	issuers, err := pki.issuerList()
	if err != nil {
		return nil, err
	}
	for _, issuer := range issuers {
		if issuer.Id.Data == r.issuerRef || issuer.Name.Data == r.issuerRef {
			return issuer, nil
		}
	}
	// The role points at an issuer that was removed.
	r.Issuer.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

type mqlVaultPkiCertificateInternal struct {
	mount  string
	record once[*connection.PKICertificate]
}

func (r *mqlVaultPki) certificates() ([]any, error) {
	serials, err := vaultClient(r.MqlRuntime).PKICertificateSerials(context.Background(), r.Path.Data)
	if err != nil {
		return nil, err
	}
	r.certMu.Lock()
	r.certSerials, r.certRecords = serials, nil
	r.certMu.Unlock()

	res := make([]any, 0, len(serials))
	for _, serial := range serials {
		cert, err := CreateResource(r.MqlRuntime, ResourceVaultPkiCertificate, map[string]*llx.RawData{
			"__id":         llx.StringData(pkiID(r.Path.Data, "cert", serial)),
			"serialNumber": llx.StringData(serial),
		})
		if err != nil {
			return nil, err
		}
		mqlCert := cert.(*mqlVaultPkiCertificate)
		mqlCert.mount = r.Path.Data
		res = append(res, mqlCert)
	}
	return res, nil
}

func (r *mqlVaultPkiCertificate) pki() (*mqlVaultPki, error) {
	return newPki(r.MqlRuntime, r.mount)
}

// fetch reads the stored certificate. The list of an engine only has serial
// numbers, so the record is read when the first field needs it, together
// with the records of the other certificates of the engine.
func (r *mqlVaultPkiCertificate) fetch() (*connection.PKICertificate, error) {
	return r.record.get(func() (*connection.PKICertificate, error) {
		if r.mount != "" {
			if pki, err := newPki(r.MqlRuntime, r.mount); err == nil {
				if rec, ok := pki.prefetchedCertificate(r.SerialNumber.Data); ok {
					return rec, nil
				}
			}
		}
		return vaultClient(r.MqlRuntime).PKICertificate(context.Background(), r.mount, r.SerialNumber.Data)
	})
}

func (r *mqlVaultPkiCertificate) certificate() (plugin.Resource, error) {
	rec, err := r.fetch()
	if err != nil {
		return nil, err
	}
	certs, err := certificateResources(r.MqlRuntime, rec.Certificate)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certs[0].(plugin.Resource), nil
}

func (r *mqlVaultPkiCertificate) revoked() (bool, error) {
	rec, err := r.fetch()
	if err != nil {
		return false, err
	}
	return certificateRevoked(rec), nil
}

func (r *mqlVaultPkiCertificate) revokedAt() (*time.Time, error) {
	rec, err := r.fetch()
	if err != nil {
		return nil, err
	}
	t := certificateRevokedAt(rec)
	if t == nil {
		r.RevokedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

// certificateRevoked reports whether Vault recorded a revocation. A
// certificate that was never revoked has revocation_time 0.
func certificateRevoked(rec *connection.PKICertificate) bool {
	return rec.RevocationTime > 0 || rec.RevocationTimeRFC3339 != ""
}

// certificateRevokedAt is the time of the revocation, nil when there is none.
func certificateRevokedAt(rec *connection.PKICertificate) *time.Time {
	if t := parseTime(rec.RevocationTimeRFC3339); t != nil {
		return t
	}
	if rec.RevocationTime > 0 {
		t := time.Unix(rec.RevocationTime, 0).UTC()
		return &t
	}
	return nil
}

func (r *mqlVaultPkiCertificate) issuer() (*mqlVaultPkiIssuer, error) {
	rec, err := r.fetch()
	if err != nil {
		return nil, err
	}
	pki, err := newPki(r.MqlRuntime, r.mount)
	if err != nil {
		return nil, err
	}
	issuers, err := pki.issuerList()
	if err != nil {
		return nil, err
	}

	candidates := make([]issuerCandidate, 0, len(issuers))
	for _, issuer := range issuers {
		if issuer.record == nil {
			continue
		}
		candidates = append(candidates, issuerCandidate{id: issuer.Id.Data, pem: issuer.record.Certificate})
	}
	id := signingIssuerID(rec, candidates)
	for _, issuer := range issuers {
		if id != "" && issuer.Id.Data == id {
			return issuer, nil
		}
	}
	r.Issuer.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// issuerCandidate is an issuer of an engine as far as matching needs it.
type issuerCandidate struct {
	id  string
	pem string
}

// signingIssuerID finds the issuer that signed a stored certificate. It is
// the issuer id Vault recorded when it recorded one, otherwise the issuer
// whose subject key id equals the authority key id of the certificate and
// whose subject is the certificate's issuer. A self-signed root matches
// itself. The result is empty when no candidate matches.
func signingIssuerID(rec *connection.PKICertificate, candidates []issuerCandidate) string {
	if rec.IssuerID != "" {
		return rec.IssuerID
	}
	cert := parseCertificate(rec.Certificate)
	if cert == nil || len(cert.AuthorityKeyId) == 0 {
		return ""
	}
	for _, candidate := range candidates {
		ca := parseCertificate(candidate.pem)
		if ca == nil {
			continue
		}
		if bytes.Equal(ca.SubjectKeyId, cert.AuthorityKeyId) && bytes.Equal(ca.RawSubject, cert.RawIssuer) {
			return candidate.id
		}
	}
	return ""
}

// parseCertificate reads the first certificate of a PEM text, nil when there
// is none.
func parseCertificate(pemData string) *x509.Certificate {
	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		return cert
	}
}
