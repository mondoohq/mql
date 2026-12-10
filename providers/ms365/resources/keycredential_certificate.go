// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // certificate thumbprints are SHA-1
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/microsoftgraph/msgraph-sdk-go/applications"
	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/microsoftgraph/msgraph-sdk-go/serviceprincipals"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ms365/connection"
)

const keyCredentialTypeX509 = "AsymmetricX509Cert"

// keyCredentialKeys holds the certificate data of every key credential on one
// application or service principal, keyed by lower-cased key id. Graph returns
// keyCredentials[].key only when the object is read individually with
// $select=keyCredentials, never in a list, so it is fetched once per parent
// the first time one of its credentials is asked for its certificate.
type keyCredentialKeys struct {
	fetch  func(ctx context.Context) ([]models.KeyCredentialable, error)
	loaded atomic.Bool
	mu     sync.Mutex
	keys   map[string][]byte
}

func newKeyCredentialKeys(fetch func(ctx context.Context) ([]models.KeyCredentialable, error)) *keyCredentialKeys {
	return &keyCredentialKeys{fetch: fetch}
}

// key returns the certificate data of the key credential with this key id, or
// nil when Graph returned none for it.
func (k *keyCredentialKeys) key(keyID string) ([]byte, error) {
	if !k.loaded.Load() {
		k.mu.Lock()
		if !k.loaded.Load() {
			creds, err := k.fetch(context.Background())
			if err != nil {
				k.mu.Unlock()
				return nil, err
			}
			k.keys = keysByKeyID(creds)
			k.loaded.Store(true)
		}
		k.mu.Unlock()
	}
	return k.keys[strings.ToLower(keyID)], nil
}

// keysByKeyID maps the lower-cased key id of each credential to its key data,
// skipping credentials that carry no key id or no key.
func keysByKeyID(creds []models.KeyCredentialable) map[string][]byte {
	res := map[string][]byte{}
	for _, c := range creds {
		if c == nil || c.GetKeyId() == nil || len(c.GetKey()) == 0 {
			continue
		}
		res[strings.ToLower(c.GetKeyId().String())] = c.GetKey()
	}
	return res
}

// certificatePem turns the data of an X.509 certificate into a PEM
// certificate. Graph returns the DER bytes of the certificate; a credential
// uploaded as PEM text comes back as that text. It fails when the data holds
// no parseable certificate.
func certificatePem(key []byte) (string, error) {
	der := key
	if block, _ := pem.Decode(bytes.TrimSpace(key)); block != nil {
		if block.Type != "CERTIFICATE" {
			return "", fmt.Errorf("key holds a PEM %q block, not a certificate", block.Type)
		}
		der = block.Bytes
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// certificateSHA1Thumbprint returns the upper-case hex SHA-1 fingerprint of
// the certificate in key, the form Microsoft Graph reports thumbprints in. It
// returns an empty string when key holds no parseable certificate.
//
// SHA-1 is not a choice here: preferredTokenSigningKeyThumbprint is defined as
// the SHA-1 of the certificate, and the value is only compared with it to
// find a credential. Nothing is protected by this digest.
func certificateSHA1Thumbprint(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	der := key
	if block, _ := pem.Decode(bytes.TrimSpace(key)); block != nil {
		der = block.Bytes
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return ""
	}
	sum := sha1.Sum(der) //nolint:gosec // a certificate thumbprint is SHA-1 by definition
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func applicationKeyCredentials(runtime *plugin.Runtime, id string) *keyCredentialKeys {
	return newKeyCredentialKeys(func(ctx context.Context) ([]models.KeyCredentialable, error) {
		conn := runtime.Connection.(*connection.Ms365Connection)
		graphClient, err := conn.GraphClient()
		if err != nil {
			return nil, err
		}
		app, err := graphClient.Applications().ByApplicationId(id).Get(ctx, &applications.ApplicationItemRequestBuilderGetRequestConfiguration{
			QueryParameters: &applications.ApplicationItemRequestBuilderGetQueryParameters{
				Select: []string{"keyCredentials"},
			},
		})
		if err != nil {
			return nil, classifyGraphError(err, "Application.Read.All")
		}
		if app == nil {
			return nil, nil
		}
		return app.GetKeyCredentials(), nil
	})
}

func servicePrincipalKeyCredentials(runtime *plugin.Runtime, id string) *keyCredentialKeys {
	return newKeyCredentialKeys(func(ctx context.Context) ([]models.KeyCredentialable, error) {
		conn := runtime.Connection.(*connection.Ms365Connection)
		graphClient, err := conn.GraphClient()
		if err != nil {
			return nil, err
		}
		sp, err := graphClient.ServicePrincipals().ByServicePrincipalId(id).Get(ctx, &serviceprincipals.ServicePrincipalItemRequestBuilderGetRequestConfiguration{
			QueryParameters: &serviceprincipals.ServicePrincipalItemRequestBuilderGetQueryParameters{
				Select: []string{"keyCredentials"},
			},
		})
		if err != nil {
			return nil, classifyGraphError(err, "Application.Read.All")
		}
		if sp == nil {
			return nil, nil
		}
		return sp.GetKeyCredentials(), nil
	})
}

// attachKeyCredentialKeys shares the parent's key data cache with each of its
// key credentials. A credential already tied to a parent keeps that one.
func attachKeyCredentialKeys(keys *keyCredentialKeys, creds []any) {
	for _, c := range creds {
		cred, ok := c.(*mqlMicrosoftKeyCredential)
		if !ok || cred.keys != nil {
			continue
		}
		cred.keys = keys
	}
}

type mqlMicrosoftKeyCredentialInternal struct {
	// keys is the key data cache of the application or service principal
	// this credential is registered on.
	keys *keyCredentialKeys
}

func (a *mqlMicrosoftKeyCredential) certificate() (plugin.Resource, error) {
	if a.keys == nil || a.Type.Data != keyCredentialTypeX509 {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	key, err := a.keys.key(a.KeyId.Data)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certPem, err := certificatePem(key)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("key credential %s holds no parseable certificate: %w", a.KeyId.Data, err))
	}
	return newCertificateResource(a.MqlRuntime, certPem, "key credential "+a.KeyId.Data)
}

// newCertificateResource parses one PEM certificate into a network.certificate.
// what names the certificate's source in errors.
func newCertificateResource(runtime *plugin.Runtime, certPem string, what string) (plugin.Resource, error) {
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(certPem),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok || len(items) == 0 {
		return nil, llx.MalformedData(fmt.Errorf("%s holds no parseable certificate", what))
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

// certificateFromDER turns the DER or PEM bytes of one certificate into a
// network.certificate. It returns nil when there is no data, and a
// MalformedData error when the data holds no parseable certificate.
func certificateFromDER(runtime *plugin.Runtime, data []byte, what string) (plugin.Resource, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	certPem, err := certificatePem(data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("%s holds no parseable certificate: %w", what, err))
	}
	return newCertificateResource(runtime, certPem, what)
}

// certificateFromBase64 turns a base64 encoded DER certificate, as Microsoft
// Graph returns token-signing certificates, into a network.certificate. PEM
// text is accepted too. It returns nil for an empty value, and a
// MalformedData error when the value holds no parseable certificate.
func certificateFromBase64(runtime *plugin.Runtime, value string, what string) (plugin.Resource, error) {
	data, err := base64CertificateBytes(value)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("%s holds no parseable certificate: %w", what, err))
	}
	return certificateFromDER(runtime, data, what)
}

// base64CertificateBytes decodes a base64 encoded certificate, ignoring line
// breaks and other whitespace. PEM text is returned as is.
func base64CertificateBytes(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if strings.HasPrefix(value, "-----BEGIN") {
		return []byte(value), nil
	}
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value), ""))
}

// setNullCertificate marks a certificate accessor as resolved to null.
func setNullCertificate(field *plugin.TValue[plugin.Resource]) (plugin.Resource, error) {
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
