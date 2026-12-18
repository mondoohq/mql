// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/providers/gitlab/connection"
)

// certificateBundle keeps only the CERTIFICATE blocks of PEM data, each
// re-encoded, so a private key pasted next to a certificate never becomes an
// argument of the certificates resource. ok is false when the data is not
// empty but holds no certificate block.
func certificateBundle(data string) (bundle string, ok bool) {
	data = strings.TrimSpace(data)
	if data == "" {
		return "", true
	}
	var out strings.Builder
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		_ = pem.Encode(&out, &pem.Block{Type: block.Type, Bytes: block.Bytes})
	}
	if out.Len() == 0 {
		return "", false
	}
	return out.String(), true
}

// certificateResources parses PEM data into network.certificate resources.
// Data that holds no certificate block is reported as malformed, not as an
// empty list, which would read as "no certificate". Empty data yields an
// empty list. A block the network provider cannot parse is skipped by it,
// so one bad certificate does not hide the rest of a chain.
func certificateResources(runtime *plugin.Runtime, data string) ([]any, error) {
	bundle, ok := certificateBundle(data)
	if !ok {
		return nil, llx.MalformedData(errors.New("certificate data holds no PEM certificate"))
	}
	if bundle == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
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

// firstCertificate parses PEM data that holds one certificate and returns
// it. It returns nil when the data holds none; the caller marks its field
// null.
func firstCertificate(runtime *plugin.Runtime, data string) (plugin.Resource, error) {
	certs, err := certificateResources(runtime, data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, nil
	}
	cert, ok := certs[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate resource type")
	}
	return cert, nil
}

// sshKeyArgs returns the algorithm and bits fields parsed from an OpenSSH
// public key. An unparseable key reports an empty algorithm and 0 bits.
func sshKeyArgs(publicKey string) (algorithm, bits *llx.RawData) {
	alg, size := sshutil.ParsePublicKey(publicKey)
	return llx.StringData(alg), llx.IntData(size)
}

// sshKeyFingerprint returns the SHA256 fingerprint of an OpenSSH public key in
// the form ssh-keygen -l prints. An unparseable key reports null.
func sshKeyFingerprint(publicKey string) *llx.RawData {
	key, ok := sshutil.ParsePublicKeyLine(publicKey)
	if !ok || key.Fingerprint == "" {
		return llx.NilData
	}
	return llx.StringData(key.Fingerprint)
}

//
// Accessors
//

type mqlGitlabSettingsInternal struct {
	// cacheExternalAuthClientCert is the PEM of the external authorization
	// client certificate, set when init read the settings.
	cacheExternalAuthClientCert string
	cacheSettingsRead           bool
}

func (s *mqlGitlabSettings) externalAuthClientCertificate() (plugin.Resource, error) {
	data := s.cacheExternalAuthClientCert
	if !s.cacheSettingsRead {
		// The settings were handed to init rather than fetched by it.
		conn := s.MqlRuntime.Connection.(*connection.GitLabConnection)
		settings, _, err := getInstanceSettings(conn.Client())
		if err != nil {
			return nil, err
		}
		data = settings.ExternalAuthClientCert
	}
	cert, err := firstCertificate(s.MqlRuntime, data)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		s.ExternalAuthClientCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

type mqlGitlabProjectPagesDomainInternal struct {
	// cachePem is the certificate chain the domain serves, as PEM.
	cachePem string
}

func (d *mqlGitlabProjectPagesDomain) certificates() ([]any, error) {
	return certificateResources(d.MqlRuntime, d.cachePem)
}

type mqlGitlabProjectAttestationSigningCertificateInternal struct {
	// cachePem is the signing certificate, as PEM.
	cachePem string
}

func (c *mqlGitlabProjectAttestationSigningCertificate) certificate() (plugin.Resource, error) {
	cert, err := firstCertificate(c.MqlRuntime, c.cachePem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
