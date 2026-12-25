// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OptionURL is the address of the EJBCA instance.
	OptionURL = "url"
	// OptionClientCertificate holds the PEM of the client certificate, with
	// the certificates of its chain when the server needs them.
	OptionClientCertificate = "client-certificate"
	// OptionCACertificate holds the PEM of the CA certificates that the
	// server's TLS certificate is verified against, in place of the system's.
	OptionCACertificate = "ca-certificate"

	// restAPIPath is where an EJBCA instance serves its REST API.
	restAPIPath = "/ejbca/ejbca-rest-api"
)

// EnvironmentClientCertificate returns the path of the client certificate
// named in the environment, or the empty string.
func EnvironmentClientCertificate() string {
	return strings.TrimSpace(os.Getenv("EJBCA_CLIENT_CERT"))
}

// EnvironmentClientKey returns the path of the client key named in the
// environment, or the empty string.
func EnvironmentClientKey() string {
	return strings.TrimSpace(os.Getenv("EJBCA_CLIENT_KEY"))
}

// EnvironmentCACertificate returns the path of the CA certificates named in
// the environment, or the empty string.
func EnvironmentCACertificate() string {
	return strings.TrimSpace(os.Getenv("EJBCA_CA_CERT"))
}

// APIRoot returns the root of the REST API for the address a user gave: a
// host, a host with a port, or a URL. A URL may already name the REST API or
// the `/ejbca` application in front of it. The second value is the host, with
// the port when the address has one, which identifies the instance.
func APIRoot(target string) (string, string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("the address of the EJBCA instance is required, for example https://ca.example.com:8443")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", "", fmt.Errorf("the address of the EJBCA instance is not a URL: %w", err)
	}
	if u.Scheme != "https" {
		// A client certificate only authenticates over TLS.
		return "", "", fmt.Errorf("the address of the EJBCA instance must use https, not %q", u.Scheme)
	}
	if u.Host == "" {
		return "", "", errors.New("the address of the EJBCA instance has no host")
	}
	path := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(path, restAPIPath):
	case strings.HasSuffix(path, "/ejbca"):
		path += "/ejbca-rest-api"
	default:
		path += restAPIPath
	}
	return "https://" + u.Host + path, u.Host, nil
}

type EjbcaConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	apiRoot string
	host    string
	client  *http.Client
}

func NewEjbcaConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*EjbcaConnection, error) {
	target := conf.Options[OptionURL]
	if target == "" {
		target = conf.Host
	}
	apiRoot, host, err := APIRoot(target)
	if err != nil {
		return nil, err
	}

	tlsConf, err := tlsConfig(conf)
	if err != nil {
		return nil, err
	}

	return &EjbcaConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		apiRoot:    apiRoot,
		host:       host,
		client: &http.Client{
			Timeout:   120 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConf, Proxy: http.ProxyFromEnvironment},
		},
	}, nil
}

// tlsConfig builds the TLS settings of a connection: the client certificate
// that logs in to EJBCA, and how the server's certificate is verified.
func tlsConfig(conf *inventory.Config) (*tls.Config, error) {
	certPEM := conf.Options[OptionClientCertificate]
	var keyPEM []byte
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_private_key && len(cred.GetSecret()) != 0 {
			keyPEM = cred.GetSecret()
		}
	}
	if strings.TrimSpace(certPEM) == "" || len(keyPEM) == 0 {
		return nil, errors.New("a client certificate and its key are required to log in to EJBCA (use --client-cert and --client-key, or set EJBCA_CLIENT_CERT and EJBCA_CLIENT_KEY)")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		return nil, fmt.Errorf("the client certificate and key cannot be used (both must be PEM, the key not encrypted): %w", err)
	}

	tlsConf := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
		// #nosec G402 -- only when the user asks for it with --insecure
		InsecureSkipVerify: conf.Insecure,
	}
	if caPEM := conf.Options[OptionCACertificate]; strings.TrimSpace(caPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("the CA certificate file holds no PEM certificate")
		}
		tlsConf.RootCAs = pool
	}
	return tlsConf, nil
}

func (c *EjbcaConnection) Name() string {
	return "ejbca"
}

func (c *EjbcaConnection) Asset() *inventory.Asset {
	return c.asset
}

// Host returns the host of the instance, with the port when the address has
// one.
func (c *EjbcaConnection) Host() string {
	return c.host
}
