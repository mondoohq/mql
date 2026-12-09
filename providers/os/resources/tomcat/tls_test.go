// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tomcat

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnectorTLSFiles(t *testing.T) {
	paths := Paths{Home: "/usr/local/tomcat", Base: "/usr/local/tomcat"}

	// Measured: tomcat:10.1-jdk21 image, 2026-12-09. Tomcat started with this
	// connector and logged the keystore conf/localhost.jks, the certificate
	// /usr/local/tomcat/conf/ec.crt and the trust store conf/trust.jks.
	srv, err := ParseServerXML([]byte(`<Server port="8005" shutdown="SHUTDOWN"><Service name="Catalina">
  <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
    <SSLHostConfig truststoreFile="conf/trust.jks" truststorePassword="changeit" caCertificateFile="${catalina.base}/conf/ca.pem" certificateVerification="optional">
      <Certificate certificateKeystoreFile="conf/localhost.jks" certificateKeystorePassword="changeit" type="RSA" />
      <Certificate certificateFile="${catalina.base}/conf/ec.crt" certificateKeyFile="conf/ec.key" type="EC" />
    </SSLHostConfig>
  </Connector>
</Service></Server>`), paths)
	require.NoError(t, err)
	require.Len(t, srv.Services, 1)
	require.Len(t, srv.Services[0].Connectors, 1)

	files := ConnectorTLSFiles(srv.Services[0].Connectors[0], paths)
	assert.Equal(t, TLSFiles{
		Certificates:   []string{"/usr/local/tomcat/conf/ec.crt"},
		Keystores:      []string{"/usr/local/tomcat/conf/localhost.jks"},
		Truststores:    []string{"/usr/local/tomcat/conf/trust.jks"},
		CACertificates: []string{"/usr/local/tomcat/conf/ca.pem"},
	}, files)

	// Synthetic: the Tomcat 8.5 connector attributes, a URL and an unknown
	// expression; no target showed these.
	legacy := Connector{Params: map[string]string{
		"keystoreFile":         "/etc/tomcat/keystore.jks",
		"SSLCertificateFile":   "conf/server.pem",
		"truststoreFile":       "file:/etc/tomcat/trust.jks",
		"sslcacertificatefile": "${custom.dir}/ca.pem",
	}}
	assert.Equal(t, TLSFiles{
		Certificates: []string{"/usr/local/tomcat/conf/server.pem"},
		Keystores:    []string{"/etc/tomcat/keystore.jks"},
	}, ConnectorTLSFiles(legacy, paths))

	// Synthetic: a plain HTTP connector reads no TLS files.
	assert.Equal(t, TLSFiles{}, ConnectorTLSFiles(Connector{Params: map[string]string{"port": "8080"}}, paths))
}
