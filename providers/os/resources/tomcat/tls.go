// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tomcat

import (
	"path"
	"strings"
)

// TLSFiles are the key and trust material files a connector reads, resolved
// to absolute paths, in configuration order.
type TLSFiles struct {
	// Certificates are PEM certificate and chain files.
	Certificates []string
	// Keystores are Java keystores holding the connector's key and certificate.
	Keystores []string
	// Truststores are Java keystores client certificates are verified against.
	Truststores []string
	// CACertificates are PEM files client certificates are verified against.
	CACertificates []string
}

// ConnectorTLSFiles returns the TLS files a connector reads: those its
// <SSLHostConfig> and <Certificate> children name, and the attributes Tomcat
// 8.5 and earlier read from the <Connector> itself. A relative path is read
// from CATALINA_BASE, as Tomcat does. A value Tomcat reads as a URL
// (`file:`, `http:`, `jar:`) or that still holds an unexpanded `${...}`
// expression is left out, since the configuration alone does not name its
// file. Tomcat's fallback keystore, `.keystore` in the home directory of the
// account it runs as, is not reported.
func ConnectorTLSFiles(c Connector, paths Paths) TLSFiles {
	var res TLSFiles
	add := func(list *[]string, value string) {
		if p := resolveTLSPath(value, paths); p != "" {
			*list = append(*list, p)
		}
	}

	for _, host := range c.SSLHostConfigs {
		hostAttrs := stringAttrs(host)
		certs, _ := host["certificates"].([]any)
		for _, raw := range certs {
			cert, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			attrs := stringAttrs(cert)
			add(&res.Certificates, attr(attrs, "certificateFile"))
			add(&res.Certificates, attr(attrs, "certificateChainFile"))
			add(&res.Keystores, attr(attrs, "certificateKeystoreFile"))
		}
		// SSLHostConfig also accepts the <Certificate> attributes directly
		// for its single implicit certificate.
		add(&res.Certificates, attr(hostAttrs, "certificateFile"))
		add(&res.Certificates, attr(hostAttrs, "certificateChainFile"))
		add(&res.Keystores, attr(hostAttrs, "certificateKeystoreFile"))
		add(&res.Truststores, attr(hostAttrs, "truststoreFile"))
		add(&res.CACertificates, attr(hostAttrs, "caCertificateFile"))
	}

	add(&res.Certificates, attr(c.Params, "SSLCertificateFile"))
	add(&res.Certificates, attr(c.Params, "SSLCertificateChainFile"))
	add(&res.Keystores, attr(c.Params, "keystoreFile"))
	add(&res.Truststores, attr(c.Params, "truststoreFile"))
	add(&res.CACertificates, attr(c.Params, "SSLCACertificateFile"))
	return res
}

func stringAttrs(m map[string]any) map[string]string {
	res := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			res[k] = s
		}
	}
	return res
}

// attr reads an attribute without regard to case: Tomcat matches attribute
// names to its setters that way.
func attr(attrs map[string]string, name string) string {
	if v, ok := attrs[name]; ok {
		return v
	}
	for k, v := range attrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func resolveTLSPath(value string, paths Paths) string {
	value = strings.TrimSpace(paths.Expand(value))
	if value == "" || strings.Contains(value, "${") || (strings.Contains(value, ":") && !isWindowsPath(value)) {
		return ""
	}
	value = strings.ReplaceAll(value, "\\", "/")
	if path.IsAbs(value) || isWindowsPath(value) {
		return path.Clean(value)
	}
	if paths.Base == "" {
		return ""
	}
	return path.Join(paths.Base, value)
}

// isWindowsPath reports whether value starts with a drive letter.
func isWindowsPath(value string) bool {
	return len(value) >= 3 && value[1] == ':' && (value[2] == '\\' || value[2] == '/') &&
		((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z'))
}
