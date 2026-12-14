// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"fmt"
	"regexp"
	"strings"
)

// SslCertificateDir is where EOS keeps the files of the `certificate:`
// filesystem that ssl profiles name.
const SslCertificateDir = "/persist/secure/ssl/certs/"

// SslProfile is one `ssl profile <name>` block under `management security`.
type SslProfile struct {
	Name string
	// TlsVersions are the versions of `tls versions`, for example "1.2".
	// Empty when the profile does not set them.
	TlsVersions []string
	// CipherList is the OpenSSL cipher string for TLS 1.2 and earlier, from
	// `cipher-list` or `cipher v1.0`.
	CipherList string
	// Tls13CipherSuites are the TLS 1.3 suites of `cipher v1.3`.
	Tls13CipherSuites []string
	FipsRestrictions  bool
	// CertificateFile and KeyFile come from `certificate <file> key <file>`.
	CertificateFile string
	KeyFile         string
	// TrustedCertificateFiles and ChainCertificateFiles hold one entry per
	// `trust certificate` and `chain certificate` line, in config order.
	TrustedCertificateFiles []string
	ChainCertificateFiles   []string
	// CrlFiles hold one entry per `crl` line.
	CrlFiles []string
}

// ParseSslProfiles reads every `ssl profile` block from the `management
// security` section of a running-config, in config order.
func ParseSslProfiles(runningConfig string) []SslProfile {
	res := []SslProfile{}
	body := SectionBody(runningConfig, "management security")
	if body == "" {
		return res
	}
	eachSubBlock(body, func(line, block string) {
		name, ok := strings.CutPrefix(line, "ssl profile ")
		if !ok {
			return
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		res = append(res, parseSslProfileBlock(name, block))
	})
	return res
}

func parseSslProfileBlock(name, block string) SslProfile {
	p := SslProfile{
		Name:                    name,
		TlsVersions:             []string{},
		Tls13CipherSuites:       []string{},
		TrustedCertificateFiles: []string{},
		ChainCertificateFiles:   []string{},
		CrlFiles:                []string{},
	}
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch {
		case len(fields) >= 3 && fields[0] == "tls" && fields[1] == "versions":
			p.TlsVersions = append([]string{}, fields[2:]...)
		case len(fields) >= 2 && fields[0] == "cipher-list":
			p.CipherList = strings.Join(fields[1:], " ")
		case len(fields) >= 3 && fields[0] == "cipher" && fields[1] == "v1.0":
			p.CipherList = strings.Join(fields[2:], " ")
		case len(fields) >= 3 && fields[0] == "cipher" && fields[1] == "v1.3":
			p.Tls13CipherSuites = splitCipherSuites(strings.Join(fields[2:], " "))
		case line == "fips restrictions":
			p.FipsRestrictions = true
		case len(fields) >= 4 && fields[0] == "certificate" && fields[2] == "key":
			p.CertificateFile = fields[1]
			p.KeyFile = fields[3]
		case len(fields) == 3 && fields[0] == "trust" && fields[1] == "certificate" && fields[2] != "requirement":
			p.TrustedCertificateFiles = append(p.TrustedCertificateFiles, fields[2])
		case len(fields) == 3 && fields[0] == "chain" && fields[1] == "certificate" && fields[2] != "requirement":
			p.ChainCertificateFiles = append(p.ChainCertificateFiles, fields[2])
		case len(fields) == 2 && fields[0] == "crl":
			p.CrlFiles = append(p.CrlFiles, fields[1])
		}
	}
	return p
}

// splitCipherSuites splits an OpenSSL ciphersuites string, which separates
// suites with colons, and tolerates spaces between them.
func splitCipherSuites(s string) []string {
	res := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == ' ' }) {
		if f != "" {
			res = append(res, f)
		}
	}
	return res
}

// EapiSslProfile returns the ssl profile `management api http-commands`
// binds with `protocol https ssl profile <name>`, or "" when it binds none.
func EapiSslProfile(runningConfig string) string {
	body := SectionBody(runningConfig, "management api http-commands")
	if body == "" {
		return ""
	}
	name := ""
	eachSubBlock(body, func(line, _ string) {
		if rest, ok := strings.CutPrefix(line, "protocol https ssl profile "); ok {
			name = strings.TrimSpace(rest)
		}
	})
	return name
}

var certificateFileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// SslCertificate returns the PEM text of a file in the `certificate:`
// filesystem. No show command prints the certificate itself, so this reads
// the file through the `bash` command, like SshdConfig. It fails where command
// authorization denies `bash`. The name comes from the running-config and
// goes into a shell command, so anything but a plain file name is refused.
func (eos *Eos) SslCertificate(name string) (string, error) {
	if !certificateFileName.MatchString(name) {
		return "", fmt.Errorf("refusing to read certificate file %q: not a plain file name", name)
	}
	path := SslCertificateDir + name
	res, err := eos.node.RunCommands([]string{"bash timeout 10 cat " + path}, "text")
	if err != nil {
		return "", fmt.Errorf("could not read %s: %w", path, err)
	}
	if len(res.Result) == 0 {
		return "", fmt.Errorf("could not read %s: empty response", path)
	}
	out, ok := res.Result[0]["output"].(string)
	if !ok || strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("could not read %s: response carried no output", path)
	}
	if !strings.Contains(out, "-----BEGIN CERTIFICATE-----") {
		first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return "", fmt.Errorf("could not read %s: %s", path, first)
	}
	return out, nil
}
