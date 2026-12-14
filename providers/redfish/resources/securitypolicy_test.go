// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Measured: DMTF Redfish-Mockup-Server public-rackmount1
// (SecurityPolicy.v1_0_1), fetched 2026-12-09, with Name, Description,
// Status, and the copyright notice left out. The mockup links the client
// trust store under the TLS/Server path and the server trust store under
// TLS/Client, as published.
const mockupSecurityPolicy = `{
  "OverrideParentManager": true,
  "SPDM": {
    "Enabled": true,
    "SecureSessionEnabled": true,
    "VerifyCertificate": true,
    "TrustedCertificates": {
      "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/SPDM/TrustedCertificates"
    },
    "RevokedCertificates": {
      "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/SPDM/RevokedCertificates"
    },
    "Allowed": {
      "Versions": [
        "ALL"
      ],
      "Algorithms": {
        "AEAD": [
          "AES-GCM-256",
          "AES-GCM-128"
        ],
        "BaseAsym": [
          "TPM_ALG_RSASSA_2048",
          "TPM_ALG_ECDSA_ECC_NIST_P384",
          "TPM_ALG_SM2_ECC_SM2_P256"
        ],
        "BaseHash": [
          "TPM_ALG_SHA_512",
          "TPM_ALG_SHA3_512"
        ]
      }
    },
    "Denied": {
      "Versions": [
        "NONE"
      ],
      "Algorithms": {
        "AEAD": [],
        "BaseAsym": [
          "EdDSA ed25519"
        ],
        "BaseHash": [
          "TPM_ALG_SHA_256"
        ]
      }
    },
    "AllowExtendedAlgorithms": false
  },
  "TLS": {
    "Client": {
      "VerifyCertificate": true,
      "TrustedCertificates": {
        "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Server/TrustedCertificates"
      },
      "RevokedCertificates": {
        "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Server/RevokedCertificates"
      },
      "Allowed": {
        "Versions": [
          "1.2",
          "1.3"
        ],
        "Algorithms": {
          "CipherSuites": [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA384"
          ],
          "SignatureAlgorithms": []
        }
      },
      "Denied": {
        "Versions": [
          "1.1"
        ],
        "Algorithms": {
          "CipherSuites": [],
          "SignatureAlgorithms": [
            "rsa_pkcs1_sha1",
            "ecdsa_sha1"
          ]
        }
      }
    },
    "Server": {
      "VerifyCertificate": false,
      "TrustedCertificates": {
        "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Client/TrustedCertificates"
      },
      "RevokedCertificates": {
        "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Client/RevokedCertificates"
      },
      "Allowed": {
        "Versions": [
          "1.3"
        ],
        "Algorithms": {
          "CipherSuites": [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA384"
          ],
          "SignatureAlgorithms": []
        }
      },
      "Denied": {
        "Versions": [
          "1.1",
          "1.2"
        ],
        "Algorithms": {
          "CipherSuites": [],
          "SignatureAlgorithms": [
            "rsa_pkcs1_sha1",
            "ecdsa_sha1"
          ]
        }
      }
    }
  },
  "@odata.id": "/redfish/v1/Managers/BMC/SecurityPolicy"
}`

// stringList returns the values of a string list argument, failing the test
// when the argument is not one.
func stringList(t *testing.T, args map[string]*llx.RawData, field string) []any {
	t.Helper()
	got := args[field]
	if got == nil || got.Type != types.Array(types.String) {
		t.Fatalf("%s = %v, want a string list", field, got)
	}
	values, ok := got.Value.([]any)
	if !ok {
		t.Fatalf("%s = %v, want a string list", field, got)
	}
	return values
}

func equalList(got []any, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestSecurityPolicyArgsMockup(t *testing.T) {
	sp, err := parseSecurityPolicy([]byte(mockupSecurityPolicy))
	if err != nil {
		t.Fatalf("parseSecurityPolicy() error = %v", err)
	}
	args := securityPolicyArgs("/redfish/v1/Managers/BMC/SecurityPolicy", sp)

	wantBools := map[string]bool{
		"overrideParentManager":       true,
		"tlsServerVerifyCertificate":  false,
		"tlsClientVerifyCertificate":  true,
		"spdmEnabled":                 true,
		"spdmSecureSessionEnabled":    true,
		"spdmVerifyCertificate":       true,
		"spdmAllowExtendedAlgorithms": false,
	}
	for field, want := range wantBools {
		if got := args[field]; got == nil || got.Value != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}

	wantLists := map[string][]string{
		"tlsServerAllowedVersions":            {"1.3"},
		"tlsServerDeniedVersions":             {"1.1", "1.2"},
		"tlsServerAllowedCipherSuites":        {"TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA384"},
		"tlsServerDeniedCipherSuites":         {},
		"tlsServerAllowedSignatureAlgorithms": {},
		"tlsServerDeniedSignatureAlgorithms":  {"rsa_pkcs1_sha1", "ecdsa_sha1"},
		"tlsClientAllowedVersions":            {"1.2", "1.3"},
		"tlsClientDeniedVersions":             {"1.1"},
		"tlsClientDeniedSignatureAlgorithms":  {"rsa_pkcs1_sha1", "ecdsa_sha1"},
		"spdmAllowedVersions":                 {"ALL"},
		"spdmDeniedVersions":                  {"NONE"},
		"spdmAllowedAeadAlgorithms":           {"AES-GCM-256", "AES-GCM-128"},
		"spdmDeniedAeadAlgorithms":            {},
		"spdmAllowedBaseAsymAlgorithms":       {"TPM_ALG_RSASSA_2048", "TPM_ALG_ECDSA_ECC_NIST_P384", "TPM_ALG_SM2_ECC_SM2_P256"},
		"spdmDeniedBaseAsymAlgorithms":        {"EdDSA ed25519"},
		"spdmAllowedBaseHashAlgorithms":       {"TPM_ALG_SHA_512", "TPM_ALG_SHA3_512"},
		"spdmDeniedBaseHashAlgorithms":        {"TPM_ALG_SHA_256"},
	}
	for field, want := range wantLists {
		if got := stringList(t, args, field); !equalList(got, want...) {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}

	server, client, spdm := sp.trustedCertificatesLinks()
	if server != "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Client/TrustedCertificates" {
		t.Errorf("TLS server trusted certificates link = %q", server)
	}
	if client != "/redfish/v1/Managers/BMC/SecurityPolicy/TLS/Server/TrustedCertificates" {
		t.Errorf("TLS client trusted certificates link = %q", client)
	}
	if spdm != "/redfish/v1/Managers/BMC/SecurityPolicy/SPDM/TrustedCertificates" {
		t.Errorf("SPDM trusted certificates link = %q", spdm)
	}
}

func TestSecurityPolicyArgsUnreported(t *testing.T) {
	// Synthetic: a policy that reports only the TLS server versions; no
	// target showed this.
	sp, err := parseSecurityPolicy([]byte(`{"TLS": {"Server": {"Allowed": {"Versions": ["1.2", "1.3"]}}}}`))
	if err != nil {
		t.Fatalf("parseSecurityPolicy() error = %v", err)
	}
	args := securityPolicyArgs("sp", sp)

	if got := stringList(t, args, "tlsServerAllowedVersions"); !equalList(got, "1.2", "1.3") {
		t.Errorf("tlsServerAllowedVersions = %v, want [1.2 1.3]", got)
	}
	// Every property the controller leaves out is null, never false or an
	// empty list: an empty list means every value.
	for field, got := range args {
		if field == "__id" || field == "tlsServerAllowedVersions" {
			continue
		}
		if got != llx.NilData {
			t.Errorf("%s = %v, want null", field, got)
		}
	}

	server, client, spdm := sp.trustedCertificatesLinks()
	if server != "" || client != "" || spdm != "" {
		t.Errorf("trusted certificate links = %q, %q, %q, want none", server, client, spdm)
	}
}

func TestSecurityPolicyArgsCoversEveryField(t *testing.T) {
	// Synthetic: an empty policy document; no target showed this.
	sp, err := parseSecurityPolicy([]byte(`{}`))
	if err != nil {
		t.Fatalf("parseSecurityPolicy() error = %v", err)
	}
	args := securityPolicyArgs("sp", sp)
	// Every static field of redfish.securityPolicy plus __id. A missing key
	// leaves the field unset, which the runtime reports as an error.
	const want = 1 + 1 + 7 + 7 + 4 + 8
	if len(args) != want {
		t.Errorf("securityPolicyArgs() set %d fields, want %d", len(args), want)
	}
}

func TestParseSecurityPolicyMalformed(t *testing.T) {
	if _, err := parseSecurityPolicy([]byte(`{"TLS": [`)); err == nil {
		t.Error("parseSecurityPolicy() accepted malformed input")
	}
}
