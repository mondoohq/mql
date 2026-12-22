// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// A refused getCmdLineOpts must not leave a single default behind: every
// derived field carries the error, and none of them reads as false/"disabled".
func TestSetCmdLineErrorCoversEveryDerivedField(t *testing.T) {
	refusal := llx.Forbidden(errors.New("not authorized"))
	args := map[string]*llx.RawData{
		"__id":       llx.StringData("127.0.0.1:27117"),
		"version":    llx.StringData("8.0.32"),
		"gitVersion": llx.StringData("f9eb55a7"),
		"port":       llx.IntData(27117),
	}
	setCmdLineError(args, refusal)

	res := &mqlMongoInstance{}
	if err := SetAllData(res, args); err != nil {
		t.Fatalf("SetAllData: %v", err)
	}
	for name, field := range map[string]error{
		"bindIp":                res.BindIp.Error,
		"authenticationEnabled": res.AuthenticationEnabled.Error,
		"authorizationEnabled":  res.AuthorizationEnabled.Error,
		"clusterAuthMode":       res.ClusterAuthMode.Error,
		"tlsMode":               res.TlsMode.Error,
		"tlsDisabledProtocols":  res.TlsDisabledProtocols.Error,

		"tlsDisabledProtocolVersions": res.TlsDisabledProtocolVersions.Error,
		"tlsFIPSMode":                 res.TlsFIPSMode.Error,
		"javascriptEnabled":           res.JavascriptEnabled.Error,
		"auditLogDestination":         res.AuditLogDestination.Error,
		"logVerbosity":                res.LogVerbosity.Error,
		"logAppend":                   res.LogAppend.Error,

		"tlsCertificateKeyFile":                  res.TlsCertificateKeyFile.Error,
		"tlsCertificateSelector":                 res.TlsCertificateSelector.Error,
		"tlsCAFile":                              res.TlsCAFile.Error,
		"tlsCRLFile":                             res.TlsCRLFile.Error,
		"tlsClusterFile":                         res.TlsClusterFile.Error,
		"tlsClusterCertificateSelector":          res.TlsClusterCertificateSelector.Error,
		"tlsClusterCAFile":                       res.TlsClusterCAFile.Error,
		"tlsAllowConnectionsWithoutCertificates": res.TlsAllowConnectionsWithoutCertificates.Error,
		"tlsAllowInvalidCertificates":            res.TlsAllowInvalidCertificates.Error,
		"tlsAllowInvalidHostnames":               res.TlsAllowInvalidHostnames.Error,
		"encryptionEnabled":                      res.EncryptionEnabled.Error,
		"encryptionCipherMode":                   res.EncryptionCipherMode.Error,
		"encryptionKeyFile":                      res.EncryptionKeyFile.Error,
		"kmipServerNames":                        res.KmipServerNames.Error,
		"kmipKeyIdentifier":                      res.KmipKeyIdentifier.Error,
		"kmipClientCertificateFile":              res.KmipClientCertificateFile.Error,
		"kmipClientCertificateSelector":          res.KmipClientCertificateSelector.Error,
		"kmipServerCAFile":                       res.KmipServerCAFile.Error,
	} {
		if !errors.Is(field, llx.ErrForbidden) {
			t.Errorf("%s: want the refusal, got %v", name, field)
		}
	}
	if res.AuthorizationEnabled.Data || !res.AuthorizationEnabled.IsNull() {
		t.Error("authorizationEnabled must be null, not a value")
	}
	if res.Version.Error != nil || res.Version.Data != "8.0.32" || res.Port.Data != 27117 {
		t.Error("buildInfo fields and port must keep their values")
	}
}

// parsedOpts decodes a getCmdLineOpts "parsed" document the way the driver
// does.
func parsedOpts(t *testing.T, raw string) bson.M {
	t.Helper()
	var m bson.M
	mustNoError(t, bson.UnmarshalExtJSON([]byte(raw), false, &m))
	return m
}

func TestSetRuntimeParameterArgs(t *testing.T) {
	startup := func() map[string]*llx.RawData {
		return map[string]*llx.RawData{
			"tlsMode":         llx.StringData("preferTLS"),
			"clusterAuthMode": llx.StringData(""),
			"logVerbosity":    llx.IntData(1),
		}
	}
	for _, tc := range []struct {
		name        string
		params      bson.M
		tlsMode     string
		clusterAuth string
		verbosity   int64
	}{
		// Measured: MongoDB 8, 2026-12-21. Started with preferTLS, verbosity 1
		// and a keyFile, then changed with setParameter.
		{"changed at runtime", bson.M{"tlsMode": "requireTLS", "clusterAuthMode": "keyFile", "logLevel": int32(0)}, "requireTLS", "keyFile", 0},
		// Measured: the same version without TLS and internal authentication.
		{"no internal authentication", bson.M{"tlsMode": "disabled", "clusterAuthMode": "undefined", "logLevel": int32(0)}, "disabled", "", 0},
		// Synthetic: a server that knows none of the parameters.
		{"unknown parameters", bson.M{}, "preferTLS", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := startup()
			setRuntimeParameterArgs(args, tc.params)
			if got := args["tlsMode"].Value; got != tc.tlsMode {
				t.Errorf("tlsMode = %v, want %v", got, tc.tlsMode)
			}
			if got := args["clusterAuthMode"].Value; got != tc.clusterAuth {
				t.Errorf("clusterAuthMode = %v, want %v", got, tc.clusterAuth)
			}
			if got := args["logVerbosity"].Value; got != tc.verbosity {
				t.Errorf("logVerbosity = %v, want %v", got, tc.verbosity)
			}
		})
	}
}

func TestSetTLSFileArgs(t *testing.T) {
	t.Run("net.tls", func(t *testing.T) {
		// Measured: mongodb-enterprise-server 8.0 (ubuntu2204 image),
		// getCmdLineOpts on 2026-12-09, started from a config file with
		// requireTLS, a CA file and relaxed client certificate checks.
		parsed := parsedOpts(t, `{"net": {"bindIp": "*", "port": 27017, "tls": {
			"CAFile": "/tls/ca.pem",
			"allowConnectionsWithoutCertificates": true,
			"allowInvalidHostnames": true,
			"certificateKeyFile": "/tls/server.pem",
			"disabledProtocols": "TLS1_0,TLS1_1",
			"mode": "requireTLS"}}}`)
		args := map[string]*llx.RawData{}
		setTLSFileArgs(args, asMap(deepGet(parsed, "net", "tls")))
		equal(t, "/tls/server.pem", args["tlsCertificateKeyFile"].Value)
		equal(t, "/tls/ca.pem", args["tlsCAFile"].Value)
		equal(t, "", args["tlsCRLFile"].Value)
		equal(t, "", args["tlsClusterFile"].Value)
		equal(t, true, args["tlsAllowConnectionsWithoutCertificates"].Value)
		equal(t, true, args["tlsAllowInvalidHostnames"].Value)
		equal(t, false, args["tlsAllowInvalidCertificates"].Value)
	})

	t.Run("legacy net.ssl", func(t *testing.T) {
		// Synthetic: servers before 4.2 report a net.ssl block, which names
		// the server certificate PEMKeyFile. 8.0 reports a net.ssl
		// configuration file as net.tls with certificateKeyFile (measured on
		// 2026-12-09), so no scanned target showed this shape.
		ssl := bson.M{
			"mode":                       "requireSSL",
			"PEMKeyFile":                 "/etc/ssl/mongod.pem",
			"clusterFile":                "/etc/ssl/member.pem",
			"clusterCAFile":              "/etc/ssl/member-ca.pem",
			"CRLFile":                    "/etc/ssl/ca.crl",
			"allowInvalidCertificates":   true,
			"certificateSelector":        "subject=mongod",
			"clusterCertificateSelector": "thumbprint=ab01",
		}
		args := map[string]*llx.RawData{}
		setTLSFileArgs(args, ssl)
		equal(t, "/etc/ssl/mongod.pem", args["tlsCertificateKeyFile"].Value)
		equal(t, "/etc/ssl/member.pem", args["tlsClusterFile"].Value)
		equal(t, "/etc/ssl/member-ca.pem", args["tlsClusterCAFile"].Value)
		equal(t, "/etc/ssl/ca.crl", args["tlsCRLFile"].Value)
		equal(t, "subject=mongod", args["tlsCertificateSelector"].Value)
		equal(t, "thumbprint=ab01", args["tlsClusterCertificateSelector"].Value)
		equal(t, true, args["tlsAllowInvalidCertificates"].Value)
		equal(t, false, args["tlsAllowConnectionsWithoutCertificates"].Value)
	})

	t.Run("no TLS block", func(t *testing.T) {
		// Measured: the same image started without a config file reports
		// only net.bindIp.
		args := map[string]*llx.RawData{}
		setTLSFileArgs(args, nil)
		equal(t, "", args["tlsCertificateKeyFile"].Value)
		equal(t, false, args["tlsAllowInvalidCertificates"].Value)
	})
}

func TestSetTLSProtocolArgs(t *testing.T) {
	t.Run("two versions", func(t *testing.T) {
		// Measured: mongodb-enterprise-server 8.0, getCmdLineOpts on
		// 2026-12-09 (the net.tls block of TestSetTLSFileArgs).
		args := map[string]*llx.RawData{}
		setTLSProtocolArgs(args, bson.M{"disabledProtocols": "TLS1_0,TLS1_1"})
		equal(t, "TLS1_0,TLS1_1", args["tlsDisabledProtocols"].Value)
		equal(t, []any{"TLS1_0", "TLS1_1"}, args["tlsDisabledProtocolVersions"].Value)
	})

	t.Run("spaces and a trailing comma", func(t *testing.T) {
		// Synthetic: hand-written option values; no target showed this.
		args := map[string]*llx.RawData{}
		setTLSProtocolArgs(args, bson.M{"disabledProtocols": " TLS1_0 , TLS1_2,"})
		equal(t, []any{"TLS1_0", "TLS1_2"}, args["tlsDisabledProtocolVersions"].Value)
	})

	t.Run("unset", func(t *testing.T) {
		// Measured: a server started without a config file has no TLS block.
		args := map[string]*llx.RawData{}
		setTLSProtocolArgs(args, nil)
		equal(t, "", args["tlsDisabledProtocols"].Value)
		equal(t, []any{}, args["tlsDisabledProtocolVersions"].Value)
	})
}

func TestPemBundle(t *testing.T) {
	// Synthetic: DER bytes stand in for a chain; only order and framing matter.
	chain := []*x509.Certificate{{Raw: []byte{0x01}}, nil, {Raw: []byte{0x02}}, {}}
	bundle := pemBundle(chain)
	var got [][]byte
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		equal(t, "CERTIFICATE", block.Type)
		got = append(got, block.Bytes)
	}
	equal(t, [][]byte{{0x01}, {0x02}}, got)
	equal(t, "", pemBundle(nil))
}

func TestSetEncryptionArgs(t *testing.T) {
	t.Run("local key file, GCM", func(t *testing.T) {
		// Measured: mongodb-enterprise-server 8.0, getCmdLineOpts on
		// 2026-12-09 with encryption at rest and a local key file.
		parsed := parsedOpts(t, `{"security": {
			"enableEncryption": true,
			"encryptionCipherMode": "AES256-GCM",
			"encryptionKeyFile": "/tls/enc.key"}}`)
		args := map[string]*llx.RawData{}
		setEncryptionArgs(args, asMap(parsed["security"]))
		equal(t, true, args["encryptionEnabled"].Value)
		equal(t, "AES256-GCM", args["encryptionCipherMode"].Value)
		equal(t, "/tls/enc.key", args["encryptionKeyFile"].Value)
		equal(t, []any{}, args["kmipServerNames"].Value)
	})

	t.Run("default cipher mode", func(t *testing.T) {
		// Synthetic: encryption on without a mode reports the server
		// default.
		args := map[string]*llx.RawData{}
		setEncryptionArgs(args, bson.M{"enableEncryption": true})
		equal(t, "AES256-CBC", args["encryptionCipherMode"].Value)
	})

	t.Run("disabled", func(t *testing.T) {
		// Measured: no security block on a server started without options.
		args := map[string]*llx.RawData{}
		setEncryptionArgs(args, nil)
		equal(t, false, args["encryptionEnabled"].Value)
		equal(t, "", args["encryptionCipherMode"].Value)
	})

	t.Run("KMIP", func(t *testing.T) {
		// Synthetic: security.kmip as documented for MongoDB Enterprise; no
		// KMIP server was available.
		args := map[string]*llx.RawData{}
		setEncryptionArgs(args, bson.M{
			"enableEncryption": true,
			"kmip": bson.M{
				"serverName":                "kmip1.example.com, kmip2.example.com,",
				"keyIdentifier":             "key-1",
				"clientCertificateFile":     "/etc/kmip/client.pem",
				"clientCertificateSelector": "subject=mongod",
				"serverCAFile":              "/etc/kmip/ca.pem",
			},
		})
		equal(t, []any{"kmip1.example.com", "kmip2.example.com"}, args["kmipServerNames"].Value)
		equal(t, "key-1", args["kmipKeyIdentifier"].Value)
		equal(t, "/etc/kmip/client.pem", args["kmipClientCertificateFile"].Value)
		equal(t, "subject=mongod", args["kmipClientCertificateSelector"].Value)
		equal(t, "/etc/kmip/ca.pem", args["kmipServerCAFile"].Value)
		equal(t, "", args["encryptionKeyFile"].Value)
	})
}

// instanceWithParams returns an instance whose getParameter answer is
// already cached, so the typed parameter fields read it without a server.
func instanceWithParams(params bson.M, err error) *mqlMongoInstance {
	r := &mqlMongoInstance{}
	r.params = params
	r.paramsErr = err
	r.paramsFetched = true
	return r
}

func TestTypedParameters(t *testing.T) {
	// Measured: getParameter '*' on mongodb-enterprise-server 8.0 on
	// 2026-12-09, with opensslCipherConfig, opensslCipherSuiteConfig and
	// authenticationMechanisms set through setParameter.
	var params bson.M
	mustNoError(t, bson.UnmarshalExtJSON([]byte(`{
		"opensslCipherConfig": "HIGH:!aNULL:!MD5",
		"opensslCipherSuiteConfig": "TLS_AES_256_GCM_SHA384",
		"opensslDiffieHellmanParameters": "",
		"authenticationMechanisms": ["SCRAM-SHA-256", "MONGODB-X509"],
		"scramIterationCount": {"$numberInt": "10000"},
		"scramSHA256IterationCount": {"$numberInt": "15000"}
	}`), false, &params))
	r := instanceWithParams(params, nil)

	got, err := r.opensslCipherConfig()
	mustNoError(t, err)
	equal(t, "HIGH:!aNULL:!MD5", got)
	got, err = r.opensslCipherSuiteConfig()
	mustNoError(t, err)
	equal(t, "TLS_AES_256_GCM_SHA384", got)
	got, err = r.opensslDiffieHellmanParameters()
	mustNoError(t, err)
	equal(t, "", got)
	if r.OpensslDiffieHellmanParameters.IsNull() {
		t.Error("an empty value is a value, not null")
	}

	mechs, err := r.authenticationMechanisms()
	mustNoError(t, err)
	equal(t, []any{"SCRAM-SHA-256", "MONGODB-X509"}, mechs)

	n, err := r.scramIterationCount()
	mustNoError(t, err)
	equal(t, int64(10000), n)
	n, err = r.scramSHA256IterationCount()
	mustNoError(t, err)
	equal(t, int64(15000), n)
}

func TestTypedParametersAbsent(t *testing.T) {
	// Synthetic: a build without OpenSSL (Windows, macOS) has no openssl*
	// parameters; no such server was scanned.
	r := instanceWithParams(bson.M{"authenticationMechanisms": "SCRAM-SHA-256,PLAIN"}, nil)
	_, err := r.opensslCipherConfig()
	mustNoError(t, err)
	equal(t, plugin.StateIsSet|plugin.StateIsNull, r.OpensslCipherConfig.State)
	_, err = r.scramSHA256IterationCount()
	mustNoError(t, err)
	equal(t, plugin.StateIsSet|plugin.StateIsNull, r.ScramSHA256IterationCount.State)

	mechs, err := r.authenticationMechanisms()
	mustNoError(t, err)
	equal(t, []any{"SCRAM-SHA-256", "PLAIN"}, mechs)
}

func TestTypedParametersRefused(t *testing.T) {
	refusal := llx.Forbidden(errors.New("not authorized on admin to execute command getParameter"))
	r := instanceWithParams(nil, refusal)
	_, err := r.opensslCipherConfig()
	errorIs(t, err, llx.ErrForbidden)
	_, err = r.authenticationMechanisms()
	errorIs(t, err, llx.ErrForbidden)
	_, err = r.scramIterationCount()
	errorIs(t, err, llx.ErrForbidden)
}

func mustNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func equal(t *testing.T, want, got any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Errorf("want %#v, got %#v", want, got)
	}
}

func errorIs(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Errorf("want %v, got %v", target, err)
	}
}

func TestEditionOf(t *testing.T) {
	for _, tc := range []struct {
		name      string
		buildInfo bson.M
		want      any
	}{
		// Measured: mongo:8 container, 2026-12-22.
		{"community", bson.M{"modules": bson.A{}}, "community"},
		// Synthetic: the documented answers of the other builds; no target
		// showed them.
		{"enterprise", bson.M{"modules": bson.A{"enterprise"}}, "enterprise"},
		{"percona", bson.M{"modules": bson.A{}, "psmdbVersion": "8.0.4-1"}, "percona"},
		{"ferretdb", bson.M{"modules": bson.A{}, "ferretdb": bson.D{{Key: "version", Value: "v2.0.0"}}}, nil},
		{"ferretdb 1", bson.M{"modules": bson.A{}, "ferretdbVersion": "v1.24.0"}, nil},
		{"modules not reported", bson.M{"version": "5.0.0"}, nil},
	} {
		if got := editionOf(tc.buildInfo).Value; got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
