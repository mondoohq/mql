// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"slices"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mongo/connection"
	"go.mondoo.com/mql/types"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// initMongoInstance fetches the server's version and command-line options once
// and populates the instance's scalar fields. getCmdLineOpts only reports
// options that were explicitly set, so absent values fall back to MongoDB's
// documented defaults (auth disabled, javascript enabled, TLS disabled).
func initMongoInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}

	conn := mongoConnection(runtime)
	serverID := conn.ServerID()

	var buildInfo bson.M
	if err := conn.RunAdminCommand(bson.D{{Key: "buildInfo", Value: 1}}, &buildInfo); err != nil {
		return nil, nil, err
	}

	var cmdLine bson.M
	// Everything but the version comes from getCmdLineOpts. When it is
	// refused, those fields carry the error instead of the defaults below: a
	// default would report auth and TLS as disabled on a server that enforces
	// both.
	cmdLineErr := conn.RunAdminCommand(bson.D{{Key: "getCmdLineOpts", Value: 1}}, &cmdLine)
	parsed := asMap(deepGet(cmdLine, "parsed"))

	// TLS block lives under net.tls (7.x) or net.ssl (legacy).
	tls := asMap(deepGet(parsed, "net", "tls"))
	if tls == nil {
		tls = asMap(deepGet(parsed, "net", "ssl"))
	}
	tlsMode := toStr(tls["mode"])
	if tlsMode == "" {
		tlsMode = "disabled"
	}

	authEnabled := authEnforced(parsed)

	// javascriptEnabled defaults to true when unset.
	jsEnabled := true
	if v := deepGet(parsed, "security", "javascriptEnabled"); v != nil {
		jsEnabled = toBool(v)
	}

	// getCmdLineOpts only reports explicitly-set options, and may be unauthorized
	// entirely, so fall back to the values the connection already knows.
	port := toInt(deepGet(parsed, "net", "port"))
	if port == 0 {
		port = int64(conn.Port())
	}
	bindIp := toStr(deepGet(parsed, "net", "bindIp"))
	if bindIp == "" {
		// Unset means the server default, localhost only (MongoDB 3.6+). The
		// host this scan connected through says nothing about what the server
		// binds to. --bind_ip_all is reported as bindIp "*".
		bindIp = "localhost"
	}

	args["__id"] = llx.StringData(serverID)
	args["version"] = llx.StringData(toStr(buildInfo["version"]))
	args["gitVersion"] = llx.StringData(toStr(buildInfo["gitVersion"]))
	args["edition"] = editionOf(buildInfo)
	args["port"] = llx.IntData(port)
	args["bindIp"] = llx.StringData(bindIp)
	args["authenticationEnabled"] = llx.BoolData(authEnabled)
	args["authorizationEnabled"] = llx.BoolData(authEnabled)
	args["clusterAuthMode"] = llx.StringData(toStr(deepGet(parsed, "security", "clusterAuthMode")))
	args["tlsMode"] = llx.StringData(tlsMode)
	setTLSProtocolArgs(args, tls)
	args["tlsFIPSMode"] = llx.BoolData(toBool(tls["FIPSMode"]))
	setTLSFileArgs(args, tls)
	setEncryptionArgs(args, asMap(deepGet(parsed, "security")))
	args["javascriptEnabled"] = llx.BoolData(jsEnabled)
	args["auditLogDestination"] = llx.StringData(toStr(deepGet(parsed, "auditLog", "destination")))
	args["logVerbosity"] = llx.IntData(toInt(deepGet(parsed, "systemLog", "verbosity")))
	// logAppend is not a runtime parameter, so getCmdLineOpts is the only
	// source; absent means the server default, which replaces the log file.
	args["logAppend"] = llx.BoolData(toBool(deepGet(parsed, "systemLog", "logAppend")))

	// Not gated on plugin.StructuredErrors: the opt-in keeps a v13 null or
	// empty, and these fields never were one. They reported the defaults
	// above as facts, which states the opposite of a hardened server's
	// posture, so there is no v13 answer worth keeping.
	if cmdLineErr != nil {
		setCmdLineError(args, classifyRefusal(cmdLineErr, "getCmdLineOpts"))
	}

	// A refused or unknown parameter leaves the startup options in place.
	var runtimeParams bson.M
	if err := conn.RunAdminCommand(bson.D{
		{Key: "getParameter", Value: 1},
		{Key: "tlsMode", Value: 1},
		{Key: "clusterAuthMode", Value: 1},
		{Key: "logLevel", Value: 1},
	}, &runtimeParams); err == nil {
		setRuntimeParameterArgs(args, runtimeParams)
	}
	return args, nil, nil
}

// editionOf reads the edition of the build from buildInfo. An enterprise build
// lists the enterprise module, and a community build an empty list. Percona's
// build lists none either but names its own version. FerretDB answers like a
// community build, so it is told apart by the key only it adds.
func editionOf(buildInfo bson.M) *llx.RawData {
	for _, key := range []string{"ferretdb", "ferretdbVersion"} {
		if _, ok := buildInfo[key]; ok {
			return llx.NilData
		}
	}
	if toStr(buildInfo["psmdbVersion"]) != "" {
		return llx.StringData("percona")
	}
	if _, ok := buildInfo["modules"]; !ok {
		return llx.NilData
	}
	if slices.Contains(asArray(buildInfo["modules"]), any("enterprise")) {
		return llx.StringData("enterprise")
	}
	return llx.StringData("community")
}

// setRuntimeParameterArgs replaces the settings that setParameter can change on
// a running server with the value in force. getCmdLineOpts keeps reporting what
// the server was started with, so after a rolling upgrade to requireTLS it
// still says preferTLS.
func setRuntimeParameterArgs(args map[string]*llx.RawData, params bson.M) {
	if v := toStr(params["tlsMode"]); v != "" {
		args["tlsMode"] = llx.StringData(v)
	}
	switch v := toStr(params["clusterAuthMode"]); v {
	case "":
	case "undefined":
		// no internal authentication
		args["clusterAuthMode"] = llx.StringData("")
	default:
		args["clusterAuthMode"] = llx.StringData(v)
	}
	if v, ok := params["logLevel"]; ok {
		args["logVerbosity"] = llx.IntData(toInt(v))
	}
}

// cmdLineFields are the instance fields read from getCmdLineOpts, with their
// types. port is not among them: it falls back to the port the connection
// reached, which is a fact rather than a default.
var cmdLineFields = map[string]types.Type{
	"bindIp":                types.String,
	"authenticationEnabled": types.Bool,
	"authorizationEnabled":  types.Bool,
	"clusterAuthMode":       types.String,
	"tlsMode":               types.String,
	"tlsDisabledProtocols":  types.String,

	"tlsDisabledProtocolVersions": types.Array(types.String),
	"tlsFIPSMode":                 types.Bool,
	"javascriptEnabled":           types.Bool,
	"auditLogDestination":         types.String,
	"logVerbosity":                types.Int,
	"logAppend":                   types.Bool,

	"tlsCertificateKeyFile":                  types.String,
	"tlsCertificateSelector":                 types.String,
	"tlsCAFile":                              types.String,
	"tlsCRLFile":                             types.String,
	"tlsClusterFile":                         types.String,
	"tlsClusterCertificateSelector":          types.String,
	"tlsClusterCAFile":                       types.String,
	"tlsAllowConnectionsWithoutCertificates": types.Bool,
	"tlsAllowInvalidCertificates":            types.Bool,
	"tlsAllowInvalidHostnames":               types.Bool,

	"encryptionEnabled":             types.Bool,
	"encryptionCipherMode":          types.String,
	"encryptionKeyFile":             types.String,
	"kmipServerNames":               types.Array(types.String),
	"kmipKeyIdentifier":             types.String,
	"kmipClientCertificateFile":     types.String,
	"kmipClientCertificateSelector": types.String,
	"kmipServerCAFile":              types.String,
}

// setTLSProtocolArgs sets the disabled protocol fields from the net.tls (or
// legacy net.ssl) block of getCmdLineOpts: the option as written, and split
// into its comma-separated versions.
func setTLSProtocolArgs(args map[string]*llx.RawData, tls bson.M) {
	disabled := toStr(tls["disabledProtocols"])
	args["tlsDisabledProtocols"] = llx.StringData(disabled)
	args["tlsDisabledProtocolVersions"] = llx.ArrayData(splitList(disabled), types.String)
}

// setTLSFileArgs sets the certificate, CA and validation fields from the
// net.tls (or legacy net.ssl) block of getCmdLineOpts. The legacy block names
// the server certificate PEMKeyFile; every other key is spelled the same in
// both.
func setTLSFileArgs(args map[string]*llx.RawData, tls bson.M) {
	keyFile := toStr(tls["certificateKeyFile"])
	if keyFile == "" {
		keyFile = toStr(tls["PEMKeyFile"])
	}
	args["tlsCertificateKeyFile"] = llx.StringData(keyFile)
	args["tlsCertificateSelector"] = llx.StringData(toStr(tls["certificateSelector"]))
	args["tlsCAFile"] = llx.StringData(toStr(tls["CAFile"]))
	args["tlsCRLFile"] = llx.StringData(toStr(tls["CRLFile"]))
	args["tlsClusterFile"] = llx.StringData(toStr(tls["clusterFile"]))
	args["tlsClusterCertificateSelector"] = llx.StringData(toStr(tls["clusterCertificateSelector"]))
	args["tlsClusterCAFile"] = llx.StringData(toStr(tls["clusterCAFile"]))
	args["tlsAllowConnectionsWithoutCertificates"] = llx.BoolData(toBool(tls["allowConnectionsWithoutCertificates"]))
	args["tlsAllowInvalidCertificates"] = llx.BoolData(toBool(tls["allowInvalidCertificates"]))
	args["tlsAllowInvalidHostnames"] = llx.BoolData(toBool(tls["allowInvalidHostnames"]))
}

// defaultEncryptionCipherMode is the cipher the server uses for encryption at
// rest when security.encryptionCipherMode is unset.
const defaultEncryptionCipherMode = "AES256-CBC"

// setEncryptionArgs sets the encryption-at-rest and KMIP fields from the
// security block of getCmdLineOpts.
func setEncryptionArgs(args map[string]*llx.RawData, security bson.M) {
	enabled := toBool(security["enableEncryption"])
	mode := toStr(security["encryptionCipherMode"])
	if enabled && mode == "" {
		mode = defaultEncryptionCipherMode
	}
	args["encryptionEnabled"] = llx.BoolData(enabled)
	args["encryptionCipherMode"] = llx.StringData(mode)
	args["encryptionKeyFile"] = llx.StringData(toStr(security["encryptionKeyFile"]))

	kmip := asMap(security["kmip"])
	args["kmipServerNames"] = llx.ArrayData(splitList(toStr(kmip["serverName"])), types.String)
	args["kmipKeyIdentifier"] = llx.StringData(toStr(kmip["keyIdentifier"]))
	args["kmipClientCertificateFile"] = llx.StringData(toStr(kmip["clientCertificateFile"]))
	args["kmipClientCertificateSelector"] = llx.StringData(toStr(kmip["clientCertificateSelector"]))
	args["kmipServerCAFile"] = llx.StringData(toStr(kmip["serverCAFile"]))
}

// splitList splits a comma-separated option value, dropping blanks.
func splitList(s string) []any {
	out := []any{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// setCmdLineError replaces every getCmdLineOpts-derived field with err.
func setCmdLineError(args map[string]*llx.RawData, err error) {
	for name, typ := range cmdLineFields {
		args[name] = &llx.RawData{Type: typ, Error: err}
	}
}

// serverParameters runs getParameter '*' once per instance and caches the
// answer, or the classified refusal, for every field that reads it.
func (r *mqlMongoInstance) serverParameters() (bson.M, error) {
	r.paramsLock.Lock()
	defer r.paramsLock.Unlock()
	if r.paramsFetched {
		return r.params, r.paramsErr
	}
	conn := mongoConnection(r.MqlRuntime)
	var res bson.M
	if err := conn.RunAdminCommand(bson.D{{Key: "getParameter", Value: "*"}}, &res); err != nil {
		r.paramsErr = classifyRefusal(err, "getParameter")
	} else {
		r.params = res
	}
	r.paramsFetched = true
	return r.params, r.paramsErr
}

// stringParameter reads a string server parameter. A parameter the server
// does not have (the OpenSSL ones on Windows and macOS builds) is null.
func (r *mqlMongoInstance) stringParameter(field *plugin.TValue[string], name string) (string, error) {
	params, err := r.serverParameters()
	if err != nil {
		return "", err
	}
	v, ok := params[name]
	if !ok || v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return toStr(v), nil
}

// intParameter reads an integer server parameter, null when absent.
func (r *mqlMongoInstance) intParameter(field *plugin.TValue[int64], name string) (int64, error) {
	params, err := r.serverParameters()
	if err != nil {
		return 0, err
	}
	v, ok := params[name]
	if !ok || v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return toInt(v), nil
}

func (r *mqlMongoInstance) opensslCipherConfig() (string, error) {
	return r.stringParameter(&r.OpensslCipherConfig, "opensslCipherConfig")
}

func (r *mqlMongoInstance) opensslCipherSuiteConfig() (string, error) {
	return r.stringParameter(&r.OpensslCipherSuiteConfig, "opensslCipherSuiteConfig")
}

func (r *mqlMongoInstance) opensslDiffieHellmanParameters() (string, error) {
	return r.stringParameter(&r.OpensslDiffieHellmanParameters, "opensslDiffieHellmanParameters")
}

func (r *mqlMongoInstance) scramIterationCount() (int64, error) {
	return r.intParameter(&r.ScramIterationCount, "scramIterationCount")
}

func (r *mqlMongoInstance) scramSHA256IterationCount() (int64, error) {
	return r.intParameter(&r.ScramSHA256IterationCount, "scramSHA256IterationCount")
}

func (r *mqlMongoInstance) authenticationMechanisms() ([]any, error) {
	params, err := r.serverParameters()
	if err != nil {
		return nil, err
	}
	return stringList(params["authenticationMechanisms"]), nil
}

// stringList reads a parameter that is a list of strings. The server reports
// authenticationMechanisms as an array; a comma-separated string is accepted
// too, the form it takes in a configuration file.
func stringList(v any) []any {
	if s, ok := v.(string); ok {
		return splitList(s)
	}
	out := []any{}
	for _, e := range asArray(v) {
		if s := toStr(e); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (r *mqlMongoInstance) parameters() ([]any, error) {
	res, err := r.serverParameters()
	if err != nil {
		return nil, err
	}

	// Sort keys for stable output.
	keys := make([]string, 0, len(res))
	for k := range res {
		if k == "ok" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	serverID := r.__id
	list := []any{}
	for _, name := range keys {
		p, err := CreateResource(r.MqlRuntime, "mongo.parameter", map[string]*llx.RawData{
			"__id":  llx.StringData(serverID + "/param/" + name),
			"name":  llx.StringData(name),
			"value": llx.StringData(parameterValue(res[name])),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, nil
}

func (r *mqlMongoInstance) databases() ([]any, error) {
	conn := mongoConnection(r.MqlRuntime)
	client, err := conn.Client()
	if err != nil {
		return nil, err
	}
	// Without the listDatabases action the server silently narrows the answer
	// to the databases the account can read. authorizedDatabases=false makes
	// it refuse instead, so a partial list never passes for the full one.
	opts := options.ListDatabases()
	if plugin.StructuredErrors() {
		opts.SetAuthorizedDatabases(false)
	}
	result, err := client.ListDatabases(mongoContext(), bson.D{}, opts)
	if err != nil {
		return nil, classifyRefusal(err, "listDatabases")
	}

	serverID := r.__id
	list := []any{}
	for _, db := range result.Databases {
		res, err := CreateResource(r.MqlRuntime, "mongo.database", map[string]*llx.RawData{
			"__id":       llx.StringData(databaseResourceID(serverID, db.Name)),
			"name":       llx.StringData(db.Name),
			"sizeOnDisk": llx.IntData(db.SizeOnDisk),
			"empty":      llx.BoolData(db.Empty),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

var _ = types.String

func (m *mqlMongoInstance) tlsSession() (connection.TLSSession, bool, error) {
	return mongoConnection(m.MqlRuntime).TLSSession()
}

func (m *mqlMongoInstance) tlsVersion() (string, error) {
	session, ok, err := m.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		m.TlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.Version, nil
}

func (m *mqlMongoInstance) tlsCipherSuite() (string, error) {
	session, ok, err := m.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok {
		m.TlsCipherSuite.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.CipherSuite, nil
}

func (m *mqlMongoInstance) tlsKeyExchangeGroup() (string, error) {
	session, ok, err := m.tlsSession()
	if err != nil {
		return "", err
	}
	if !ok || session.KeyExchangeGroup == "" {
		m.TlsKeyExchangeGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return session.KeyExchangeGroup, nil
}

func (m *mqlMongoInstance) tlsCertificates() ([]any, error) {
	session, ok, err := m.tlsSession()
	if err != nil {
		return nil, err
	}
	if !ok {
		m.TlsCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	bundle := pemBundle(session.Certificates)
	if bundle == "" {
		return []any{}, nil
	}
	certs, err := m.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := m.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	if items == nil {
		items = []any{}
	}
	return items, nil
}

// pemBundle encodes a certificate chain as concatenated PEM blocks, in order.
func pemBundle(chain []*x509.Certificate) string {
	var b strings.Builder
	for _, cert := range chain {
		if cert == nil || len(cert.Raw) == 0 {
			continue
		}
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return b.String()
}
