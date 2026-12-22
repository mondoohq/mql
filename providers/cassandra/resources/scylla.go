// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/gocql/gocql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cassandra/connection"
)

func (r *mqlCassandraCluster) product() (string, error) {
	isScylla, err := cassandraConnection(r.MqlRuntime).IsScyllaDB()
	if err != nil {
		return "", err
	}
	if isScylla {
		return connection.ProductScyllaDB, nil
	}
	return connection.ProductCassandra, nil
}

func (r *mqlCassandraCluster) productVersion() (string, error) {
	conn := cassandraConnection(r.MqlRuntime)
	isScylla, err := conn.IsScyllaDB()
	if err != nil {
		return "", err
	}
	if !isScylla {
		return r.Version.Data, nil
	}
	version, err := conn.ScyllaDBVersion()
	if err != nil {
		if connection.IsUnauthorized(err) {
			if !plugin.StructuredErrors() {
				r.ProductVersion.State = plugin.StateIsSet | plugin.StateIsNull
				return "", nil
			}
			return "", refused(err, "SELECT ON system.versions")
		}
		return "", err
	}
	return version, nil
}

// scyllaSettingNames are the settings read from system.config. The table also
// holds credentials, such as the hash of the initial superuser's password, so
// only these rows are requested.
var scyllaSettingNames = []string{
	"authenticator",
	"authorizer",
	"role_manager",
	"client_encryption_options",
	"server_encryption_options",
	"audit",
	"rpc_address",
	"native_transport_port",
}

// scyllaSecurity reads the security posture of a ScyllaDB cluster, which has
// no system_views.settings and keeps its configuration in system.config.
func (r *mqlCassandraCluster) scyllaSecurity(session *gocql.Session) (*mqlCassandraSecurity, error) {
	settings := map[string]string{}
	iter := session.Query(`SELECT name, value FROM system.config WHERE name IN ('` + strings.Join(scyllaSettingNames, "', '") + `')`).Iter()
	var name, value string
	for iter.Scan(&name, &value) {
		settings[name] = value
	}
	if err := iter.Close(); err != nil {
		if connection.IsUnauthorized(err) {
			if !plugin.StructuredErrors() {
				r.Security.State = plugin.StateIsSet | plugin.StateIsNull
				return nil, nil
			}
			return nil, refused(err, "SELECT ON system.config")
		}
		return nil, err
	}

	args, err := scyllaSecurityArgs(settings)
	if err != nil {
		return nil, err
	}
	args["__id"] = llx.StringData(r.__id + "/security")
	res, err := CreateResource(r.MqlRuntime, "cassandra.security", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlCassandraSecurity), nil
}

// scyllaSecurityArgs maps the rows of system.config, whose values are JSON, to
// the fields of cassandra.security. A setting the server does not report, and
// a field ScyllaDB has no setting for, is null.
func scyllaSecurityArgs(settings map[string]string) (map[string]*llx.RawData, error) {
	args := map[string]*llx.RawData{}
	for _, field := range []string{
		"networkAuthorizer",
		"clientEncryptionProtocol",
		"clientEncryptionAcceptedProtocols",
		"clientEncryptionCipherSuites",
		"clientEncryptionOptional",
		"clientEncryptionRequireEndpointVerification",
		"internodeEncryptionProtocol",
		"internodeEncryptionAcceptedProtocols",
		"internodeEncryptionCipherSuites",
		"internodeEncryptionOptional",
		"internodeEncryptionRequireEndpointVerification",
		"transparentDataEncryptionEnabled",
		"transparentDataEncryptionCipher",
		"transparentDataEncryptionIvLength",
		"transparentDataEncryptionKeyAlias",
		"transparentDataEncryptionKeyProvider",
	} {
		args[field] = llx.NilData
	}

	authenticator, err := scyllaString(settings, "authenticator")
	if err != nil {
		return nil, err
	}
	authorizer, err := scyllaString(settings, "authorizer")
	if err != nil {
		return nil, err
	}
	roleManager, err := scyllaString(settings, "role_manager")
	if err != nil {
		return nil, err
	}
	audit, err := scyllaString(settings, "audit")
	if err != nil {
		return nil, err
	}
	args["authenticator"] = llx.StringDataPtr(authenticator)
	args["authorizer"] = llx.StringDataPtr(authorizer)
	args["roleManager"] = llx.StringDataPtr(roleManager)
	args["authenticationEnabled"] = scyllaEnforced(authenticator, "AllowAllAuthenticator", "TransitionalAuthenticator")
	args["authorizationEnabled"] = scyllaEnforced(authorizer, "AllowAllAuthorizer", "TransitionalAuthorizer")
	args["auditLoggingEnabled"] = llx.NilData
	if audit != nil {
		args["auditLoggingEnabled"] = llx.BoolData(scyllaAuditOn(*audit))
	}

	address, err := scyllaString(settings, "rpc_address")
	if err != nil {
		return nil, err
	}
	args["nativeTransportAddress"] = llx.NilData
	if address != nil && *address != "" {
		args["nativeTransportAddress"] = llx.StringData(*address)
	}
	// The JSON of a number is the number, as system_views.settings has it.
	args["nativeTransportPort"] = settingInt(settings, "native_transport_port")

	client, err := scyllaMap(settings, "client_encryption_options")
	if err != nil {
		return nil, err
	}
	args["clientEncryptionEnabled"] = llx.NilData
	args["clientEncryptionRequireClientAuth"] = llx.NilData
	if client != nil {
		args["clientEncryptionEnabled"] = llx.BoolData(scyllaTrue(client["enabled"]))
		args["clientEncryptionRequireClientAuth"] = llx.StringData(scyllaClientAuth(client))
	}

	server, err := scyllaMap(settings, "server_encryption_options")
	if err != nil {
		return nil, err
	}
	args["internodeEncryption"] = llx.NilData
	args["internodeEncryptionRequireClientAuth"] = llx.NilData
	if server != nil {
		mode := server["internode_encryption"]
		if mode == "" {
			mode = "none"
		}
		args["internodeEncryption"] = llx.StringData(mode)
		args["internodeEncryptionRequireClientAuth"] = llx.StringData(scyllaClientAuth(server))
	}
	return args, nil
}

// scyllaString decodes a string setting, nil when the server does not report
// it.
func scyllaString(settings map[string]string, name string) (*string, error) {
	raw, ok := settings[name]
	if !ok {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("system.config setting %s is not a JSON string: %w", name, err))
	}
	return &s, nil
}

// scyllaMap decodes a setting that is a map of options, nil when the server
// does not report it. Options left at their default are absent from the map.
func scyllaMap(settings map[string]string, name string) (map[string]string, error) {
	raw, ok := settings[name]
	if !ok {
		return nil, nil
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("system.config setting %s is not a JSON object of strings: %w", name, err))
	}
	return out, nil
}

// scyllaEnforced reports whether an authenticator or authorizer enforces
// anything, null when it is not known. ScyllaDB accepts class names with and
// without their package.
func scyllaEnforced(class *string, permissive ...string) *llx.RawData {
	if class == nil || *class == "" {
		return llx.NilData
	}
	short := (*class)[strings.LastIndex(*class, ".")+1:]
	return llx.BoolData(!slices.Contains(permissive, short))
}

// scyllaTrue reads an encryption option the way ScyllaDB does.
func scyllaTrue(v string) bool {
	v = strings.ToLower(v)
	return v == "true" || v == "1"
}

func scyllaClientAuth(options map[string]string) string {
	if v := options["require_client_auth"]; v != "" {
		return strings.ToLower(v)
	}
	return "false"
}

// scyllaAuditOn reports whether the audit setting, a comma-separated list of
// destinations, names one. "none" turns auditing off.
func scyllaAuditOn(audit string) bool {
	on := false
	for sink := range strings.SplitSeq(audit, ",") {
		switch strings.TrimSpace(sink) {
		case "":
		case "none":
			return false
		default:
			on = true
		}
	}
	return on
}
