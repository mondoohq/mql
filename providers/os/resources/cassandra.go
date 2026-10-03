// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/cassandraconf"
	"go.mondoo.com/mql/providers/os/resources/haproxy"
	"go.mondoo.com/mql/providers/os/resources/yamlconf"
	"go.mondoo.com/mql/types"
)

// cassandraConfDirs lists the directories a Cassandra installation keeps its
// configuration in, in the order they are probed. The three files this
// package reads live side by side, so one list serves all of them.
var cassandraConfDirs = []string{
	"/etc/cassandra",              // Debian, Ubuntu, and RPM packages
	"/etc/cassandra/conf",         // RPM layouts that keep a conf subdirectory
	"/opt/cassandra/conf",         // tarball installs
	"/usr/local/cassandra/conf",   // tarball installs
	"/opt/homebrew/etc/cassandra", // Homebrew on Apple silicon
	"/usr/local/etc/cassandra",    // Homebrew on Intel
}

// cassandraTarballConfGlob matches the conf directory of a tarball unpacked
// under its versioned name, without the /opt/cassandra symlink.
const cassandraTarballConfGlob = "/opt/apache-cassandra-*/conf"

// cassandraConfDirsOn returns the probe directories, followed by the conf
// directory of every versioned tarball under /opt, newest name first.
func cassandraConfDirsOn(afs *afero.Afero) []string {
	dirs := append([]string{}, cassandraConfDirs...)
	if afs == nil {
		return dirs
	}
	matches, err := afero.Glob(afs, cassandraTarballConfGlob)
	if err != nil {
		return dirs
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	return append(dirs, matches...)
}

// cassandraConfPaths expands the probe directories into candidate paths for
// one configuration file.
func cassandraConfPaths(afs *afero.Afero, name string) []string {
	dirs := cassandraConfDirsOn(afs)
	paths := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		paths = append(paths, path.Join(dir, name))
	}
	return paths
}

// cassandraDaemonPidsCmd lists the running Cassandra daemons, whose program is
// java. pgrep exits 1 when nothing matches.
const cassandraDaemonPidsCmd = "pgrep -f org.apache.cassandra.service.CassandraDaemon"

// runningCassandraConfig returns the cassandra.yaml a running Cassandra
// daemon was started with through -Dcassandra.config (JVM_EXTRA_OPTS in
// /etc/default/cassandra, or cassandra-env.sh), or "" when no daemon names
// one.
func runningCassandraConfig(runtime *plugin.Runtime, afs *afero.Afero) string {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return ""
	}
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(cassandraDaemonPidsCmd),
	})
	if err != nil {
		return ""
	}
	cmd := o.(*mqlCommand)
	if cmd.GetExitcode().Data != 0 {
		return ""
	}
	for pid := range strings.FieldsSeq(cmd.GetStdout().Data) {
		raw, err := afs.ReadFile(path.Join("/proc", pid, "cmdline"))
		if err != nil {
			continue
		}
		if conf, ok := cassandraconf.ConfigFromJVMArgs(haproxy.SplitProcCmdline(raw)); ok && conf != "" {
			return conf
		}
	}
	return ""
}

// resolveCassandraPathArg resolves the optional `path` argument shared by the three
// file-backed cassandra resources into the file resource they read.
func resolveCassandraPathArg(runtime *plugin.Runtime, args map[string]*llx.RawData, resource string) (map[string]*llx.RawData, plugin.Resource, error) {
	x, ok := args["path"]
	if !ok {
		return args, nil, nil
	}

	p, ok := x.Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'path' in " + resource + " initialization, it must be a string")
	}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, nil, err
	}
	args["file"] = llx.ResourceData(f, "file")
	delete(args, "path")
	return args, nil, nil
}

// probeCassandraFile locates the first candidate path that exists.
//
// It is only reached when the resource was not initialized with an explicit
// path. A miss is not an error: Cassandra is most likely not installed, so
// the field is marked set and null and the dependent fields report empty
// rather than cascading a missing-file error.
//
// A candidate that cannot be checked because its directory refuses the
// scanning user (/etc/cassandra 0750 root:cassandra) is not a miss: the file
// may well be there, and reading the host as one without Cassandra reports
// the server's defaults (AllowAllAuthenticator, local JMX) for a node that
// runs with neither. See cassandraRefusal.
func probeCassandraFile(runtime *plugin.Runtime, resource any, state *plugin.TValue[*mqlFile], name string) (*mqlFile, error) {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		state.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}

	if name == "cassandra.yaml" {
		// A daemon started with -Dcassandra.config reads that file and no
		// other. One that does not exist would stop it from starting.
		if p := runningCassandraConfig(runtime, afs); p != "" {
			_, err := afs.Stat(p)
			if errors.Is(err, fs.ErrPermission) {
				if err := cassandraRefusal(resource, err); err != nil {
					return nil, err
				}
				state.State = plugin.StateIsSet | plugin.StateIsNull
				return nil, nil
			}
			if !errors.Is(err, fs.ErrNotExist) {
				f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
					"path": llx.StringData(p),
				})
				if err != nil {
					return nil, err
				}
				return f.(*mqlFile), nil
			}
		}
	}

	for _, p := range cassandraConfPaths(afs, name) {
		ok, err := afs.Exists(p)
		if err != nil && errors.Is(err, fs.ErrPermission) {
			if err := cassandraRefusal(resource, err); err != nil {
				return nil, err
			}
			state.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		if ok {
			f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
				"path": llx.StringData(p),
			})
			if err != nil {
				return nil, err
			}
			return f.(*mqlFile), nil
		}
	}

	state.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// readCassandraFile reports the content of a located configuration file.
//
// Empty content from a file that exists is a server running on its
// defaults, and every parser reads it that way. No file is not: with none
// located (Cassandra is not installed), every field of the resource is
// marked null, so a host without Cassandra does not read as a node running
// AllowAllAuthenticator. A file that was located but does not exist, which
// only an explicit path produces, is a missing file (see cassandraMissing),
// and one whose existence the scan was refused is a refusal (see
// cassandraRefusal).
func readCassandraFile(resource any, file *mqlFile) (string, error) {
	if file == nil {
		markUnsetFieldsNull(resource)
		return "", nil
	}
	exists := file.GetExists()
	if exists.Error != nil && errors.Is(exists.Error, fs.ErrPermission) {
		return "", cassandraRefusal(resource, exists.Error)
	}
	if exists.Error != nil {
		return "", exists.Error
	}
	if !exists.Data {
		return "", cassandraMissing(resource, file.Path.Data)
	}
	content := file.GetContent()
	if content.Error != nil {
		return "", content.Error
	}
	return content.Data, nil
}

// cassandraMissing reports an explicitly named configuration file that does
// not exist. With structured errors on it is a NotFound error. Without them
// every field of the resource is null, as for a refusal.
func cassandraMissing(resource any, p string) error {
	if plugin.StructuredErrors() {
		return llx.NotFound(fmt.Errorf("%s does not exist", p))
	}
	markUnsetFieldsNull(resource)
	return nil
}

// cassandraRefusal reports a configuration file the scan was refused. With
// structured errors on it is a Forbidden error. Without them it keeps the
// shape v13 reported, no file, but marks every field of the resource null:
// v13 went on to report the server's defaults as if they had been read.
func cassandraRefusal(resource any, err error) error {
	if plugin.StructuredErrors() {
		return llx.Forbidden(err)
	}
	markUnsetFieldsNull(resource)
	return nil
}

// ---------------------------------------------------------------------------
// cassandra
// ---------------------------------------------------------------------------

func (c *mqlCassandra) id() (string, error) {
	return "cassandra", nil
}

// cassandraPackageBinaries lists where the Debian, Ubuntu and RPM packages
// install the launch script. Debian and RPM put it in /usr/sbin, which is not
// on a non-root user's PATH, so `cassandra -v` alone finds nothing there.
var cassandraPackageBinaries = []string{
	"/usr/sbin/cassandra",
	"/usr/bin/cassandra",
}

// cassandraBinaries returns the launch scripts to try after the one on PATH:
// the package locations, then the script of each tarball install among
// confDirs. A tarball unpacks into one directory that holds conf/ and bin/
// side by side and puts nothing on PATH. Package installs keep their
// configuration under /etc, which has no sibling bin directory.
func cassandraBinaries(confDirs []string) []string {
	out := append([]string{}, cassandraPackageBinaries...)
	for _, dir := range confDirs {
		if path.Base(dir) != "conf" || strings.HasPrefix(dir, "/etc/") {
			continue
		}
		out = append(out, path.Join(path.Dir(dir), "bin", "cassandra"))
	}
	return out
}

// version reads the server version from the installed binary.
//
// The launch script prints the version at runtime rather than storing it in
// the binary, so this needs command execution and reports nothing over a
// transport that cannot run commands. The configuration files the other
// cassandra resources read are unaffected, since they come off the
// filesystem. The script on PATH is tried first, then the package
// locations and the bin directory of each tarball install that exist.
func (c *mqlCassandra) version() (string, error) {
	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		c.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	// The launch script is run as the scan's account, so only one no other
	// account can replace is run (see runnableBinary).
	if bin := runnableBinary(conn, "cassandra"); bin != "" {
		if version := cassandraVersionFrom(conn, bin); version != "" {
			return version, nil
		}
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	for _, bin := range cassandraBinaries(cassandraConfDirsOn(afs)) {
		if ok, _ := afs.Exists(bin); !ok || runnableBinary(conn, bin) == "" {
			continue
		}
		if version := cassandraVersionFrom(conn, bin); version != "" {
			return version, nil
		}
	}

	c.Version.State = plugin.StateIsSet | plugin.StateIsNull
	return "", nil
}

// cassandraVersionFrom runs `<bin> -v` and returns the version it prints, or
// the empty string when the command fails or prints none.
func cassandraVersionFrom(conn shared.Connection, bin string) string {
	res, err := conn.RunCommand(bin + " -v")
	if err != nil || res.ExitStatus != 0 {
		return ""
	}
	data, err := io.ReadAll(res.Stdout)
	if err != nil {
		return ""
	}
	return cassandraconf.ParseVersion(string(data))
}

// ---------------------------------------------------------------------------
// cassandra.conf
// ---------------------------------------------------------------------------

func initCassandraConf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return resolveCassandraPathArg(runtime, args, "cassandra.conf")
}

func (c *mqlCassandraConf) id() (string, error) {
	// A file that could not be located (a refusal) is reported on the fields,
	// where its error keeps its kind. Failing here would fail the resource's
	// creation, and that error reaches the caller as an unclassified RPC
	// error.
	file := c.GetFile()
	if file.Error != nil || file.Data == nil {
		return "cassandra.yaml", nil
	}
	return file.Data.Path.Data, nil
}

func (c *mqlCassandraConf) file() (*mqlFile, error) {
	return probeCassandraFile(c.MqlRuntime, c, &c.File, "cassandra.yaml")
}

func (c *mqlCassandraConf) params(file *mqlFile) (any, error) {
	content, err := readCassandraFile(c, file)
	if err != nil {
		return nil, err
	}
	if content == "" {
		return map[string]any{}, nil
	}

	cfg, err := cassandraconf.ParseConf(content)
	if err != nil {
		return nil, err
	}
	return cfg.Params, nil
}

// cassandraParams narrows the dict the accessors depend on back to a tree.
//
// The comma-ok form is what keeps a malformed file from taking down the
// scan: the executor runs blocks in goroutines, so a failed bare type
// assertion here would be an unrecoverable panic rather than one bad field.
func cassandraParams(params any) map[string]any {
	m, ok := params.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return m
}

// cluster identity

func (c *mqlCassandraConf) clusterName(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "cluster_name"), nil
}

func (c *mqlCassandraConf) endpointSnitch(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "endpoint_snitch"), nil
}

func (c *mqlCassandraConf) seedProviderClass(params any) (string, error) {
	return cassandraconf.SeedProviderClass(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) seeds(params any) ([]any, error) {
	return toAnySlice(cassandraconf.Seeds(cassandraParams(params))), nil
}

// network binding

func (c *mqlCassandraConf) listenAddress(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "listen_address"), nil
}

func (c *mqlCassandraConf) broadcastAddress(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "broadcast_address"), nil
}

func (c *mqlCassandraConf) rpcAddress(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "rpc_address"), nil
}

func (c *mqlCassandraConf) broadcastRpcAddress(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "broadcast_rpc_address"), nil
}

func (c *mqlCassandraConf) startNativeTransport(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), true, "start_native_transport"), nil
}

func (c *mqlCassandraConf) nativeTransportPort(params any) (int64, error) {
	return yamlconf.Int(cassandraParams(params), 9042, "native_transport_port"), nil
}

func (c *mqlCassandraConf) nativeTransportPortSsl(params any) (int64, error) {
	return yamlconf.Int(cassandraParams(params), 0, "native_transport_port_ssl"), nil
}

func (c *mqlCassandraConf) storagePort(params any) (int64, error) {
	return yamlconf.Int(cassandraParams(params), 7000, "storage_port"), nil
}

func (c *mqlCassandraConf) sslStoragePort(params any) (int64, error) {
	return yamlconf.Int(cassandraParams(params), 7001, "ssl_storage_port"), nil
}

// authentication and authorization

func (c *mqlCassandraConf) authenticator(params any) (string, error) {
	return cassandraconf.Authenticator(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) authorizer(params any) (string, error) {
	return cassandraconf.Authorizer(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) roleManager(params any) (string, error) {
	return cassandraconf.RoleManager(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) networkAuthorizer(params any) (string, error) {
	return cassandraconf.NetworkAuthorizer(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) internodeAuthenticator(params any) (string, error) {
	return cassandraconf.ClassName(cassandraParams(params), "", "internode_authenticator"), nil
}

func (c *mqlCassandraConf) authenticationEnabled(params any) (bool, error) {
	return cassandraconf.AuthenticationEnabled(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) authorizationEnabled(params any) (bool, error) {
	return cassandraconf.AuthorizationEnabled(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) networkAuthorizationEnabled(params any) (bool, error) {
	return cassandraconf.NetworkAuthorizationEnabled(cassandraParams(params)), nil
}

// client encryption

func (c *mqlCassandraConf) clientEncryptionEnabled(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "client_encryption_options", "enabled"), nil
}

func (c *mqlCassandraConf) clientEncryptionOptional(params any) (bool, error) {
	return cassandraconf.ClientEncryptionOptional(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) clientEncryptionKeystore(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "client_encryption_options", "keystore"), nil
}

func (c *mqlCassandraConf) clientEncryptionTruststore(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "client_encryption_options", "truststore"), nil
}

func (c *mqlCassandraConf) clientEncryptionRequireClientAuth(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "client_encryption_options", "require_client_auth"), nil
}

func (c *mqlCassandraConf) clientEncryptionRequireEndpointVerification(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "client_encryption_options", "require_endpoint_verification"), nil
}

func (c *mqlCassandraConf) clientEncryptionProtocol(params any) (string, error) {
	v := yamlconf.String(cassandraParams(params), "client_encryption_options", "protocol")
	if v == "" {
		return "TLS", nil
	}
	return v, nil
}

func (c *mqlCassandraConf) clientEncryptionCipherSuites(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "client_encryption_options", "cipher_suites")), nil
}

// internode encryption

func (c *mqlCassandraConf) internodeEncryption(params any) (string, error) {
	return cassandraconf.InternodeEncryption(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) serverEncryptionOptional(params any) (bool, error) {
	return cassandraconf.ServerEncryptionOptional(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) serverEncryptionKeystore(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "server_encryption_options", "keystore"), nil
}

func (c *mqlCassandraConf) serverEncryptionOutboundKeystore(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "server_encryption_options", "outbound_keystore"), nil
}

func (c *mqlCassandraConf) serverEncryptionTruststore(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "server_encryption_options", "truststore"), nil
}

func (c *mqlCassandraConf) serverEncryptionRequireClientAuth(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "server_encryption_options", "require_client_auth"), nil
}

func (c *mqlCassandraConf) serverEncryptionRequireEndpointVerification(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "server_encryption_options", "require_endpoint_verification"), nil
}

func (c *mqlCassandraConf) serverEncryptionProtocol(params any) (string, error) {
	v := yamlconf.String(cassandraParams(params), "server_encryption_options", "protocol")
	if v == "" {
		return "TLS", nil
	}
	return v, nil
}

func (c *mqlCassandraConf) serverEncryptionCipherSuites(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "server_encryption_options", "cipher_suites")), nil
}

func (c *mqlCassandraConf) legacySslStoragePortEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"server_encryption_options", "legacy_ssl_storage_port_enabled"},
		[]string{"server_encryption_options", "enable_legacy_ssl_storage_port"}), nil
}

// encryption at rest

func (c *mqlCassandraConf) transparentDataEncryptionEnabled(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "transparent_data_encryption_options", "enabled"), nil
}

func (c *mqlCassandraConf) transparentDataEncryptionCipher(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "transparent_data_encryption_options", "cipher"), nil
}

func (c *mqlCassandraConf) transparentDataEncryptionKeyAlias(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "transparent_data_encryption_options", "key_alias"), nil
}

func (c *mqlCassandraConf) transparentDataEncryptionKeyProvider(params any) (string, error) {
	return cassandraconf.TDEKeyProviderClass(cassandraParams(params)), nil
}

// audit and full query logging

func (c *mqlCassandraConf) auditLoggingEnabled(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "audit_logging_options", "enabled"), nil
}

func (c *mqlCassandraConf) auditLogger(params any) (string, error) {
	return cassandraconf.AuditLoggerClass(cassandraParams(params)), nil
}

func (c *mqlCassandraConf) auditLogsDir(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "audit_logging_options", "audit_logs_dir"), nil
}

func (c *mqlCassandraConf) auditIncludedKeyspaces(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "included_keyspaces")), nil
}

func (c *mqlCassandraConf) auditExcludedKeyspaces(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "excluded_keyspaces")), nil
}

func (c *mqlCassandraConf) auditIncludedCategories(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "included_categories")), nil
}

func (c *mqlCassandraConf) auditExcludedCategories(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "excluded_categories")), nil
}

func (c *mqlCassandraConf) auditIncludedUsers(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "included_users")), nil
}

func (c *mqlCassandraConf) auditExcludedUsers(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "audit_logging_options", "excluded_users")), nil
}

func (c *mqlCassandraConf) fullQueryLogDir(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "full_query_logging_options", "log_dir"), nil
}

func (c *mqlCassandraConf) fullQueryLogAllowNodetoolArchiveCommand(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "full_query_logging_options", "allow_nodetool_archive_command"), nil
}

// feature toggles

// cassandraRenamedBool reads a boolean setting that Cassandra 4.1 renamed.
// 4.0 knows only the old enable_* name, and 4.1 and later still load it as a
// deprecated alias of the new one, so a 4.0 configuration carried forward
// keeps working. The pairs are the @Replaces(oldName = ...) annotations of
// Config.java and EncryptionOptions.java in Cassandra 4.1. The new name wins
// when both are set; Cassandra 4.1 refuses to start with both unless
// cassandra.allow_new_old_config_keys is set. A null value counts as unset.
func cassandraRenamedBool(p map[string]any, newPath []string, oldPath []string) bool {
	if v, ok := yamlconf.Lookup(p, newPath...); ok && v != nil {
		return yamlconf.Bool(p, false, newPath...)
	}
	return yamlconf.Bool(p, false, oldPath...)
}

func (c *mqlCassandraConf) userDefinedFunctionsEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"user_defined_functions_enabled"}, []string{"enable_user_defined_functions"}), nil
}

func (c *mqlCassandraConf) scriptedUserDefinedFunctionsEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"scripted_user_defined_functions_enabled"}, []string{"enable_scripted_user_defined_functions"}), nil
}

func (c *mqlCassandraConf) materializedViewsEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"materialized_views_enabled"}, []string{"enable_materialized_views"}), nil
}

func (c *mqlCassandraConf) sasiIndexesEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"sasi_indexes_enabled"}, []string{"enable_sasi_indexes"}), nil
}

func (c *mqlCassandraConf) dropCompactStorageEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"drop_compact_storage_enabled"}, []string{"enable_drop_compact_storage"}), nil
}

func (c *mqlCassandraConf) transientReplicationEnabled(params any) (bool, error) {
	return cassandraRenamedBool(cassandraParams(params),
		[]string{"transient_replication_enabled"}, []string{"enable_transient_replication"}), nil
}

// storage and durability

func (c *mqlCassandraConf) commitlogSync(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "commitlog_sync"), nil
}

func (c *mqlCassandraConf) commitlogDirectory(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "commitlog_directory"), nil
}

func (c *mqlCassandraConf) dataFileDirectories(params any) ([]any, error) {
	return toAnySlice(yamlconf.List(cassandraParams(params), "data_file_directories")), nil
}

func (c *mqlCassandraConf) hintsDirectory(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "hints_directory"), nil
}

func (c *mqlCassandraConf) savedCachesDirectory(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "saved_caches_directory"), nil
}

func (c *mqlCassandraConf) diskFailurePolicy(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "disk_failure_policy"), nil
}

func (c *mqlCassandraConf) commitFailurePolicy(params any) (string, error) {
	return yamlconf.String(cassandraParams(params), "commit_failure_policy"), nil
}

func (c *mqlCassandraConf) incrementalBackups(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), false, "incremental_backups"), nil
}

func (c *mqlCassandraConf) autoSnapshot(params any) (bool, error) {
	return yamlconf.Bool(cassandraParams(params), true, "auto_snapshot"), nil
}

// ---------------------------------------------------------------------------
// cassandra.env
// ---------------------------------------------------------------------------

func initCassandraEnv(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return resolveCassandraPathArg(runtime, args, "cassandra.env")
}

func (c *mqlCassandraEnv) id() (string, error) {
	// A file that could not be located (a refusal) is reported on the fields,
	// where its error keeps its kind. Failing here would fail the resource's
	// creation, and that error reaches the caller as an unclassified RPC
	// error.
	file := c.GetFile()
	if file.Error != nil || file.Data == nil {
		return "cassandra-env.sh", nil
	}
	return file.Data.Path.Data, nil
}

func (c *mqlCassandraEnv) file() (*mqlFile, error) {
	return probeCassandraFile(c.MqlRuntime, c, &c.File, "cassandra-env.sh")
}

// parseEnv reads the script backing this resource.
//
// Both variables and properties come from the same parse, and the parse is
// cheap enough that running it for each is not worth an extra cache: the file
// content itself is already memoized by the file resource.
func (c *mqlCassandraEnv) parseEnv(file *mqlFile) (*cassandraconf.Env, error) {
	content, err := readCassandraFile(c, file)
	if err != nil {
		return nil, err
	}
	var launcher map[string]string
	if file != nil {
		if conn, ok := c.MqlRuntime.Connection.(shared.Connection); ok {
			launcher = cassandraLauncherVars(&afero.Afero{Fs: conn.FileSystem()}, file.Path.Data)
		}
	}
	return cassandraconf.ParseEnvWithLauncher(content, launcher), nil
}

// cassandraPackageHomes lists where an install that keeps its configuration
// under /etc has its CASSANDRA_HOME: the Debian and RPM packages, then the
// official container image, which unpacks the tarball into /opt/cassandra
// and points CASSANDRA_CONF at /etc/cassandra.
var cassandraPackageHomes = []string{
	"/usr/share/cassandra",
	"/opt/cassandra",
}

// cassandraLauncherVars returns the variables the launch script sets before
// it sources the cassandra-env.sh at envPath. cassandra.in.sh sets
// CASSANDRA_CONF to the directory that holds the file. A tarball sets
// CASSANDRA_HOME to the parent of its conf directory; a package install keeps
// its configuration under /etc and its home in a fixed place, the first of
// cassandraPackageHomes that has a lib directory. With no home found,
// CASSANDRA_HOME is left out and expands to empty, as before.
func cassandraLauncherVars(afs *afero.Afero, envPath string) map[string]string {
	if envPath == "" {
		return nil
	}
	conf := path.Dir(envPath)
	vars := map[string]string{"CASSANDRA_CONF": conf}
	if path.Base(conf) == "conf" && !strings.HasPrefix(conf, "/etc/") {
		vars["CASSANDRA_HOME"] = path.Dir(conf)
		return vars
	}
	if !strings.HasPrefix(conf+"/", "/etc/") {
		return vars
	}
	for _, home := range cassandraPackageHomes {
		if ok, _ := afs.DirExists(path.Join(home, "lib")); ok {
			vars["CASSANDRA_HOME"] = home
			break
		}
	}
	return vars
}

func (c *mqlCassandraEnv) variables(file *mqlFile) (map[string]any, error) {
	env, err := c.parseEnv(file)
	if err != nil {
		return nil, err
	}
	return toAnyMap(env.Variables), nil
}

func (c *mqlCassandraEnv) properties(file *mqlFile) (map[string]any, error) {
	env, err := c.parseEnv(file)
	if err != nil {
		return nil, err
	}
	return toAnyMap(env.Properties), nil
}

// envFrom rebuilds the reader over an already-computed field, so the JMX
// accessors read the same resolved values the map fields report.
func envFrom(variables, properties map[string]any) *cassandraconf.Env {
	return &cassandraconf.Env{
		Variables:  fromAnyMap(variables),
		Properties: fromAnyMap(properties),
	}
}

func (c *mqlCassandraEnv) localJmx(variables map[string]any) (bool, error) {
	return envFrom(variables, nil).LocalJMX(), nil
}

// jmxPort reads the port out of the resolved properties, falling back to the
// JMX_PORT variable for a script that sets it without threading it into a
// system property.
func (c *mqlCassandraEnv) jmxPort(properties map[string]any) (int64, error) {
	variables := c.GetVariables()
	if variables.Error != nil {
		return 0, variables.Error
	}
	return envFrom(variables.Data, properties).JMXPort(), nil
}

// jmxAuthenticate reports whether JMX requires credentials.
//
// The default is false because that is what the shipped script sets for the
// localhost-only case, which is the case a host that never touched this file
// is in.
func (c *mqlCassandraEnv) jmxAuthenticate(properties map[string]any) (bool, error) {
	return envFrom(nil, properties).Bool(cassandraconf.PropJMXAuthenticate, false), nil
}

func (c *mqlCassandraEnv) jmxSsl(properties map[string]any) (bool, error) {
	return envFrom(nil, properties).Bool(cassandraconf.PropJMXSSL, false), nil
}

func (c *mqlCassandraEnv) jmxSslRequireClientAuth(properties map[string]any) (bool, error) {
	return envFrom(nil, properties).Bool(cassandraconf.PropJMXSSLClientAuth, false), nil
}

func (c *mqlCassandraEnv) jmxPasswordFile(properties map[string]any) (string, error) {
	return envFrom(nil, properties).String(cassandraconf.PropJMXPasswordFile), nil
}

func (c *mqlCassandraEnv) jmxAccessFile(properties map[string]any) (string, error) {
	return envFrom(nil, properties).String(cassandraconf.PropJMXAccessFile), nil
}

func (c *mqlCassandraEnv) jmxAuthorizer(properties map[string]any) (string, error) {
	return envFrom(nil, properties).String(cassandraconf.PropJMXAuthorizer), nil
}

func (c *mqlCassandraEnv) jmxLoginConfig(properties map[string]any) (string, error) {
	return envFrom(nil, properties).String(cassandraconf.PropJMXLoginConfig), nil
}

// ---------------------------------------------------------------------------
// cassandra.rackdc
// ---------------------------------------------------------------------------

func initCassandraRackdc(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return resolveCassandraPathArg(runtime, args, "cassandra.rackdc")
}

func (c *mqlCassandraRackdc) id() (string, error) {
	// A file that could not be located (a refusal) is reported on the fields,
	// where its error keeps its kind. Failing here would fail the resource's
	// creation, and that error reaches the caller as an unclassified RPC
	// error.
	file := c.GetFile()
	if file.Error != nil || file.Data == nil {
		return "cassandra-rackdc.properties", nil
	}
	return file.Data.Path.Data, nil
}

func (c *mqlCassandraRackdc) file() (*mqlFile, error) {
	return probeCassandraFile(c.MqlRuntime, c, &c.File, "cassandra-rackdc.properties")
}

func (c *mqlCassandraRackdc) params(file *mqlFile) (map[string]any, error) {
	content, err := readCassandraFile(c, file)
	if err != nil {
		return nil, err
	}
	return toAnyMap(cassandraconf.ParseProperties(content)), nil
}

func (c *mqlCassandraRackdc) dc(params map[string]any) (string, error) {
	return strings.TrimSpace(propString(params, "dc")), nil
}

func (c *mqlCassandraRackdc) rack(params map[string]any) (string, error) {
	return strings.TrimSpace(propString(params, "rack")), nil
}

// dc and rack are trimmed because GossipingPropertyFileSnitch trims them.
// prefer_local is not: the snitch passes the raw value to Java's
// Boolean.parseBoolean, so case-insensitive "true" is on and anything else,
// "true " with trailing whitespace included, is off.
func (c *mqlCassandraRackdc) preferLocal(params map[string]any) (bool, error) {
	return strings.EqualFold(propString(params, "prefer_local"), "true"), nil
}

func (c *mqlCassandraRackdc) dcSuffix(params map[string]any) (string, error) {
	return propString(params, "dc_suffix"), nil
}

// propString reads a properties entry, guarding the type assertion so a
// surprising value cannot panic the executor goroutine.
func propString(params map[string]any, key string) string {
	v, ok := params[key].(string)
	if !ok {
		return ""
	}
	return v
}

// toAnyMap widens a string map to the type llx uses for map[string]string.
func toAnyMap(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// fromAnyMap narrows an llx string map back, dropping anything that is not a
// string rather than asserting on it.
func fromAnyMap(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// keystores

func (c *mqlCassandraConf) clientEncryptionJavaKeystore(params any) (*mqlJavaKeystore, error) {
	return c.javaStore(params, &c.ClientEncryptionJavaKeystore, "client_encryption_options", "keystore")
}

func (c *mqlCassandraConf) clientEncryptionJavaTruststore(params any) (*mqlJavaKeystore, error) {
	return c.javaStore(params, &c.ClientEncryptionJavaTruststore, "client_encryption_options", "truststore")
}

func (c *mqlCassandraConf) serverEncryptionJavaKeystore(params any) (*mqlJavaKeystore, error) {
	return c.javaStore(params, &c.ServerEncryptionJavaKeystore, "server_encryption_options", "keystore")
}

func (c *mqlCassandraConf) serverEncryptionJavaOutboundKeystore(params any) (*mqlJavaKeystore, error) {
	return c.javaStore(params, &c.ServerEncryptionJavaOutboundKeystore, "server_encryption_options", "outbound_keystore")
}

func (c *mqlCassandraConf) serverEncryptionJavaTruststore(params any) (*mqlJavaKeystore, error) {
	return c.javaStore(params, &c.ServerEncryptionJavaTruststore, "server_encryption_options", "truststore")
}

// javaStore resolves the keystore an encryption option names to a
// java.keystore, or marks field null when there is none to read.
func (c *mqlCassandraConf) javaStore(params any, field *plugin.TValue[*mqlJavaKeystore], section, key string) (*mqlJavaKeystore, error) {
	p := cassandraconf.StorePath(cassandraParams(params), section, key)
	if p == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ks, err := NewResource(c.MqlRuntime, "java.keystore", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, err
	}
	return ks.(*mqlJavaKeystore), nil
}

// ---------------------------------------------------------------------------
// cassandra.logback
// ---------------------------------------------------------------------------

type mqlCassandraLogbackInternal struct {
	lock   sync.Mutex
	loaded bool
	cfg    *cassandraconf.Logback
	err    error
}

func initCassandraLogback(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return resolveCassandraPathArg(runtime, args, "cassandra.logback")
}

func (c *mqlCassandraLogback) id() (string, error) {
	file := c.GetFile()
	if file.Error != nil || file.Data == nil {
		return "logback.xml", nil
	}
	return file.Data.Path.Data, nil
}

func (c *mqlCassandraLogback) file() (*mqlFile, error) {
	return probeCassandraFile(c.MqlRuntime, c, &c.File, "logback.xml")
}

// load parses the configuration once. It returns nil without an error when
// there is nothing to read (no file located, or an empty one), after marking
// every field null.
func (c *mqlCassandraLogback) load() (*cassandraconf.Logback, error) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.loaded {
		return c.cfg, c.err
	}
	c.loaded = true

	file := c.GetFile()
	if file.Error != nil {
		c.err = file.Error
		return nil, c.err
	}
	content, err := readCassandraFile(c, file.Data)
	if err != nil {
		c.err = err
		return nil, err
	}
	if strings.TrimSpace(content) == "" {
		markUnsetFieldsNull(c)
		return nil, nil
	}
	cfg, err := cassandraconf.ParseLogback(content)
	if err != nil {
		c.err = llx.MalformedData(fmt.Errorf("could not parse %s: %w", file.Data.Path.Data, err))
		return nil, c.err
	}
	c.cfg = cfg
	return cfg, nil
}

func (c *mqlCassandraLogback) rootLevel() (string, error) {
	cfg, err := c.load()
	if err != nil || cfg == nil {
		return "", err
	}
	return cfg.RootLevel, nil
}

func (c *mqlCassandraLogback) rootAppenders() ([]any, error) {
	cfg, err := c.load()
	if err != nil || cfg == nil {
		return nil, err
	}
	return stringsToAny(cfg.RootAppenders), nil
}

func (c *mqlCassandraLogback) loggers() ([]any, error) {
	cfg, err := c.load()
	if err != nil || cfg == nil {
		return nil, err
	}
	base, _ := c.id()
	res := make([]any, 0, len(cfg.Loggers))
	for _, l := range cfg.Loggers {
		level := llx.StringData(l.Level)
		if l.Level == "" {
			level = llx.NilData
		}
		r, err := CreateResource(c.MqlRuntime, "cassandra.logback.logger", map[string]*llx.RawData{
			"__id":       llx.StringData(base + "/logger/" + l.Name),
			"name":       llx.StringData(l.Name),
			"level":      level,
			"additivity": llx.BoolData(l.Additivity),
			"appenders":  llx.ArrayData(stringsToAny(l.Appenders), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (c *mqlCassandraLogback) appenders() ([]any, error) {
	cfg, err := c.load()
	if err != nil || cfg == nil {
		return nil, err
	}
	base, _ := c.id()
	res := make([]any, 0, len(cfg.Appenders))
	for _, a := range cfg.Appenders {
		file := llx.StringData(a.File)
		if a.File == "" {
			file = llx.NilData
		}
		r, err := CreateResource(c.MqlRuntime, "cassandra.logback.appender", map[string]*llx.RawData{
			"__id":      llx.StringData(base + "/appender/" + a.Name),
			"name":      llx.StringData(a.Name),
			"class":     llx.StringData(a.Class),
			"file":      file,
			"appenders": llx.ArrayData(stringsToAny(a.Appenders), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}
