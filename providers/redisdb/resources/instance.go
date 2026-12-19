// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/redisdb/connection"
)

// initRedisdbInstance fetches server identity from INFO and the security-
// relevant configuration from CONFIG GET, populating the instance's fields. The
// config map is cached so the config sub-resource resolves without a re-fetch.
func initRedisdbInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}

	conn := redisdbConnection(runtime)
	client, err := conn.Client()
	if err != nil {
		return nil, nil, err
	}
	ctx := conn.Context()

	infoText, err := client.Info(ctx, "server").Result()
	if err != nil {
		return nil, nil, err
	}
	info := connection.ParseInfo(infoText)

	// CONFIG GET drives the posture fields. Reading it needs CONFIG GET; a
	// denial fails only those fields, not the INFO-derived identity. They
	// report the refusal (null in v13) rather than a default posture.
	configReadable := true
	var configErr error

	isValkey := info["valkey_version"] != "" || info["server_name"] == "valkey"
	// Redis reports the server mode as redis_mode; Valkey uses server_mode.
	mode := info["redis_mode"]
	if mode == "" {
		mode = info["server_mode"]
	}

	cfg, err := client.ConfigGet(ctx, "*").Result()
	if err != nil {
		switch {
		case isNoPerm(err):
			configErr = refusedField(err, "+config|get")
		case isUnknownCommand(err):
			// Sentinel has no CONFIG command, and rename-command CONFIG ""
			// (a common hardening step) removes it. The identity, users, and
			// everything else not read from CONFIG GET stay readable; the
			// CONFIG-derived fields report why they cannot be read.
			configErr = configUnavailable(mode, err)
		default:
			return nil, nil, err
		}
		configReadable = false
		cfg = map[string]string{}
	}

	// INFO-derived identity is always available.
	args["__id"] = llx.StringData(conn.ServerID())
	args["version"] = llx.StringData(info["redis_version"])
	args["isValkey"] = llx.BoolData(isValkey)
	args["valkeyVersion"] = llx.StringData(info["valkey_version"])
	args["mode"] = llx.StringData(mode)
	args["os"] = llx.StringData(info["os"])
	args["runId"] = llx.StringData(info["run_id"])

	res, err := CreateResource(runtime, "redisdb.instance", args)
	if err != nil {
		return nil, nil, err
	}
	inst := res.(*mqlRedisdbInstance)
	inst.configCache = cfg
	inst.configReadable = configReadable
	inst.configErr = configErr
	inst.setConfigFields(cfg, configReadable)

	// Whether a client must authenticate is decided by the default user, not
	// by requirepass: an ACL file can give the default user a password or turn
	// it off with requirepass empty, and "ACL SETUSER default nopass" leaves
	// requirepass at its old value. requirepass stands in only when the server
	// has no ACLs (before 6.0) or the credential may not run ACL GETUSER.
	if reply, err := client.Do(ctx, "acl", "getuser", "default").Result(); err == nil {
		if required, ok := defaultUserRequiresAuth(reply); ok {
			inst.RequirepassSet = plugin.TValue[bool]{Data: required, State: plugin.StateIsSet}
		}
	}
	return nil, res, nil
}

// defaultUserRequiresAuth reads an ACL GETUSER default reply. A connection is
// served as the default user without authenticating only when that user is
// enabled and has nopass; a disabled default user, or one with passwords,
// makes every client authenticate. ok is false when the reply is not a user.
func defaultUserRequiresAuth(reply any) (required bool, ok bool) {
	if reply == nil {
		return false, false
	}
	u, ok := aclUserFromGetUser("default", reply)
	if !ok {
		return false, false
	}
	return !(u.enabled && u.nopass), true
}

// setConfigFields populates the CONFIG GET-derived posture fields. When the
// config was not readable they carry configErr, or are null when that is nil,
// so an unread config is never reported as a posture value.
func (r *mqlRedisdbInstance) setConfigFields(cfg map[string]string, readable bool) {
	if !readable {
		null := plugin.StateIsSet | plugin.StateIsNull
		e := r.configErr
		r.ProtectedMode = plugin.TValue[bool]{State: null, Error: e}
		r.Bind = plugin.TValue[[]any]{State: null, Error: e}
		r.BindsAllInterfaces = plugin.TValue[bool]{State: null, Error: e}
		r.RequirepassSet = plugin.TValue[bool]{State: null, Error: e}
		r.Port = plugin.TValue[int64]{State: null, Error: e}
		r.TlsPort = plugin.TValue[int64]{State: null, Error: e}
		r.TlsEnabled = plugin.TValue[bool]{State: null, Error: e}
		r.TlsAuthClients = plugin.TValue[string]{State: null, Error: e}
		r.TlsProtocols = plugin.TValue[[]any]{State: null, Error: e}
		r.TlsCiphers = plugin.TValue[[]any]{State: null, Error: e}
		r.TlsCiphersuites = plugin.TValue[[]any]{State: null, Error: e}
		r.TlsPreferServerCiphers = plugin.TValue[bool]{State: null, Error: e}
		r.TlsReplication = plugin.TValue[bool]{State: null, Error: e}
		r.TlsCluster = plugin.TValue[bool]{State: null, Error: e}
		r.TlsDhParamsFile = plugin.TValue[string]{State: null, Error: e}
		r.AclFile = plugin.TValue[string]{State: null, Error: e}
		r.AclPubsubDefault = plugin.TValue[string]{State: null, Error: e}
		return
	}

	bind := strings.Fields(cfg["bind"])
	bindList := make([]any, 0, len(bind))
	for _, b := range bind {
		bindList = append(bindList, b)
	}
	tlsPort := atoiOr(cfg["tls-port"], 0)
	set := plugin.StateIsSet

	r.ProtectedMode = plugin.TValue[bool]{Data: cfg["protected-mode"] == "yes", State: set}
	r.Bind = plugin.TValue[[]any]{Data: bindList, State: set}
	r.BindsAllInterfaces = plugin.TValue[bool]{Data: bindsAll(bind), State: set}
	r.RequirepassSet = plugin.TValue[bool]{Data: cfg["requirepass"] != "", State: set}
	// The configured plaintext port, not the port the server happens to be
	// serving on. INFO's tcp_port reports whichever listener is active, so on a
	// TLS-only server -- "port 0" with a TLS listener bound -- it reports the
	// TLS port, and reading it here would make a correctly configured server
	// indistinguishable from one still accepting cleartext connections.
	r.Port = plugin.TValue[int64]{Data: atoiOr(cfg["port"], 0), State: set}
	r.TlsPort = plugin.TValue[int64]{Data: tlsPort, State: set}
	r.TlsEnabled = plugin.TValue[bool]{Data: tlsPort != 0, State: set}
	r.TlsAuthClients = plugin.TValue[string]{Data: cfg["tls-auth-clients"], State: set}
	r.setTLSPolicyFields(cfg)
	r.AclFile = plugin.TValue[string]{Data: cfg["aclfile"], State: set}
	// Governs what an access-control user with no channel rules can reach, so
	// an empty channelPatterns list only means "no channels" when this is
	// resetchannels.
	r.AclPubsubDefault = plugin.TValue[string]{Data: cfg["acl-pubsub-default"], State: set}
}

// setTLSPolicyFields populates the TLS version and cipher policy. Servers
// before 6.0 have no TLS settings, so CONFIG GET returns none of these keys;
// each field is then null rather than a value the server never reported.
func (r *mqlRedisdbInstance) setTLSPolicyFields(cfg map[string]string) {
	list := func(key string, split func(string) []string) plugin.TValue[[]any] {
		v, ok := cfg[key]
		if !ok {
			return plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		}
		parts := split(v)
		res := make([]any, 0, len(parts))
		for _, p := range parts {
			res = append(res, p)
		}
		return plugin.TValue[[]any]{Data: res, State: plugin.StateIsSet}
	}
	yesNo := func(key string) plugin.TValue[bool] {
		v, ok := cfg[key]
		if !ok {
			return plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
		}
		return plugin.TValue[bool]{Data: v == "yes", State: plugin.StateIsSet}
	}

	r.TlsProtocols = list("tls-protocols", strings.Fields)
	r.TlsCiphers = list("tls-ciphers", splitCipherList)
	r.TlsCiphersuites = list("tls-ciphersuites", splitCiphersuites)
	r.TlsPreferServerCiphers = yesNo("tls-prefer-server-ciphers")
	r.TlsReplication = yesNo("tls-replication")
	r.TlsCluster = yesNo("tls-cluster")
	if v, ok := cfg["tls-dh-params-file"]; ok {
		r.TlsDhParamsFile = plugin.TValue[string]{Data: v, State: plugin.StateIsSet}
	} else {
		r.TlsDhParamsFile = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
	}
}

// splitCipherList splits a tls-ciphers value into its entries. The server
// hands it to OpenSSL's SSL_CTX_set_cipher_list, which accepts colons, commas,
// and spaces as separators.
func splitCipherList(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool {
		return c == ':' || c == ',' || c == ' ' || c == '\t'
	})
}

// splitCiphersuites splits a tls-ciphersuites value into its entries. The
// server hands it to OpenSSL's SSL_CTX_set_ciphersuites, which takes a
// colon-separated list.
func splitCiphersuites(s string) []string {
	var res []string
	for _, p := range strings.Split(s, ":") {
		if p = strings.TrimSpace(p); p != "" {
			res = append(res, p)
		}
	}
	return res
}

// bindsAll reports whether a bind list exposes the server on all interfaces:
// an empty list (no bind configured) or a wildcard address.
func bindsAll(bind []string) bool {
	if len(bind) == 0 {
		return true
	}
	for _, b := range bind {
		// A leading "-" marks the address optional (Redis 7.0+): the server
		// still binds it when it exists, so "-0.0.0.0" and "-::*" are wildcards.
		b = strings.TrimPrefix(b, "-")
		if b == "0.0.0.0" || b == "*" || b == "::" || b == "::*" {
			return true
		}
	}
	return false
}

func (r *mqlRedisdbInstance) config() (*mqlRedisdbConfig, error) {
	// When CONFIG GET was denied there is nothing to report: the refusal, or
	// null in v13, rather than fabricated zero values.
	if !r.configReadable || r.configCache == nil {
		if r.configErr != nil {
			return nil, r.configErr
		}
		r.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cfg := r.configCache
	res, err := CreateResource(r.MqlRuntime, "redisdb.config", map[string]*llx.RawData{
		"__id":            llx.StringData(r.__id + "/config"),
		"save":            llx.StringData(cfg["save"]),
		"rdbEnabled":      llx.BoolData(strings.TrimSpace(cfg["save"]) != ""),
		"appendOnly":      llx.BoolData(cfg["appendonly"] == "yes"),
		"appendFsync":     llx.StringData(cfg["appendfsync"]),
		"maxmemory":       llx.IntData(atoiOr(cfg["maxmemory"], 0)),
		"maxmemoryPolicy": llx.StringData(cfg["maxmemory-policy"]),
		"logfile":         llx.StringData(cfg["logfile"]),
		"dir":             llx.StringData(cfg["dir"]),
		"dbFilename":      llx.StringData(cfg["dbfilename"]),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlRedisdbConfig), nil
}

// backupInfo is the BACKUP STATUS reply as the backup fields report it.
// available is false on servers without the BACKUP command (Redis before 8.10,
// Valkey) and when the credential may not run it; the fields are then null.
type backupInfo struct {
	available bool
	state     string
	errMsg    string
	startedAt *time.Time
	endedAt   *time.Time
}

// decodeBackupStatus turns a BACKUP STATUS result into backupInfo. An unknown
// command is a server that has no backups to report, so the fields read null
// rather than fail. A refusal carries the ACL command the credential lacks
// (null in v13). Zero start and end times, which the server sends as 0, are
// null rather than 1970.
func decodeBackupStatus(status *redis.BackupStatus, err error) (backupInfo, error) {
	if err != nil {
		switch {
		case isUnknownCommand(err):
			return backupInfo{}, nil
		case isNoPerm(err):
			return backupInfo{}, refusedField(err, "+backup|status")
		default:
			return backupInfo{}, err
		}
	}
	if status == nil {
		return backupInfo{}, nil
	}
	info := backupInfo{available: true, state: status.State, errMsg: status.Error}
	if !status.StartTime.IsZero() {
		t := status.StartTime
		info.startedAt = &t
	}
	if !status.EndTime.IsZero() {
		t := status.EndTime
		info.endedAt = &t
	}
	return info, nil
}

func (r *mqlRedisdbInstance) fetchBackup() (backupInfo, error) {
	r.backupLock.Lock()
	defer r.backupLock.Unlock()
	if r.backupFetched {
		return r.backup, r.backupErr
	}
	conn := redisdbConnection(r.MqlRuntime)
	client, err := conn.Client()
	if err != nil {
		return backupInfo{}, err
	}
	r.backup, r.backupErr = decodeBackupStatus(client.BackupStatus(conn.Context()).Result())
	r.backupFetched = true
	return r.backup, r.backupErr
}

func (r *mqlRedisdbInstance) backupState() (string, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return "", err
	}
	if !b.available {
		r.BackupState.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return b.state, nil
}

func (r *mqlRedisdbInstance) backupError() (string, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return "", err
	}
	if !b.available {
		r.BackupError.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return b.errMsg, nil
}

func (r *mqlRedisdbInstance) backupStartedAt() (*time.Time, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return nil, err
	}
	if b.startedAt == nil {
		r.BackupStartedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return b.startedAt, nil
}

func (r *mqlRedisdbInstance) backupEndedAt() (*time.Time, error) {
	b, err := r.fetchBackup()
	if err != nil {
		return nil, err
	}
	if b.endedAt == nil {
		r.BackupEndedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return b.endedAt, nil
}
