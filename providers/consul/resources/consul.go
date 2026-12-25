// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/consul/connection"
	"go.mondoo.com/mql/types"
)

// mqlConsulInternal caches the agent's self report. Nearly every field on this
// resource is read out of that one payload, so a query touching several of them
// costs a single request rather than one per field.
type mqlConsulInternal struct {
	selfOnce loadOnce
	self     *agentSelf
	selfErr  error

	catalog consulCatalogCache
	tenancy consulTenancyCache
}

func (r *mqlConsul) id() (string, error) {
	conn, err := consulConn(r.MqlRuntime)
	if err != nil {
		return "", err
	}
	return connection.NewConsulAgentIdentifier(conn.Host()), nil
}

// consulConn pulls the connection off the runtime.
func consulConn(runtime *plugin.Runtime) (*connection.ConsulConnection, error) {
	conn, ok := runtime.Connection.(*connection.ConsulConnection)
	if !ok {
		return nil, errors.New("no Consul connection on the runtime")
	}
	return conn, nil
}

// consulClient returns the configured API client.
func consulClient(runtime *plugin.Runtime) (*consulapi.Client, error) {
	conn, err := consulConn(runtime)
	if err != nil {
		return nil, err
	}
	return conn.Client(), nil
}

// fetchSelf reads the agent's self report once per resource instance.
func (r *mqlConsul) fetchSelf() (*agentSelf, error) {
	if err := r.selfOnce.Do(func() {
		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.selfErr = err
			return
		}
		raw, err := client.Agent().Self()
		if err != nil {
			r.selfErr = classifyError(err, "agent:read")
			return
		}
		r.self, r.selfErr = decodeAgentSelf(raw)
	}, &r.selfErr); err != nil {
		return nil, err
	}
	return r.self, nil
}

func (r *mqlConsul) datacenter() (string, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return "", err
	}
	return self.Config.Datacenter, nil
}

func (r *mqlConsul) primaryDatacenter() (string, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return "", err
	}
	return self.Config.PrimaryDatacenter, nil
}

func (r *mqlConsul) version() (string, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return "", err
	}
	return self.Config.Version, nil
}

func (r *mqlConsul) enterprise() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	return self.isEnterprise(), nil
}

func (r *mqlConsul) revision() (string, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return "", err
	}
	return self.Config.Revision, nil
}

func (r *mqlConsul) buildDate() (*time.Time, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}
	built := self.Config.buildTime()
	if built == nil {
		// A build reporting no timestamp is reported as null rather than as
		// the zero time, which would render as a date in year one.
		r.BuildDate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return built, nil
}

func (r *mqlConsul) server() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	return self.Config.Server, nil
}

func (r *mqlConsul) gossipEncrypted() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	encrypted, present, err := self.serfEncrypted("serf_lan")
	if err != nil {
		return false, err
	}
	if !present {
		// Every agent runs a LAN gossip pool, so a missing pool means the
		// payload was not an agent self report. Reporting false here would say
		// "not encrypted" about something that was never read.
		return false, errors.New("the Consul agent reported no LAN gossip pool")
	}
	return encrypted, nil
}

func (r *mqlConsul) wanGossipEncrypted() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	encrypted, present, err := self.serfEncrypted("serf_wan")
	if err != nil {
		return false, err
	}
	if !present {
		// A client agent runs no WAN pool. That is an absent pool rather than
		// an unencrypted one, so the field is null instead of false.
		r.WanGossipEncrypted.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return encrypted, nil
}

func (r *mqlConsul) autoEncryptTls() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	return self.DebugConfig.AutoEncryptTLS, nil
}

func (r *mqlConsul) autoEncryptAllowTls() (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	return self.DebugConfig.AutoEncryptAllowTLS, nil
}

func (r *mqlConsul) httpAddresses() ([]any, error) {
	return r.listenAddresses(&r.HttpAddresses, func(c *agentDebugConfig) []string { return c.HTTPAddrs })
}

func (r *mqlConsul) httpsAddresses() ([]any, error) {
	return r.listenAddresses(&r.HttpsAddresses, func(c *agentDebugConfig) []string { return c.HTTPSAddrs })
}

// listenAddresses reads one list of listeners. The agent writes a TCP listener
// as "tcp://host:port".
func (r *mqlConsul) listenAddresses(field *plugin.TValue[[]any], read func(*agentDebugConfig) []string) ([]any, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}
	addrs := read(&self.DebugConfig)
	if addrs == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(addrs))
	for _, addr := range addrs {
		res = append(res, strings.TrimPrefix(addr, "tcp://"))
	}
	return res, nil
}

func (r *mqlConsul) uiEnabled() (bool, error) {
	return r.optionalSetting(&r.UiEnabled, (*agentDebugConfig).uiEnabled)
}

func (r *mqlConsul) remoteScriptChecksEnabled() (bool, error) {
	return r.optionalSetting(&r.RemoteScriptChecksEnabled, func(c *agentDebugConfig) *bool { return c.EnableRemoteScriptChecks })
}

// optionalSetting reads a setting that is null when the agent does not report
// it.
func (r *mqlConsul) optionalSetting(field *plugin.TValue[bool], read func(*agentDebugConfig) *bool) (bool, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return false, err
	}
	v := read(&self.DebugConfig)
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

func (r *mqlConsul) tlsListeners() ([]any, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}

	scopes := self.DebugConfig.tlsScopes()
	res := make([]any, 0, len(scopes))
	for _, scoped := range scopes {
		listener, err := CreateResource(r.MqlRuntime, "consul.tlsListener", map[string]*llx.RawData{
			"__id":                 llx.StringData(r.__id + "/tls/" + scoped.Scope),
			"scope":                llx.StringData(scoped.Scope),
			"verifyIncoming":       llx.BoolData(scoped.Config.VerifyIncoming),
			"verifyOutgoing":       llx.BoolData(scoped.Config.VerifyOutgoing),
			"verifyServerHostname": llx.BoolData(scoped.Config.VerifyServerHostname),
			"tlsMinVersion":        llx.StringData(scoped.Config.TLSMinVersion),
			"cipherSuites":         llx.ArrayData(convert.SliceAnyToInterface(scoped.Config.CipherSuites), types.String),
			"caFile":               llx.StringData(scoped.Config.CAFile),
			"caPath":               llx.StringData(scoped.Config.CAPath),
			"certFile":             llx.StringData(scoped.Config.CertFile),
			"useAutoCert":          llx.BoolData(scoped.Config.UseAutoCert),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, listener)
	}
	return res, nil
}

// consulRoot returns the root resource of the connection. It is created once
// per connection and cached by the runtime, so the agent's self report it holds
// is read once however many resources ask for it.
func consulRoot(runtime *plugin.Runtime) (*mqlConsul, error) {
	res, err := CreateResource(runtime, "consul", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlConsul), nil
}

// rootDebugConfig reads the agent's resolved runtime configuration through the
// root resource.
func rootDebugConfig(runtime *plugin.Runtime) (*agentDebugConfig, error) {
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, err
	}
	self, err := root.fetchSelf()
	if err != nil {
		return nil, err
	}
	return &self.DebugConfig, nil
}

func (r *mqlConsulAcl) enabled() (bool, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	return debug.aclEnabled(), nil
}

func (r *mqlConsulAcl) defaultPolicy() (string, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return "", err
	}
	return debug.aclDefaultPolicy(), nil
}

func (r *mqlConsulAcl) downPolicy() (string, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return "", err
	}
	return debug.aclDownPolicy(), nil
}

func (r *mqlConsulAcl) defaultDeny() (bool, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	return aclDefaultDeny(debug.aclEnabled(), debug.aclDefaultPolicy()), nil
}

func (r *mqlConsulAcl) tokenReplication() (bool, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	return debug.ACLTokenReplication, nil
}

func (r *mqlConsulAcl) keyListPolicyEnabled() (bool, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	return debug.ACLEnableKeyListPolicy, nil
}

func (r *mqlConsulMesh) enabled() (bool, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	return debug.ConnectEnabled, nil
}

func (r *mqlConsulMesh) defaultIntentionPolicy() (string, error) {
	debug, err := rootDebugConfig(r.MqlRuntime)
	if err != nil {
		return "", err
	}
	return debug.defaultIntentionPolicy(), nil
}

func (r *mqlConsulMesh) defaultDeny() (bool, error) {
	policy, err := r.defaultIntentionPolicy()
	if err != nil {
		return false, err
	}
	return policy == intentionPolicyDeny, nil
}

func initConsulTlsListener(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	scope, ok := stringArg(args, "scope")
	if !ok {
		return nil, nil, errors.New("consul.tlsListener requires a scope")
	}
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	listeners := root.GetTlsListeners()
	if listeners.Error != nil {
		return nil, nil, listeners.Error
	}
	for _, item := range listeners.Data {
		listener := item.(*mqlConsulTlsListener)
		if listener.Scope.Data == scope {
			return nil, listener, nil
		}
	}
	return nil, nil, fmt.Errorf("consul.tlsListener with scope %q not found", scope)
}
