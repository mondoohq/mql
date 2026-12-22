// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/nomad/api"
)

// AgentInfo is the part of /v1/agent/self the provider reports. The agent
// returns its whole configuration; only the settings below are decoded, so
// no other value of the configuration, secret or not, reaches the provider's
// output.
type AgentInfo struct {
	Name       string
	Region     string
	Datacenter string
	Version    string
	DevMode    bool
	// Debug endpoints
	EnableDebug bool

	ServerEnabled       bool
	ClientEnabled       bool
	BootstrapExpect     int64
	AuthoritativeRegion string

	ACLEnabled               bool
	ACLTokenTTL              time.Duration
	ACLTokenMinExpirationTTL time.Duration
	ACLTokenMaxExpirationTTL time.Duration

	TLSHTTP                 bool
	TLSRPC                  bool
	TLSVerifyServerHostname bool
	TLSVerifyHTTPSClient    bool
	TLSMinVersion           string
	TLSRPCUpgradeMode       bool

	// GossipEncrypted is nil when the agent does not gossip (a client).
	GossipEncrypted *bool
	AuditEnabled    bool

	// HTTPAddresses are the addresses the HTTP API listens on. Nil when the
	// agent does not report them.
	HTTPAddresses []string

	// MemberName is the serf name of the agent when it runs as server.
	MemberName string
}

// agentConfig mirrors the JSON keys of command/agent.Config that AgentInfo
// reads. The struct has no json tags upstream, so the keys are the Go field
// names, and durations are nanoseconds.
type agentConfig struct {
	Region      string
	Datacenter  string
	NodeName    string
	DevMode     bool
	EnableDebug bool
	BindAddr    string
	Addresses   *struct {
		// HTTP is a list of bind addresses separated by spaces.
		HTTP string
	}
	Ports *struct {
		HTTP int
	}
	ACL *struct {
		Enabled               bool
		TokenTTL              time.Duration
		TokenMinExpirationTTL time.Duration
		TokenMaxExpirationTTL time.Duration
	}
	TLSConfig *struct {
		EnableHTTP           bool
		EnableRPC            bool
		VerifyServerHostname bool
		VerifyHTTPSClient    bool
		TLSMinVersion        string
		RPCUpgradeMode       bool
	}
	Server *struct {
		Enabled             bool
		BootstrapExpect     int64
		AuthoritativeRegion string
	}
	Client *struct {
		Enabled bool
	}
	Audit *struct {
		Enabled *bool
	}
	Version *struct {
		Version           string
		VersionPrerelease string
		VersionMetadata   string
	}
}

// httpAddresses joins the addresses the HTTP API binds to with its port. An
// agent without an address of its own for HTTP uses the general bind address.
func httpAddresses(cfg *agentConfig) []string {
	var hosts []string
	if cfg.Addresses != nil {
		hosts = strings.Fields(cfg.Addresses.HTTP)
	}
	if len(hosts) == 0 && cfg.BindAddr != "" {
		hosts = []string{cfg.BindAddr}
	}
	if cfg.Ports == nil || cfg.Ports.HTTP == 0 {
		return hosts
	}
	addrs := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		addrs = append(addrs, net.JoinHostPort(host, strconv.Itoa(cfg.Ports.HTTP)))
	}
	if len(addrs) == 0 {
		return nil
	}
	return addrs
}

// DecodeAgentSelf turns the answer of /v1/agent/self into AgentInfo.
func DecodeAgentSelf(self *api.AgentSelf) (*AgentInfo, error) {
	if self == nil {
		return nil, fmt.Errorf("the agent returned no data on /v1/agent/self")
	}
	raw, err := json.Marshal(self.Config)
	if err != nil {
		return nil, err
	}
	var cfg agentConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("cannot read the agent configuration: %w", err)
	}

	info := &AgentInfo{
		Name:        cfg.NodeName,
		Region:      cfg.Region,
		Datacenter:  cfg.Datacenter,
		DevMode:     cfg.DevMode,
		EnableDebug: cfg.EnableDebug,
		MemberName:  self.Member.Name,
	}
	if self.Member.Name != "" && info.Name == "" {
		info.Name = self.Member.Name
	}
	info.HTTPAddresses = httpAddresses(&cfg)
	if v := cfg.Version; v != nil {
		info.Version = v.Version
		if v.VersionPrerelease != "" {
			info.Version += "-" + v.VersionPrerelease
		}
		if v.VersionMetadata != "" {
			info.Version += "+" + v.VersionMetadata
		}
	}
	if a := cfg.ACL; a != nil {
		info.ACLEnabled = a.Enabled
		info.ACLTokenTTL = a.TokenTTL
		info.ACLTokenMinExpirationTTL = a.TokenMinExpirationTTL
		info.ACLTokenMaxExpirationTTL = a.TokenMaxExpirationTTL
	}
	if t := cfg.TLSConfig; t != nil {
		info.TLSHTTP = t.EnableHTTP
		info.TLSRPC = t.EnableRPC
		info.TLSVerifyServerHostname = t.VerifyServerHostname
		info.TLSVerifyHTTPSClient = t.VerifyHTTPSClient
		info.TLSMinVersion = t.TLSMinVersion
		info.TLSRPCUpgradeMode = t.RPCUpgradeMode
	}
	if s := cfg.Server; s != nil {
		info.ServerEnabled = s.Enabled
		info.BootstrapExpect = s.BootstrapExpect
		info.AuthoritativeRegion = s.AuthoritativeRegion
	}
	if c := cfg.Client; c != nil {
		info.ClientEnabled = c.Enabled
	}
	if a := cfg.Audit; a != nil && a.Enabled != nil {
		info.AuditEnabled = *a.Enabled
	}
	// A server reports the state of its serf pool, which says whether gossip
	// is encrypted without returning the key. A client has no serf pool.
	if serf, ok := self.Stats["serf"]; ok {
		if v, err := strconv.ParseBool(serf["encrypted"]); err == nil {
			info.GossipEncrypted = &v
		}
	}
	return info, nil
}
