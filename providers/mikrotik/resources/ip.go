// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// --- ip.address ---

type mqlMikrotikIpAddressInternal struct {
	cacheInterface string
}

func newMikrotikIpAddress(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	id := row[".id"]
	if id == "" {
		id = row["address"] + "/" + row["interface"]
	}
	res, err := CreateResource(runtime, "mikrotik.ip.address", map[string]*llx.RawData{
		"__id":            llx.StringData("mikrotik.ip.address/" + id),
		"address":         llx.StringData(row["address"]),
		"network":         llx.StringData(row["network"]),
		"actualInterface": llx.StringData(row["actual-interface"]),
		"disabled":        boolField(row, "disabled"),
		"dynamic":         boolField(row, "dynamic"),
		"invalid":         boolField(row, "invalid"),
		"comment":         llx.StringData(row["comment"]),
	})
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikIpAddress).cacheInterface = row["interface"]
	return res, nil
}

func (r *mqlMikrotikIpAddress) compute_interface() (*mqlMikrotikInterface, error) {
	if r.cacheInterface == "" {
		r.Interface.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return interfaceByName(r.MqlRuntime, r.cacheInterface)
}

// --- ipv6.address ---

type mqlMikrotikIpv6AddressInternal struct {
	cacheInterface string
}

func newMikrotikIpv6Address(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	id := row[".id"]
	if id == "" {
		id = row["address"] + "/" + row["interface"]
	}
	res, err := CreateResource(runtime, "mikrotik.ipv6.address", map[string]*llx.RawData{
		"__id":            llx.StringData("mikrotik.ipv6.address/" + id),
		"address":         llx.StringData(row["address"]),
		"fromPool":        llx.StringData(row["from-pool"]),
		"actualInterface": llx.StringData(row["actual-interface"]),
		"advertise":       boolField(row, "advertise"),
		"eui64":           boolField(row, "eui-64"),
		"noDad":           boolField(row, "no-dad"),
		"linkLocal":       boolField(row, "link-local"),
		"disabled":        boolField(row, "disabled"),
		"dynamic":         boolField(row, "dynamic"),
		"invalid":         boolField(row, "invalid"),
		"comment":         llx.StringData(row["comment"]),
	})
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikIpv6Address).cacheInterface = row["interface"]
	return res, nil
}

func (r *mqlMikrotikIpv6Address) compute_interface() (*mqlMikrotikInterface, error) {
	if r.cacheInterface == "" {
		r.Interface.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return interfaceByName(r.MqlRuntime, r.cacheInterface)
}

// --- ip.route ---

// routeBlackhole reports whether a route discards the traffic it matches.
// RouterOS 7 reports it as an attribute without a value, present only on a
// blackhole route.
func routeBlackhole(row map[string]string) *llx.RawData {
	if v, ok := row["blackhole"]; ok && v == "" {
		return llx.BoolData(true)
	}
	return flagField(row, "blackhole")
}

func newMikrotikRoute(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	return CreateResource(runtime, "mikrotik.ip.route", routeArgs(row))
}

func routeArgs(row map[string]string) map[string]*llx.RawData {
	id := row[".id"]
	if id == "" {
		id = row["dst-address"] + "/" + row["gateway"]
	}
	return map[string]*llx.RawData{
		"__id":         llx.StringData("mikrotik.ip.route/" + id),
		"dstAddress":   llx.StringData(row["dst-address"]),
		"gateway":      llx.StringData(row["gateway"]),
		"immediateGw":  llx.StringData(row["immediate-gw"]),
		"distance":     intField(row, "distance"),
		"scope":        intField(row, "scope"),
		"targetScope":  intField(row, "target-scope"),
		"routingTable": llx.StringData(row["routing-table"]),
		"prefSrc":      llx.StringData(row["pref-src"]),
		"vrfInterface": llx.StringData(row["vrf-interface"]),
		"blackhole":    routeBlackhole(row),
		"active":       flagField(row, "active"),
		"dynamic":      flagField(row, "dynamic"),
		"static":       flagField(row, "static"),
		"connect":      flagField(row, "connect"),
		"ecmp":         flagField(row, "ecmp"),
		"disabled":     flagField(row, "disabled"),
		"comment":      llx.StringData(row["comment"]),
	}
}

// --- ip.pool ---

func poolArgs(row map[string]string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":     llx.StringData("mikrotik.ip.pool/" + row["name"]),
		"name":     llx.StringData(row["name"]),
		"ranges":   listField(row, "ranges"),
		"nextPool": llx.StringData(row["next-pool"]),
	}
}

func newMikrotikIpPool(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	return CreateResource(runtime, "mikrotik.ip.pool", poolArgs(row))
}

func initMikrotikIpPool(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 || args["name"] == nil {
		return args, nil, nil
	}
	name, ok := args["name"].Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}
	rows, err := mikrotikConn(runtime).Print("/ip/pool")
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if row["name"] == name {
			return poolArgs(row), nil, nil
		}
	}
	// The listing completed and named no such pool. Falling through would build
	// a resource carrying only the name, leaving every other field unset, so a
	// query would read empty data rather than an error.
	return nil, nil, fmt.Errorf("mikrotik.ip.pool %q not found", name)
}

// --- ip.service ---

// serviceAddress returns the source restriction of an /ip/service row.
// RouterOS 7.25.1 reports it as `available-from`; 7.23.2 and earlier call
// it `address`. A row that carries neither, such as the dynamic `btest` and
// `discover` entries, yields an empty string.
func serviceAddress(row map[string]string) string {
	if v, ok := row["available-from"]; ok {
		return v
	}
	return row["address"]
}

// serviceRows drops the session rows from an /ip/service reply. RouterOS lists
// each open management session, the scanner's own API login included, as a
// dynamic row flagged `connection` that repeats the service name with the
// session's local and remote address and no source restriction. It is a
// session, not a listener, so it would list the service twice, the second
// time without its restriction.
func serviceRows(rows []map[string]string) []map[string]string {
	out := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		if row["connection"] == "true" {
			continue
		}
		out = append(out, row)
	}
	return out
}

func newMikrotikService(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "mikrotik.ip.service", map[string]*llx.RawData{
		"__id":        llx.StringData(rowID("mikrotik.ip.service/", row, row["name"], row["port"], row["proto"])),
		"name":        llx.StringData(row["name"]),
		"port":        intField(row, "port"),
		"address":     llx.StringData(serviceAddress(row)),
		"certificate": llx.StringData(row["certificate"]),
		"tlsVersion":  llx.StringData(row["tls-version"]),
		"vrf":         llx.StringData(row["vrf"]),
		"maxSessions": intField(row, "max-sessions"),
		"disabled":    boolField(row, "disabled"),
		"invalid":     boolField(row, "invalid"),
		"dynamic":     boolField(row, "dynamic"),
	})
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikIpService).cacheCertificate = certificateRefName(row["certificate"])
	return res, nil
}

// --- ip.firewall.filter ---

func newMikrotikFirewallFilter(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	args := firewallRuleArgs("mikrotik.ip.firewall.filter/", row)
	args["connectionState"] = llx.StringData(row["connection-state"])
	args["matchers"] = firewallMatchers(row)
	return CreateResource(runtime, "mikrotik.ip.firewall.filter", args)
}

// --- ip.firewall.nat ---

func newMikrotikFirewallNat(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	args := firewallRuleArgs("mikrotik.ip.firewall.nat/", row)
	args["toAddresses"] = llx.StringData(row["to-addresses"])
	args["toPorts"] = llx.StringData(row["to-ports"])
	return CreateResource(runtime, "mikrotik.ip.firewall.nat", args)
}

// --- ip.dhcp.server ---

type mqlMikrotikIpDhcpServerInternal struct {
	cacheInterface   string
	cacheAddressPool string
}

func newMikrotikDhcpServer(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "mikrotik.ip.dhcp.server", map[string]*llx.RawData{
		"__id":          llx.StringData("mikrotik.ip.dhcp.server/" + row["name"]),
		"name":          llx.StringData(row["name"]),
		"leaseTime":     llx.StringData(row["lease-time"]),
		"authoritative": llx.StringData(row["authoritative"]),
		"addArp":        flagField(row, "add-arp"),
		"dynamic":       boolField(row, "dynamic"),
		"disabled":      boolField(row, "disabled"),
		"invalid":       boolField(row, "invalid"),
		"comment":       llx.StringData(row["comment"]),
	})
	if err != nil {
		return nil, err
	}
	srv := res.(*mqlMikrotikIpDhcpServer)
	srv.cacheInterface = row["interface"]
	srv.cacheAddressPool = row["address-pool"]
	return res, nil
}

func initMikrotikIpDhcpServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 || args["name"] == nil {
		return args, nil, nil
	}
	name, ok := args["name"].Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}
	rows, err := mikrotikConn(runtime).Print("/ip/dhcp-server")
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if row["name"] == name {
			res, err := newMikrotikDhcpServer(runtime, row)
			if err != nil {
				return nil, nil, err
			}
			return nil, res, nil
		}
	}
	return nil, nil, fmt.Errorf("mikrotik.ip.dhcp.server %q not found", name)
}

func (r *mqlMikrotikIpDhcpServer) compute_interface() (*mqlMikrotikInterface, error) {
	if r.cacheInterface == "" {
		r.Interface.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return interfaceByName(r.MqlRuntime, r.cacheInterface)
}

func (r *mqlMikrotikIpDhcpServer) addressPool() (*mqlMikrotikIpPool, error) {
	if r.cacheAddressPool == "" || r.cacheAddressPool == "static-only" {
		r.AddressPool.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "mikrotik.ip.pool", map[string]*llx.RawData{
		"name": llx.StringData(r.cacheAddressPool),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMikrotikIpPool), nil
}

func (r *mqlMikrotikIpDhcpServer) leases() ([]any, error) {
	conn := mikrotikConn(r.MqlRuntime)
	rows, err := conn.Print("/ip/dhcp-server/lease")
	if err != nil {
		return nil, err
	}
	name := r.Name.Data
	res := []any{}
	for _, row := range rows {
		if row["server"] != name {
			continue
		}
		lease, err := newMikrotikDhcpLease(r.MqlRuntime, row)
		if err != nil {
			return nil, err
		}
		res = append(res, lease)
	}
	return res, nil
}

// --- ip.dhcp.lease ---

type mqlMikrotikIpDhcpLeaseInternal struct {
	cacheServer string
}

func newMikrotikDhcpLease(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	id := row[".id"]
	if id == "" {
		id = row["address"] + "/" + row["mac-address"]
	}
	res, err := CreateResource(runtime, "mikrotik.ip.dhcp.lease", map[string]*llx.RawData{
		"__id":             llx.StringData("mikrotik.ip.dhcp.lease/" + id),
		"address":          llx.StringData(row["address"]),
		"macAddress":       llx.StringData(row["mac-address"]),
		"clientId":         llx.StringData(row["client-id"]),
		"hostName":         llx.StringData(row["host-name"]),
		"status":           llx.StringData(row["status"]),
		"expiresAfter":     llx.StringData(row["expires-after"]),
		"lastSeen":         llx.StringData(row["last-seen"]),
		"activeAddress":    llx.StringData(row["active-address"]),
		"activeMacAddress": llx.StringData(row["active-mac-address"]),
		"dynamic":          boolField(row, "dynamic"),
		"blocked":          boolField(row, "blocked"),
		"disabled":         boolField(row, "disabled"),
		"comment":          llx.StringData(row["comment"]),
	})
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikIpDhcpLease).cacheServer = row["server"]
	return res, nil
}

func (r *mqlMikrotikIpDhcpLease) server() (*mqlMikrotikIpDhcpServer, error) {
	if r.cacheServer == "" {
		r.Server.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "mikrotik.ip.dhcp.server", map[string]*llx.RawData{
		"name": llx.StringData(r.cacheServer),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMikrotikIpDhcpServer), nil
}

// --- ip.neighbor ---

type mqlMikrotikIpNeighborInternal struct {
	cacheInterface string
}

func newMikrotikNeighbor(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	id := row[".id"]
	if id == "" {
		id = row["mac-address"] + "/" + row["interface"]
	}
	res, err := CreateResource(runtime, "mikrotik.ip.neighbor", map[string]*llx.RawData{
		"__id":       llx.StringData("mikrotik.ip.neighbor/" + id),
		"address":    llx.StringData(row["address"]),
		"address4":   llx.StringData(row["address4"]),
		"address6":   llx.StringData(row["address6"]),
		"macAddress": llx.StringData(row["mac-address"]),
		"identity":   llx.StringData(row["identity"]),
		"platform":   llx.StringData(row["platform"]),
		"version":    llx.StringData(row["version"]),
		"board":      llx.StringData(row["board"]),
	})
	if err != nil {
		return nil, err
	}
	// RouterOS reports the local interface as either "interface" or
	// "interface-name" depending on version
	iface := row["interface"]
	if iface == "" {
		iface = row["interface-name"]
	}
	res.(*mqlMikrotikIpNeighbor).cacheInterface = iface
	return res, nil
}

func (r *mqlMikrotikIpNeighbor) compute_interface() (*mqlMikrotikInterface, error) {
	if r.cacheInterface == "" {
		r.Interface.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return interfaceByName(r.MqlRuntime, r.cacheInterface)
}

// --- user ---

type mqlMikrotikUserInternal struct {
	cacheGroup string
}

func userArgs(row map[string]string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringData("mikrotik.user/" + row["name"]),
		"name":              llx.StringData(row["name"]),
		"group":             llx.StringData(row["group"]),
		"address":           llx.StringData(row["address"]),
		"lastLoggedIn":      llx.StringData(row["last-logged-in"]),
		"disabled":          boolField(row, "disabled"),
		"comment":           llx.StringData(row["comment"]),
		"inactivityPolicy":  stringField(row, "inactivity-policy"),
		"inactivityTimeout": stringField(row, "inactivity-timeout"),
	}
}

func newMikrotikUser(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "mikrotik.user", userArgs(row))
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikUser).cacheGroup = row["group"]
	return res, nil
}

func (r *mqlMikrotikUser) userGroup() (*mqlMikrotikUserGroup, error) {
	if r.cacheGroup == "" {
		r.UserGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "mikrotik.userGroup", map[string]*llx.RawData{
		"name": llx.StringData(r.cacheGroup),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMikrotikUserGroup), nil
}

// --- user.sshKey ---

type mqlMikrotikUserSshKeyInternal struct {
	cacheUser string
}

// userSshKeyArgs maps a `/user/ssh-keys` row. RouterOS 7.24 reports the key's
// comment as `info`; earlier releases call the same column `key-owner`.
func userSshKeyArgs(row map[string]string) map[string]*llx.RawData {
	owner, ok := row["info"]
	if !ok {
		owner = row["key-owner"]
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(rowID("mikrotik.user.sshKey/", row, row["user"], row["fingerprint"], row["bits"], owner)),
		"keyType":     stringField(row, "key-type"),
		"bits":        intField(row, "bits"),
		"keyOwner":    llx.StringData(owner),
		"fingerprint": stringField(row, "fingerprint"),
	}
}

func newMikrotikUserSshKey(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "mikrotik.user.sshKey", userSshKeyArgs(row))
	if err != nil {
		return nil, err
	}
	res.(*mqlMikrotikUserSshKey).cacheUser = row["user"]
	return res, nil
}

// userSshKeyRows returns the `/user/ssh-keys` rows that belong to user.
func userSshKeyRows(rows []map[string]string, user string) []map[string]string {
	out := []map[string]string{}
	for _, row := range rows {
		if row["user"] == user {
			out = append(out, row)
		}
	}
	return out
}

func (r *mqlMikrotik) userSshKeys() ([]any, error) {
	rows, err := mikrotikConn(r.MqlRuntime).Print("/user/ssh-keys")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, rows, newMikrotikUserSshKey)
}

func (r *mqlMikrotikUser) sshKeys() ([]any, error) {
	rows, err := mikrotikConn(r.MqlRuntime).Print("/user/ssh-keys")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, userSshKeyRows(rows, r.Name.Data), newMikrotikUserSshKey)
}

// user resolves the key's owner in the cached `/user` list.
func (r *mqlMikrotikUserSshKey) user() (*mqlMikrotikUser, error) {
	if r.cacheUser != "" {
		rows, err := mikrotikConn(r.MqlRuntime).Print("/user")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if row["name"] == r.cacheUser {
				res, err := newMikrotikUser(r.MqlRuntime, row)
				if err != nil {
					return nil, err
				}
				return res.(*mqlMikrotikUser), nil
			}
		}
	}
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- user.group ---

func userGroupArgs(row map[string]string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":    llx.StringData("mikrotik.userGroup/" + row["name"]),
		"name":    llx.StringData(row["name"]),
		"policy":  listField(row, "policy"),
		"skin":    llx.StringData(row["skin"]),
		"comment": llx.StringData(row["comment"]),
	}
}

func newMikrotikUserGroup(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	return CreateResource(runtime, "mikrotik.userGroup", userGroupArgs(row))
}

func initMikrotikUserGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 || args["name"] == nil {
		return args, nil, nil
	}
	name, ok := args["name"].Value.(string)
	if !ok || name == "" {
		return args, nil, nil
	}
	rows, err := mikrotikConn(runtime).Print("/user/group")
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if row["name"] == name {
			return userGroupArgs(row), nil, nil
		}
	}
	return nil, nil, fmt.Errorf("mikrotik.userGroup %q not found", name)
}
