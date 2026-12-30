// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/linode/connection"
	"go.mondoo.com/mql/types"
)

// OAuth scopes the read calls of this provider need. A refused call names
// the scope, so the error says what to add to the token.
const (
	scopeAccount       = "account:read_only"
	scopeLinodes       = "linodes:read_only"
	scopeFirewall      = "firewall:read_only"
	scopeLKE           = "lke:read_only"
	scopeNodeBalancers = "nodebalancers:read_only"
	scopeObjectStorage = "object_storage:read_only"
	scopeVolumes       = "volumes:read_only"
	scopeStackScripts  = "stackscripts:read_only"
	scopeDatabases     = "databases:read_only"
	scopeDomains       = "domains:read_only"
	scopeEvents        = "events:read_only"
	scopeVPC           = "vpc:read_only"
)

// pageSize is the largest page the Linode API serves. The SDK walks every
// page of a list when no page is set, so a larger page only means fewer
// round trips.
const pageSize = 500

func conn(runtime *plugin.Runtime) *connection.LinodeConnection {
	return runtime.Connection.(*connection.LinodeConnection)
}

func ctx() context.Context {
	return context.Background()
}

func allPages() *linodego.ListOptions {
	return &linodego.ListOptions{PageSize: pageSize}
}

// classifyError wraps a failed Linode API read in the error kind the
// server's answer supports (ADR 046): 401 is Unauthenticated, 403 is
// Forbidden naming the OAuth scope the call needs, 429 is TooManyRequests and
// a 503 is Unavailable. Anything else, including every transport failure, is
// returned as is.
func classifyError(err error, scope string) error {
	if err == nil {
		return nil
	}
	var lErr *linodego.Error
	if !errors.As(err, &lErr) || lErr == nil {
		return err
	}
	status := lErr.StatusCode()
	switch {
	case status == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case status == http.StatusForbidden:
		if scope != "" {
			return llx.Forbidden(err, llx.WithPermissions(scope))
		}
		return llx.Forbidden(err)
	case status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if lErr.Response != nil {
			if s, perr := strconv.Atoi(lErr.Response.Header.Get("Retry-After")); perr == nil && s > 0 {
				opts = append(opts, llx.WithRetryAfter(time.Duration(s)*time.Second))
			}
		}
		return llx.TooManyRequests(err, opts...)
	case status >= 500 && status < 600:
		return plugin.ClassifyHTTPStatus(err, status, nil)
	}
	return err
}

// root returns the cached root resource, whose lists resolve typed
// references without another API call per item.
func root(runtime *plugin.Runtime) (*mqlLinode, error) {
	res, err := CreateResource(runtime, "linode", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLinode), nil
}

func strSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func strArrayData(in []string) *llx.RawData {
	return llx.ArrayData(strSlice(in), types.String)
}

// optString reports an empty string as null: the Linode API returns null
// for unset optional strings, which the SDK decodes to "".
func optString(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

// enabledFlag turns an `enabled`/`disabled` API value into a bool. Any other
// value, including an absent one, is null: the API did not say.
func enabledFlag(s string) *llx.RawData {
	switch s {
	case "enabled":
		return llx.BoolData(true)
	case "disabled":
		return llx.BoolData(false)
	}
	return llx.NilData
}

func (r *mqlLinode) id() (string, error) {
	return "linode", nil
}

func (r *mqlLinode) account() (*mqlLinodeAccount, error) {
	res, err := NewResource(r.MqlRuntime, "linode.account", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLinodeAccount), nil
}

// initLinodeAccount reads the account and its settings. Both reads need the
// account:read_only scope.
func initLinodeAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	c := conn(runtime)
	account := c.Account()
	if account == nil {
		var err error
		account, err = c.Client().GetAccount(ctx())
		if err != nil {
			return nil, nil, classifyError(err, scopeAccount)
		}
	}
	settings, err := c.Client().GetAccountSettings(ctx())
	if err != nil {
		return nil, nil, classifyError(err, scopeAccount)
	}
	for k, v := range accountArgs(account, settings) {
		args[k] = v
	}
	return args, nil, nil
}

func accountArgs(a *linodego.Account, s *linodego.AccountSettings) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("linode.account/" + a.EUUID),
		"euuid":                   llx.StringData(a.EUUID),
		"company":                 llx.StringData(a.Company),
		"email":                   llx.StringData(a.Email),
		"country":                 llx.StringData(a.Country),
		"activatedAt":             llx.TimeDataPtr(a.ActiveSince),
		"billingSource":           llx.StringData(a.BillingSource),
		"capabilities":            strArrayData(a.Capabilities),
		"backupsEnabled":          llx.BoolData(s.BackupsEnabled),
		"managedEnabled":          llx.BoolData(s.Managed),
		"networkHelperEnabled":    llx.BoolData(s.NetworkHelper),
		"longviewSubscription":    llx.StringDataPtr(s.LongviewSubscription),
		"objectStorageStatus":     llx.StringDataPtr(s.ObjectStorage),
		"interfacesForNewLinodes": optString(string(s.InterfacesForNewLinodes)),
		"maintenancePolicy":       optString(s.MaintenancePolicy),
	}
}

func (r *mqlLinodeAccount) id() (string, error) {
	return "linode.account/" + r.Euuid.Data, nil
}

// mqlLinodeAccountInternal keeps the default firewalls of the account, which
// one call returns for all four kinds of new resources.
type mqlLinodeAccountInternal struct {
	firewallSettingsLock sync.Mutex
	firewallSettings     *linodego.FirewallSettings
}

// firewallDefaults reads the default firewalls once. The read needs the
// firewall:read_only scope, which the account itself does not, so it is not
// part of the account init. A failed read is not kept: the runtime caches
// the error of the field that asked.
func (r *mqlLinodeAccount) firewallDefaults() (linodego.DefaultFirewallIDs, error) {
	r.firewallSettingsLock.Lock()
	defer r.firewallSettingsLock.Unlock()
	if r.firewallSettings == nil {
		settings, err := conn(r.MqlRuntime).Client().GetFirewallSettings(ctx())
		if err != nil {
			return linodego.DefaultFirewallIDs{}, classifyError(err, scopeFirewall)
		}
		if settings == nil {
			settings = &linodego.FirewallSettings{}
		}
		r.firewallSettings = settings
	}
	return r.firewallSettings.DefaultFirewallIDs, nil
}

// defaultFirewall resolves one of the account's default firewalls through
// the root firewall list. It returns nil when the account sets no default
// of that kind, or the firewall is not in the list.
func (r *mqlLinodeAccount) defaultFirewall(pick func(linodego.DefaultFirewallIDs) *int) (*mqlLinodeFirewall, error) {
	ids, err := r.firewallDefaults()
	if err != nil {
		return nil, err
	}
	id := pick(ids)
	if id == nil || *id == 0 {
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.firewallIndex()
	if err != nil {
		return nil, err
	}
	return idx[int64(*id)], nil
}

func (r *mqlLinodeAccount) defaultInstanceFirewall() (*mqlLinodeFirewall, error) {
	fw, err := r.defaultFirewall(func(d linodego.DefaultFirewallIDs) *int { return d.Linode })
	if err == nil && fw == nil {
		r.DefaultInstanceFirewall.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return fw, err
}

func (r *mqlLinodeAccount) defaultNodeBalancerFirewall() (*mqlLinodeFirewall, error) {
	fw, err := r.defaultFirewall(func(d linodego.DefaultFirewallIDs) *int { return d.NodeBalancer })
	if err == nil && fw == nil {
		r.DefaultNodeBalancerFirewall.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return fw, err
}

func (r *mqlLinodeAccount) defaultPublicInterfaceFirewall() (*mqlLinodeFirewall, error) {
	fw, err := r.defaultFirewall(func(d linodego.DefaultFirewallIDs) *int { return d.PublicInterface })
	if err == nil && fw == nil {
		r.DefaultPublicInterfaceFirewall.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return fw, err
}

func (r *mqlLinodeAccount) defaultVpcInterfaceFirewall() (*mqlLinodeFirewall, error) {
	fw, err := r.defaultFirewall(func(d linodego.DefaultFirewallIDs) *int { return d.VPCInterface })
	if err == nil && fw == nil {
		r.DefaultVpcInterfaceFirewall.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return fw, err
}

// mqlLinodeInternal holds the lookup indexes over the root lists. Typed
// references (a volume's instance, a grant's firewall, an instance's
// firewalls) resolve through them, so a scan of N instances and M firewalls
// builds each index once instead of scanning a list per reference. An index
// is built only from a list that was read successfully; a failed read leaves
// it unset, so the next reference reports the same error the runtime cached
// for the list.
type mqlLinodeInternal struct {
	indexLock               sync.Mutex
	instancesByID           map[int64]*mqlLinodeInstance
	firewallsByID           map[int64]*mqlLinodeFirewall
	nodeBalancersByID       map[int64]*mqlLinodeNodeBalancer
	volumesByID             map[int64]*mqlLinodeVolume
	domainsByID             map[int64]*mqlLinodeDomain
	lkeClustersByID         map[int64]*mqlLinodeLkeCluster
	usersByName             map[string]*mqlLinodeUser
	bucketsByID             map[string]*mqlLinodeObjectStorageBucket
	firewallsByInstance     map[int64][]any
	firewallsByNodeBalancer map[int64][]any
	firewallsByInterface    map[int64][]any
	databasesByID           map[int64]*mqlLinodeDatabase
	volumesByInstance       map[int64][]any
	vpcsByID                map[int64]*mqlLinodeVpc
	subnetsByID             map[int64]*mqlLinodeVpcSubnet

	// Kubernetes versions LKE offers, by tier; see lkeVersions.
	lkeVersionsLock   sync.Mutex
	lkeVersionsByTier map[string]*lkeVersionCatalog
}

// buildIndex reads a root list and builds its index once, under the root's
// index lock. build runs only when the index is not set yet.
func buildIndex(r *mqlLinode, list *plugin.TValue[[]any], isSet func() bool, build func([]any)) error {
	if list.Error != nil {
		return list.Error
	}
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if !isSet() {
		build(list.Data)
	}
	return nil
}

func byInt64ID[T any](items []any, idOf func(T) int64) map[int64]T {
	out := make(map[int64]T, len(items))
	for _, x := range items {
		v := x.(T)
		out[idOf(v)] = v
	}
	return out
}

func (r *mqlLinode) instanceIndex() (map[int64]*mqlLinodeInstance, error) {
	err := buildIndex(r, r.GetInstances(), func() bool { return r.instancesByID != nil }, func(items []any) {
		r.instancesByID = byInt64ID(items, func(x *mqlLinodeInstance) int64 { return x.Id.Data })
	})
	return r.instancesByID, err
}

func (r *mqlLinode) firewallIndex() (map[int64]*mqlLinodeFirewall, error) {
	err := buildIndex(r, r.GetFirewalls(), func() bool { return r.firewallsByID != nil }, func(items []any) {
		r.firewallsByID = byInt64ID(items, func(x *mqlLinodeFirewall) int64 { return x.Id.Data })
		// Reverse maps, in firewall list order: one pass over the
		// attachments of every firewall.
		r.firewallsByInstance = map[int64][]any{}
		r.firewallsByNodeBalancer = map[int64][]any{}
		r.firewallsByInterface = map[int64][]any{}
		for _, x := range items {
			fw := x.(*mqlLinodeFirewall)
			for _, id := range fw.cacheInterfaceIDs {
				r.firewallsByInterface[int64(id)] = append(r.firewallsByInterface[int64(id)], fw)
			}
			for _, id := range fw.cacheInstanceIDs {
				r.firewallsByInstance[int64(id)] = append(r.firewallsByInstance[int64(id)], fw)
			}
			for _, id := range fw.cacheNodeBalancerIDs {
				r.firewallsByNodeBalancer[int64(id)] = append(r.firewallsByNodeBalancer[int64(id)], fw)
			}
		}
	})
	return r.firewallsByID, err
}

func (r *mqlLinode) nodeBalancerIndex() (map[int64]*mqlLinodeNodeBalancer, error) {
	err := buildIndex(r, r.GetNodeBalancers(), func() bool { return r.nodeBalancersByID != nil }, func(items []any) {
		r.nodeBalancersByID = byInt64ID(items, func(x *mqlLinodeNodeBalancer) int64 { return x.Id.Data })
	})
	return r.nodeBalancersByID, err
}

func (r *mqlLinode) volumeIndex() (map[int64]*mqlLinodeVolume, error) {
	err := buildIndex(r, r.GetVolumes(), func() bool { return r.volumesByID != nil }, func(items []any) {
		r.volumesByID = byInt64ID(items, func(x *mqlLinodeVolume) int64 { return x.Id.Data })
		r.volumesByInstance = map[int64][]any{}
		for _, x := range items {
			v := x.(*mqlLinodeVolume)
			if v.cacheLinodeID != nil && *v.cacheLinodeID != 0 {
				id := int64(*v.cacheLinodeID)
				r.volumesByInstance[id] = append(r.volumesByInstance[id], v)
			}
		}
	})
	return r.volumesByID, err
}

func (r *mqlLinode) databaseIndex() (map[int64]*mqlLinodeDatabase, error) {
	err := buildIndex(r, r.GetDatabases(), func() bool { return r.databasesByID != nil }, func(items []any) {
		r.databasesByID = byInt64ID(items, func(x *mqlLinodeDatabase) int64 { return x.Id.Data })
	})
	return r.databasesByID, err
}

func (r *mqlLinode) domainIndex() (map[int64]*mqlLinodeDomain, error) {
	err := buildIndex(r, r.GetDomains(), func() bool { return r.domainsByID != nil }, func(items []any) {
		r.domainsByID = byInt64ID(items, func(x *mqlLinodeDomain) int64 { return x.Id.Data })
	})
	return r.domainsByID, err
}

func (r *mqlLinode) lkeClusterIndex() (map[int64]*mqlLinodeLkeCluster, error) {
	err := buildIndex(r, r.GetLkeClusters(), func() bool { return r.lkeClustersByID != nil }, func(items []any) {
		r.lkeClustersByID = byInt64ID(items, func(x *mqlLinodeLkeCluster) int64 { return x.Id.Data })
	})
	return r.lkeClustersByID, err
}

func (r *mqlLinode) userIndex() (map[string]*mqlLinodeUser, error) {
	err := buildIndex(r, r.GetUsers(), func() bool { return r.usersByName != nil }, func(items []any) {
		r.usersByName = make(map[string]*mqlLinodeUser, len(items))
		for _, x := range items {
			u := x.(*mqlLinodeUser)
			r.usersByName[u.Username.Data] = u
		}
	})
	return r.usersByName, err
}

func (r *mqlLinode) bucketIndex() (map[string]*mqlLinodeObjectStorageBucket, error) {
	err := buildIndex(r, r.GetObjectStorageBuckets(), func() bool { return r.bucketsByID != nil }, func(items []any) {
		r.bucketsByID = make(map[string]*mqlLinodeObjectStorageBucket, len(items))
		for _, x := range items {
			b := x.(*mqlLinodeObjectStorageBucket)
			r.bucketsByID[bucketID(b.Region.Data, b.Label.Data)] = b
		}
	})
	return r.bucketsByID, err
}

// firewallsOfInstance returns the firewalls attached to an instance, directly
// or through one of its interfaces, in firewall list order.
func (r *mqlLinode) firewallsOfInstance(id int64) ([]any, error) {
	if _, err := r.firewallIndex(); err != nil {
		return nil, err
	}
	return append([]any{}, r.firewallsByInstance[id]...), nil
}

// firewallsOfInterface returns the firewalls attached to a Linode interface
// itself, in firewall list order.
func (r *mqlLinode) firewallsOfInterface(id int64) ([]any, error) {
	if _, err := r.firewallIndex(); err != nil {
		return nil, err
	}
	return append([]any{}, r.firewallsByInterface[id]...), nil
}

func (r *mqlLinode) firewallsOfNodeBalancer(id int64) ([]any, error) {
	if _, err := r.firewallIndex(); err != nil {
		return nil, err
	}
	return append([]any{}, r.firewallsByNodeBalancer[id]...), nil
}

func (r *mqlLinode) volumesOfInstance(id int64) ([]any, error) {
	if _, err := r.volumeIndex(); err != nil {
		return nil, err
	}
	return append([]any{}, r.volumesByInstance[id]...), nil
}
