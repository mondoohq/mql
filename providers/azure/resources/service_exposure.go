// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// internetReachable for storage accounts, key vaults, managed HSMs, Cosmos DB
// accounts, Redis caches and Synapse workspaces. Each answers whether any
// internet address can reach the resource's public endpoint: public network
// access is the outer gate, and the resource's own firewall decides behind
// it. A publicNetworkAccess of SecuredByPerimeter replaces that firewall with
// a network security perimeter's rules, which are not read, so every one of
// these reports null for it.

// defaultActionInternetReachable judges a network rule set with a default
// action and IP allow rules, the shape storage accounts, key vaults and
// managed HSMs share.
//
// Behind public network access, a default action other than Deny admits every
// address, and an absent rule set behaves as Allow: "By default, storage
// accounts allow connections from any network"
// (https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security),
// and with the Key Vault firewall disabled, the default, "All applications and
// Azure services can access the key vault"
// (https://learn.microsoft.com/en-us/azure/key-vault/general/network-security#key-vault-firewall-disabled-default).
// With Deny, only the IP rules
// admit public traffic, judged as a set so rules splitting the address space
// between them count as open. Virtual network rules admit a subnet, and the
// AzureServices bypass admits trusted Azure services; neither admits an
// internet address, so neither enters into it.
func defaultActionInternetReachable(publicNetworkAccess, defaultAction string, ipRules []string) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(defaultAction), "Deny") {
		return true
	}
	return prefixesCoverInternet(ipRules)
}

// managedHsmInternetReachable judges a managed HSM pool. It is
// defaultActionInternetReachable plus the pool's service tag rules: the
// Internet tag admits every internet address, and any other tag (AzureCloud,
// a regional tag) admits address ranges this provider does not read. When the
// IP rules leave the pool closed and such a tag is allowed, the answer is not
// known, so known is false.
func managedHsmInternetReachable(publicNetworkAccess string, hasRuleSet bool, defaultAction string, ipRules, serviceTags []string) (reachable, known bool) {
	if !hasRuleSet {
		// No rule set leaves the pool reachable from anywhere its public
		// network access allows.
		return publicNetworkAccessEnabled(publicNetworkAccess), true
	}
	if defaultActionInternetReachable(publicNetworkAccess, defaultAction, ipRules) {
		return true, true
	}
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false, true
	}
	unknownTag := false
	for _, tag := range serviceTags {
		t := strings.TrimSpace(tag)
		switch {
		case t == "":
		case strings.EqualFold(t, "Internet"):
			return true, true
		default:
			unknownTag = true
		}
	}
	return false, !unknownTag
}

// cosmosAzureDatacentersEntry is the ipRangeFilter entry Cosmos DB reads as
// "accept connections from within public Azure datacenters", not as an
// address (https://learn.microsoft.com/en-us/azure/cosmos-db/how-to-configure-firewall).
const cosmosAzureDatacentersEntry = "0.0.0.0"

// cosmosAccountInternetReachable judges a Cosmos DB account.
//
// Cosmos DB applies its IP firewall and virtual network filter together. "If
// IP firewall and virtual network Access Control List (ACLs) aren't set up,
// the Azure Cosmos DB account can be accessed with the authorization token"
// (https://learn.microsoft.com/en-us/azure/cosmos-db/how-to-configure-firewall#ip-access-control),
// so an account with neither is open. With virtual network filtering on and no
// IP rule, only the account's virtual networks are admitted. Otherwise the IP
// rules decide, read as a set. The 0.0.0.0 entry "restricts requests to your
// Azure Cosmos DB account from Azure datacenter IP range" (same page,
// #allow-requests-from-global-azure-datacenters-or-other-sources-within-azure)
// and is dropped before judging; the Azure portal's entries are single hosts
// and add nothing on their own.
//
// vnetFilterKnown is false when the account did not report
// isVirtualNetworkFilterEnabled; that is only decisive with an empty IP
// filter, and the answer is then not known.
func cosmosAccountInternetReachable(publicNetworkAccess string, ipRangeFilter []string, vnetFilterKnown, vnetFilterEnabled bool) (reachable, known bool) {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false, true
	}
	entries := make([]string, 0, len(ipRangeFilter))
	hasIPRule := false
	for _, e := range ipRangeFilter {
		s := strings.TrimSpace(e)
		if s == "" {
			continue
		}
		hasIPRule = true
		if s == cosmosAzureDatacentersEntry {
			continue
		}
		entries = append(entries, s)
	}
	if !hasIPRule {
		if !vnetFilterKnown {
			return false, false
		}
		return !vnetFilterEnabled, true
	}
	return prefixesCoverInternet(entries), true
}

// redisInternetReachable judges an Azure Cache for Redis instance.
//
// A cache injected into a virtual network (subnetId set) is reached only from
// that network: "When your cache is part of a VNet, only clients in the VNet
// can access the cache"
// (https://learn.microsoft.com/en-us/azure/azure-cache-for-redis/cache-configure#redis-console).
// Otherwise the firewall rules restrict clients only once some exist: "When
// firewall rules are configured, only client connections from the specified IP
// address ranges can connect to the cache" (same page, #firewall). So a cache
// with no rules accepts every client, and one with rules accepts their ranges,
// judged as a set.
func redisInternetReachable(publicNetworkAccess, subnetId string, firewallRanges [][2]string) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	if strings.TrimSpace(subnetId) != "" {
		return false
	}
	if len(firewallRanges) == 0 {
		return true
	}
	return firewallRangesAdmitInternet(firewallRanges)
}

// synapseWorkspaceInternetReachable judges a Synapse workspace.
//
// Disabling public network access blocks public connections: "Selecting the
// Disable option will not apply any firewall rules that you might configure"
// (https://learn.microsoft.com/en-us/azure/synapse-analytics/security/connectivity-settings#public-network-access).
// With it enabled, the IP firewall rules are what admit public clients, as on
// Azure SQL logical servers, so a workspace with none admits nothing. The
// 0.0.0.0-0.0.0.0 rule allows Azure services, not an address, and is dropped.
// A managed virtual network is not an input: the firewall rules, judged as a
// set, decide who reaches the public endpoints either way.
func synapseWorkspaceInternetReachable(publicNetworkAccess string, firewallRanges [][2]string) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	ranges := make([][2]string, 0, len(firewallRanges))
	for _, r := range firewallRanges {
		if isAzureServicesRule(strings.TrimSpace(r[0]), strings.TrimSpace(r[1])) {
			continue
		}
		ranges = append(ranges, r)
	}
	return firewallRangesAdmitInternet(ranges)
}

// anyStringList keeps the strings of a list field.
func anyStringList(list []any) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (a *mqlAzureSubscriptionStorageServiceAccount) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	defaultAction := a.GetNetworkRuleDefaultAction()
	if defaultAction.Error != nil {
		return false, defaultAction.Error
	}
	ipRanges := a.GetNetworkRuleIpRanges()
	if ipRanges.Error != nil {
		return false, ipRanges.Error
	}
	return defaultActionInternetReachable(pna.Data, defaultAction.Data, anyStringList(ipRanges.Data)), nil
}

func (a *mqlAzureSubscriptionKeyVaultServiceVault) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	acls := a.GetNetworkAcls()
	if acls.Error != nil {
		return false, acls.Error
	}
	var defaultAction string
	var ipRules []string
	if acls.Data != nil {
		defaultAction = acls.Data.DefaultAction.Data
		ipRules = anyStringList(acls.Data.IpRules.Data)
	}
	return defaultActionInternetReachable(pna.Data, defaultAction, ipRules), nil
}

func (a *mqlAzureSubscriptionKeyVaultServiceManagedHsm) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	ruleSet := a.GetNetworkRuleSet()
	if ruleSet.Error != nil {
		return false, ruleSet.Error
	}
	var defaultAction string
	var ipRules, serviceTags []string
	hasRuleSet := ruleSet.Data != nil
	if hasRuleSet {
		defaultAction = ruleSet.Data.DefaultAction.Data
		ipRules = anyStringList(ruleSet.Data.IpRules.Data)
		serviceTags = anyStringList(ruleSet.Data.ServiceTags.Data)
	}
	reachable, known := managedHsmInternetReachable(pna.Data, hasRuleSet, defaultAction, ipRules, serviceTags)
	if !known {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return reachable, nil
}

func (a *mqlAzureSubscriptionCosmosDbServiceAccount) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	ipRangeFilter := a.GetIpRangeFilter()
	if ipRangeFilter.Error != nil {
		return false, ipRangeFilter.Error
	}
	vnetFilter := a.GetIsVirtualNetworkFilterEnabled()
	if vnetFilter.Error != nil {
		return false, vnetFilter.Error
	}
	reachable, known := cosmosAccountInternetReachable(pna.Data, anyStringList(ipRangeFilter.Data), !vnetFilter.IsNull(), vnetFilter.Data)
	if !known {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return reachable, nil
}

func (a *mqlAzureSubscriptionCacheServiceRedisInstance) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	subnetId := a.GetSubnetId()
	if subnetId.Error != nil {
		return false, subnetId.Error
	}
	if !publicNetworkAccessEnabled(pna.Data) || strings.TrimSpace(subnetId.Data) != "" {
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	ranges := make([][2]string, 0, len(rules.Data))
	for _, r := range rules.Data {
		fr, ok := r.(*mqlAzureSubscriptionCacheServiceRedisInstanceFirewallRule)
		if !ok {
			continue
		}
		ranges = append(ranges, [2]string{fr.StartIpAddress.Data, fr.EndIpAddress.Data})
	}
	return redisInternetReachable(pna.Data, subnetId.Data, ranges), nil
}

func (a *mqlAzureSubscriptionSynapseServiceWorkspace) internetReachable() (bool, error) {
	pna := a.GetPublicNetworkAccess()
	if pna.Error != nil {
		return false, pna.Error
	}
	if securedByPerimeter(pna.Data) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !publicNetworkAccessEnabled(pna.Data) {
		return false, nil
	}
	rules := a.GetFirewallRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	ranges := make([][2]string, 0, len(rules.Data))
	for _, r := range rules.Data {
		fr, ok := r.(*mqlAzureSubscriptionSynapseServiceWorkspaceFirewallRule)
		if !ok {
			continue
		}
		ranges = append(ranges, [2]string{fr.StartIpAddress.Data, fr.EndIpAddress.Data})
	}
	return synapseWorkspaceInternetReachable(pna.Data, ranges), nil
}

// registryInternetReachable judges a container registry.
//
// Network rules restrict public clients only on the Premium SKU: "Configuring
// registry network access rules requires the Premium service tier"
// (https://learn.microsoft.com/en-us/azure/container-registry/container-registry-access-selected-networks),
// so a Basic or Standard registry accepts every address its public network
// access allows. On Premium the rule set is the one storage accounts and key
// vaults share: a default action other than Deny admits every address, and
// with Deny only the IP rules do, judged as a set.
func registryInternetReachable(skuName, publicNetworkAccess, defaultAction string, ipRules []string) bool {
	if !publicNetworkAccessEnabled(publicNetworkAccess) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(skuName), "Premium") {
		return true
	}
	return defaultActionInternetReachable(publicNetworkAccess, defaultAction, ipRules)
}

func (a *mqlAzureSubscriptionContainerRegistryServiceRegistry) internetReachable() (bool, error) {
	pna := a.PublicNetworkAccess.Data
	if securedByPerimeter(pna) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	var defaultAction string
	ipRules := []string{}
	if nrs := a.cacheNetworkRuleSet; nrs != nil {
		if nrs.DefaultAction != nil {
			defaultAction = string(*nrs.DefaultAction)
		}
		for _, r := range nrs.IPRules {
			if r == nil || r.IPAddressOrRange == nil {
				continue
			}
			if r.Action != nil && !strings.EqualFold(string(*r.Action), "Allow") {
				continue
			}
			ipRules = append(ipRules, *r.IPAddressOrRange)
		}
	}
	return registryInternetReachable(a.SkuName.Data, pna, defaultAction, ipRules), nil
}

func (a *mqlAzureSubscriptionBatchServiceAccount) internetReachable() (bool, error) {
	pna := a.PublicNetworkAccess.Data
	if securedByPerimeter(pna) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	// An account with no access profile for its endpoint follows
	// publicNetworkAccess alone, which an empty default action expresses.
	return defaultActionInternetReachable(pna, a.AccountAccessDefaultAction.Data, anyStringList(a.AccountAccessIpRules.Data)), nil
}

// containerAppIngressInternetReachable judges a container app's ingress.
//
// Ingress that is disabled or internal answers only inside the environment.
// External ingress on an environment behind an internal load balancer answers
// only inside its virtual network ("When you use an internal environment, the
// environment has no public endpoint",
// https://learn.microsoft.com/en-us/azure/container-apps/networking), and an
// environment with public network access disabled takes no internet traffic.
//
// IP restrictions are all Allow or all Deny: "If all rules are allow rules,
// only matching IP addresses are allowed. If all rules are deny rules,
// matching IP addresses are denied, while all other addresses are allowed"
// (https://learn.microsoft.com/en-us/azure/container-apps/ip-restrictions).
// Allow rules are judged as a set; Deny rules close the app only when they hold
// every IPv4 address, the family Container Apps ingress serves.
func containerAppIngressInternetReachable(ingressEnabled, ingressExternal, envInternal bool, envPublicNetworkAccess string, allowRanges, denyRanges []string) bool {
	if !ingressEnabled || !ingressExternal || envInternal {
		return false
	}
	if !publicNetworkAccessEnabled(envPublicNetworkAccess) {
		return false
	}
	if len(allowRanges) > 0 {
		return prefixesCoverInternet(allowRanges)
	}
	if len(denyRanges) > 0 {
		all4, _ := strictCoverage(denyRanges)
		return !all4
	}
	return true
}

func (a *mqlAzureSubscriptionContainerAppServiceContainerApp) internetReachable() (bool, error) {
	if !a.IngressEnabled.Data || !a.IngressExternal.Data {
		return false, nil
	}
	env := a.GetManagedEnvironment()
	if env.Error != nil {
		return false, env.Error
	}
	var envInternal bool
	var envPna string
	if env.Data != nil {
		envInternal = env.Data.InternalLoadBalancerEnabled.Data
		envPna = env.Data.PublicNetworkAccess.Data
	}
	if securedByPerimeter(envPna) {
		a.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	var allow, deny []string
	for _, r := range a.IngressIpRestrictions.Data {
		rule, ok := r.(*mqlAzureSubscriptionContainerAppServiceContainerAppIpRestriction)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(rule.Action.Data), "Deny") {
			deny = append(deny, rule.IpAddressRange.Data)
		} else {
			allow = append(allow, rule.IpAddressRange.Data)
		}
	}
	return containerAppIngressInternetReachable(a.IngressEnabled.Data, a.IngressExternal.Data, envInternal, envPna, allow, deny), nil
}
