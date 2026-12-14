// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestNoNsgAdmitsInternet(t *testing.T) {
	// Synthetic: SKU names as the public IP and load balancer APIs spell them,
	// one case per combination the decision depends on.
	tests := []struct {
		name       string
		skus       []string
		wantAdmits bool
		wantKnown  bool
	}{
		{"standard public ip blocks unsolicited inbound", []string{"Standard"}, false, true},
		{"standard v2 public ip blocks it too", []string{"StandardV2"}, false, true},
		{"standard ip and standard load balancer", []string{"Standard", "Standard"}, false, true},
		{"basic public ip passes everything", []string{"Basic"}, true, true},
		{"basic sku in any case", []string{"basic"}, true, true},
		{"basic load balancer beside a standard ip still passes", []string{"Standard", "Basic"}, true, true},
		{"unreadable sku leaves it unknown", []string{""}, false, false},
		{"unreadable sku beside a standard one is still unknown", []string{"Standard", " "}, false, false},
		{"basic decides even when another sku is unreadable", []string{"", "Basic"}, true, true},
		{"no public path at all", nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			admits, known := noNsgAdmitsInternet(tt.skus)
			assert.Equal(t, tt.wantAdmits, admits)
			assert.Equal(t, tt.wantKnown, known)
		})
	}
}

func TestSecuredByPerimeter(t *testing.T) {
	assert.True(t, securedByPerimeter("SecuredByPerimeter"))
	assert.True(t, securedByPerimeter(" securedByPerimeter "), "search spells it in camel case")
	assert.False(t, securedByPerimeter("Enabled"))
	assert.False(t, securedByPerimeter("Disabled"))
	assert.False(t, securedByPerimeter(""))
}

func TestDatabaseInternetReachableSecuredByPerimeterIsNull(t *testing.T) {
	// Synthetic: the perimeter overrides the server's own firewall, so the
	// verdict cannot come from those rules.
	srv := &mqlAzureSubscriptionPostgreSqlServiceFlexibleServer{}
	srv.PublicNetworkAccess = plugin.TValue[string]{Data: "SecuredByPerimeter", State: plugin.StateIsSet}
	srv.FirewallRules = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	got, err := srv.internetReachable()
	require.NoError(t, err)
	assert.False(t, got)
	assert.True(t, srv.InternetReachable.IsNull(), "a perimeter decides, so the verdict is null")

	srv = &mqlAzureSubscriptionPostgreSqlServiceFlexibleServer{}
	srv.PublicNetworkAccess = plugin.TValue[string]{Data: "Disabled", State: plugin.StateIsSet}
	srv.FirewallRules = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	got, err = srv.internetReachable()
	require.NoError(t, err)
	assert.False(t, got)
	assert.False(t, srv.InternetReachable.IsNull(), "disabled is a known false")
}

func TestCognitiveAccountSecuredByPerimeterIsNull(t *testing.T) {
	// Synthetic: no network ACLs at all, which would otherwise read as open.
	acct := &mqlAzureSubscriptionCognitiveServicesServiceAccount{}
	acct.PublicNetworkAccess = plugin.TValue[string]{Data: "SecuredByPerimeter", State: plugin.StateIsSet}
	got, err := acct.internetReachable()
	require.NoError(t, err)
	assert.False(t, got)
	assert.True(t, acct.InternetReachable.IsNull())

	acct = &mqlAzureSubscriptionCognitiveServicesServiceAccount{}
	acct.PublicNetworkAccess = plugin.TValue[string]{Data: "Enabled", State: plugin.StateIsSet}
	got, err = acct.internetReachable()
	require.NoError(t, err)
	assert.True(t, got, "enabled with no network ACLs is open")
	assert.False(t, acct.InternetReachable.IsNull())
}

func TestIsInternetOpenSourcePrefix(t *testing.T) {
	cases := []struct {
		prefix string
		want   bool
	}{
		{"*", true},
		{"0.0.0.0/0", true},
		{"::/0", true},
		{"Internet", true},
		{"internet", true},
		{" * ", true},
		{"10.0.0.0/8", false},
		{"VirtualNetwork", false},
		{"203.0.113.4", false},
		{"", false},
	}
	for _, c := range cases {
		assert.Equalf(t, c.want, isInternetOpenSourcePrefix(c.prefix), "prefix %q", c.prefix)
	}
}

func TestSecurityRuleAllowsInternetIngress(t *testing.T) {
	t.Run("inbound allow from any is open", func(t *testing.T) {
		assert.True(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "0.0.0.0/0", nil))
	})
	t.Run("inbound allow via service tag is open", func(t *testing.T) {
		assert.True(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "Internet", nil))
	})
	t.Run("inbound allow via prefix list is open", func(t *testing.T) {
		assert.True(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "10.0.0.0/8", []string{"VirtualNetwork", "*"}))
	})
	t.Run("outbound is not ingress", func(t *testing.T) {
		assert.False(t, securityRuleAllowsInternetIngress("Outbound", "Allow", "*", nil))
	})
	t.Run("deny is not open", func(t *testing.T) {
		assert.False(t, securityRuleAllowsInternetIngress("Inbound", "Deny", "*", nil))
	})
	t.Run("scoped source is not open", func(t *testing.T) {
		assert.False(t, securityRuleAllowsInternetIngress("Inbound", "Allow", "10.0.0.0/8", []string{"172.16.0.0/12"}))
	})
	t.Run("case insensitive direction/access", func(t *testing.T) {
		assert.True(t, securityRuleAllowsInternetIngress("inbound", "allow", "*", nil))
	})
}

func TestEffectiveRuleAllowsInternetIngress(t *testing.T) {
	t.Run("inbound allow from any prefix is open", func(t *testing.T) {
		assert.True(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "0.0.0.0/0",
		}))
	})
	t.Run("inbound allow via Internet service tag is open", func(t *testing.T) {
		assert.True(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "Internet",
		}))
	})
	t.Run("inbound allow via expanded prefixes is open", func(t *testing.T) {
		assert.True(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "VirtualNetwork",
			"expandedSourceAddressPrefix": []any{"10.0.0.0/8", "*"},
		}))
	})
	t.Run("outbound is not ingress", func(t *testing.T) {
		assert.False(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Outbound", "access": "Allow", "sourceAddressPrefix": "*",
		}))
	})
	t.Run("deny is not open", func(t *testing.T) {
		assert.False(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*",
		}))
	})
	t.Run("scoped source is not open", func(t *testing.T) {
		assert.False(t, effectiveRuleAllowsInternetIngress(map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "10.0.0.0/8",
		}))
	})
	t.Run("missing keys are not open", func(t *testing.T) {
		assert.False(t, effectiveRuleAllowsInternetIngress(map[string]any{}))
	})
}

func TestPublicNetworkAccessEnabled(t *testing.T) {
	assert.True(t, publicNetworkAccessEnabled("Enabled"))
	assert.True(t, publicNetworkAccessEnabled(""), "empty defaults to enabled")
	assert.True(t, publicNetworkAccessEnabled("enabled"))
	assert.False(t, publicNetworkAccessEnabled("Disabled"))
	assert.False(t, publicNetworkAccessEnabled("disabled"))
}

func TestFirewallRuleAllowsAnyInternet(t *testing.T) {
	cases := []struct {
		start, end string
		want       bool
	}{
		{"0.0.0.0", "0.0.0.0", false},            // allow-all-Azure-services rule, not the public internet
		{"0.0.0.0", "255.255.255.255", true},     // full IPv4 span
		{"0.0.0.0", "128.255.255.255", true},     // wide partial span starting at 0.0.0.0
		{"203.0.113.1", "203.0.113.10", false},   // scoped range
		{"10.0.0.0", "10.255.255.255", false},    // private span
		{"", "", false},                          // empty
		{"0.0.0.0", "", false},                   // open start but no end
		{" 0.0.0.0 ", " 255.255.255.255 ", true}, // trimmed
	}
	for _, c := range cases {
		assert.Equalf(t, c.want, firewallRuleAllowsAnyInternet(c.start, c.end), "%s-%s", c.start, c.end)
	}
}

func TestDatabaseInternetReachable(t *testing.T) {
	t.Run("public access disabled is never reachable", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Disabled", [][2]string{{"0.0.0.0", "255.255.255.255"}}))
	})
	t.Run("public access enabled with open rule is reachable", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{{"0.0.0.0", "255.255.255.255"}}))
	})
	t.Run("allow-all-Azure-services rule alone is not reachable", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{{"0.0.0.0", "0.0.0.0"}}))
	})
	t.Run("public access enabled but only scoped rules is not reachable", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{{"203.0.113.1", "203.0.113.10"}}))
	})
	t.Run("no firewall rules is not reachable", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", nil))
	})
}

func TestAksApiServerInternetReachable(t *testing.T) {
	t.Run("public cluster with no allowlist is reachable", func(t *testing.T) {
		assert.True(t, aksApiServerInternetReachable(false, "Enabled", nil))
	})
	t.Run("private cluster is not reachable", func(t *testing.T) {
		assert.False(t, aksApiServerInternetReachable(true, "Enabled", nil))
	})
	t.Run("disabled public access is not reachable", func(t *testing.T) {
		assert.False(t, aksApiServerInternetReachable(false, "Disabled", nil))
	})
	t.Run("authorized IP ranges close exposure", func(t *testing.T) {
		assert.False(t, aksApiServerInternetReachable(false, "Enabled", []string{"203.0.113.0/24"}))
	})
	t.Run("empty publicNetworkAccess defaults to reachable", func(t *testing.T) {
		assert.True(t, aksApiServerInternetReachable(false, "", nil))
	})
}

func TestStorageAccountIsPublic(t *testing.T) {
	t.Run("all gates open is public", func(t *testing.T) {
		assert.True(t, storageAccountIsPublic("Enabled", "Allow", true))
	})
	t.Run("blob public access off is not public", func(t *testing.T) {
		assert.False(t, storageAccountIsPublic("Enabled", "Allow", false))
	})
	t.Run("deny default action is not public", func(t *testing.T) {
		assert.False(t, storageAccountIsPublic("Enabled", "Deny", true))
	})
	t.Run("disabled public network access is not public", func(t *testing.T) {
		assert.False(t, storageAccountIsPublic("Disabled", "Allow", true))
	})
	t.Run("empty default action is treated as not Allow", func(t *testing.T) {
		assert.False(t, storageAccountIsPublic("Enabled", "", true))
	})
}

// TestStorageAccountAllowsAnonymousBlobAccess checks that the deprecated
// isPublic answers the same as allowsAnonymousBlobAccess, null included.
func TestStorageAccountAllowsAnonymousBlobAccess(t *testing.T) {
	// Synthetic: setting combinations; no target showed these.
	cases := []struct {
		pna, defaultAction string
		allowBlob          bool
		want, null         bool
	}{
		{"Enabled", "Allow", true, true, false},
		{"Enabled", "Allow", false, false, false},
		{"Disabled", "Allow", true, false, false},
		{"SecuredByPerimeter", "Allow", true, false, true},
	}
	for _, c := range cases {
		acct := &mqlAzureSubscriptionStorageServiceAccount{
			PublicNetworkAccess:      plugin.TValue[string]{Data: c.pna, State: plugin.StateIsSet},
			NetworkRuleDefaultAction: plugin.TValue[string]{Data: c.defaultAction, State: plugin.StateIsSet},
			AllowBlobPublicAccess:    plugin.TValue[bool]{Data: c.allowBlob, State: plugin.StateIsSet},
		}
		got, err := acct.allowsAnonymousBlobAccess()
		require.NoError(t, err)
		assert.Equal(t, c.want, got, c.pna)
		assert.Equal(t, c.null, acct.AllowsAnonymousBlobAccess.IsNull(), c.pna)
		old, err := acct.isPublic()
		require.NoError(t, err)
		assert.Equal(t, got, old, c.pna)
		assert.Equal(t, c.null, acct.IsPublic.IsNull(), c.pna)
	}
}

func TestRuleSourceIsInternet(t *testing.T) {
	assert.True(t, ruleSourceIsInternet(map[string]any{"sourceAddressPrefix": "*"}))
	assert.True(t, ruleSourceIsInternet(map[string]any{"sourceAddressPrefix": "Internet"}))
	assert.True(t, ruleSourceIsInternet(map[string]any{"sourceAddressPrefixes": []any{"10.0.0.0/8", "0.0.0.0/0"}}))
	assert.True(t, ruleSourceIsInternet(map[string]any{"expandedSourceAddressPrefix": []any{"*"}}))
	assert.False(t, ruleSourceIsInternet(map[string]any{"sourceAddressPrefix": "VirtualNetwork"}))
	assert.False(t, ruleSourceIsInternet(map[string]any{"sourceAddressPrefixes": []any{"10.0.0.0/8"}}))
	assert.False(t, ruleSourceIsInternet(map[string]any{}))
}

func TestRuleInt(t *testing.T) {
	v, ok := ruleInt(map[string]any{"priority": float64(100)}, "priority")
	assert.True(t, ok)
	assert.Equal(t, 100, v)
	v, ok = ruleInt(map[string]any{"priority": 200}, "priority")
	assert.True(t, ok)
	assert.Equal(t, 200, v)
	_, ok = ruleInt(map[string]any{"priority": "300"}, "priority")
	assert.False(t, ok, "string priority is not accepted")
	_, ok = ruleInt(map[string]any{}, "priority")
	assert.False(t, ok)
}

func TestRulePortIntervals(t *testing.T) {
	assert.Equal(t, []portInterval{{0, 65535}}, rulePortIntervals(map[string]any{"destinationPortRange": "*"}))
	assert.Equal(t, []portInterval{{22, 22}}, rulePortIntervals(map[string]any{"destinationPortRange": "22"}))
	assert.Equal(t, []portInterval{{80, 443}}, rulePortIntervals(map[string]any{"destinationPortRange": "80-443"}))
	assert.Equal(t, []portInterval{{22, 22}, {443, 443}}, rulePortIntervals(map[string]any{"destinationPortRanges": []any{"22", "443"}}))
	assert.Equal(t, []portInterval{{0, 65535}}, rulePortIntervals(map[string]any{}), "absent ports means all ports")
}

func TestPortsCover(t *testing.T) {
	all := []portInterval{{0, 65535}}
	assert.True(t, portsCover(all, []portInterval{{22, 22}}))
	assert.True(t, portsCover([]portInterval{{20, 30}}, []portInterval{{22, 25}}))
	assert.False(t, portsCover([]portInterval{{20, 30}}, []portInterval{{22, 40}}))
	assert.False(t, portsCover([]portInterval{{80, 80}}, []portInterval{{22, 22}}))
	// allow spanning two deny intervals is not covered (must fall within one)
	assert.False(t, portsCover([]portInterval{{20, 25}, {26, 30}}, []portInterval{{22, 28}}))
}

func TestProtocolCovers(t *testing.T) {
	assert.True(t, protocolCovers("*", "Tcp"))
	assert.True(t, protocolCovers("Any", "Tcp"))
	assert.True(t, protocolCovers("", "Tcp"))
	assert.True(t, protocolCovers("Tcp", "tcp"))
	assert.False(t, protocolCovers("Udp", "Tcp"))
}

func TestDestCovers(t *testing.T) {
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefix": "*"}, map[string]any{"destinationAddressPrefix": "10.0.0.4"}))
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefix": "0.0.0.0/0"}, map[string]any{"destinationAddressPrefix": "10.0.0.4"}))
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefix": "10.0.0.4"}, map[string]any{"destinationAddressPrefix": "10.0.0.4"}))
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefixes": []any{"10.0.0.4"}}, map[string]any{"destinationAddressPrefix": "10.0.0.4"}))
	assert.False(t, destCovers(map[string]any{"destinationAddressPrefix": "10.0.0.5"}, map[string]any{"destinationAddressPrefix": "10.0.0.4"}))
	// allow rule using the plural destination form is read on the allow side too
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefix": "10.0.0.4"}, map[string]any{"destinationAddressPrefixes": []any{"10.0.0.4"}}))
	// every allow destination must be covered; a deny covering only one is not enough
	assert.False(t, destCovers(map[string]any{"destinationAddressPrefix": "10.0.0.4"}, map[string]any{"destinationAddressPrefixes": []any{"10.0.0.4", "10.0.0.5"}}))
	assert.True(t, destCovers(map[string]any{"destinationAddressPrefix": "*"}, map[string]any{"destinationAddressPrefixes": []any{"10.0.0.4", "10.0.0.5"}}))
	// a narrow deny cannot cover an allow that targets all addresses
	assert.False(t, destCovers(map[string]any{"destinationAddressPrefix": "10.0.0.4"}, map[string]any{"destinationAddressPrefix": "*"}))
}

func TestDenyDominatesAllow(t *testing.T) {
	denyAll := map[string]any{"protocol": "*", "destinationPortRange": "*", "destinationAddressPrefix": "*"}
	allowSsh := map[string]any{"protocol": "Tcp", "destinationPortRange": "22", "destinationAddressPrefix": "*"}
	assert.True(t, denyDominatesAllow(denyAll, allowSsh))

	denyOtherPort := map[string]any{"protocol": "*", "destinationPortRange": "80", "destinationAddressPrefix": "*"}
	assert.False(t, denyDominatesAllow(denyOtherPort, allowSsh), "deny on a different port does not shadow")

	denyOtherProto := map[string]any{"protocol": "Udp", "destinationPortRange": "*", "destinationAddressPrefix": "*"}
	assert.False(t, denyDominatesAllow(denyOtherProto, allowSsh), "deny on a different protocol does not shadow")

	denyOtherDest := map[string]any{"protocol": "*", "destinationPortRange": "*", "destinationAddressPrefix": "10.0.0.5"}
	assert.False(t, denyDominatesAllow(denyOtherDest, allowSsh), "deny on a different destination does not shadow")
}

func TestNsgOpenRulesByPort(t *testing.T) {
	// Synthetic: rule sets built for the per-port union; no target showed these.
	tcp := func(lo, hi int, sources ...string) nsgPortRule {
		return nsgPortRule{protocol: "Tcp", ports: []portInterval{{lo, hi}}, sources: sources}
	}
	tests := []struct {
		name  string
		rules []nsgPortRule
		want  []int
	}{
		// The halves of 2.0.0.0/7: neither admits the internet on its own.
		{"split halves on the same port", []nsgPortRule{tcp(22, 22, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"split halves on different ports", []nsgPortRule{tcp(22, 22, "2.0.0.0/8"), tcp(443, 443, "3.0.0.0/8")}, []int{}},
		{"range plus single port with complementary halves", []nsgPortRule{tcp(20, 25, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{"all-ports rule plus single-port rule with complementary halves", []nsgPortRule{tcp(0, 65535, "2.0.0.0/8"), tcp(22, 22, "3.0.0.0/8")}, []int{0, 1}},
		{
			"any-protocol rule plus a tcp rule",
			[]nsgPortRule{{protocol: "*", ports: []portInterval{{0, 65535}}, sources: []string{"2.0.0.0/8"}}, tcp(22, 22, "3.0.0.0/8")},
			[]int{0, 1},
		},
		{
			"a second interval of a rule counts",
			[]nsgPortRule{{protocol: "Tcp", ports: []portInterval{{80, 80}, {22, 22}}, sources: []string{"2.0.0.0/8"}}, tcp(22, 22, "3.0.0.0/8")},
			[]int{0, 1},
		},
		{"tcp and udp do not combine", []nsgPortRule{tcp(22, 22, "2.0.0.0/8"), {protocol: "Udp", ports: []portInterval{{22, 22}}, sources: []string{"3.0.0.0/8"}}}, []int{}},
		{"lone public /8", []nsgPortRule{tcp(22, 22, "13.0.0.0/8")}, []int{}},
		{"empty", nil, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nsgOpenRulesByPort(tt.rules))
		})
	}
}

func TestSourceFamilies(t *testing.T) {
	// Synthetic: allow-rule sources covering each way an entry is placed in a
	// family, including the IPv4-mapped boundary netx unmaps at.
	tests := []struct {
		name     string
		prefixes []string
		v4, v6   bool
	}{
		{"IPv4 CIDR", []string{"0.0.0.0/0"}, true, false},
		{"IPv6 CIDR", []string{"::/0"}, false, true},
		{"any-source tag", []string{"Internet"}, true, true},
		{"bare IPv4 address", []string{"203.0.113.7"}, true, false},
		{"IPv4-mapped /96 is IPv4", []string{"::ffff:0.0.0.0/96"}, true, false},
		{"IPv4-mapped /80 is IPv6, as netx reads it", []string{"::ffff:0:0/80"}, false, true},
		{"unparseable entry counts as both", []string{"cidr:0.0.0.0/0"}, true, true},
		{"empty", nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := sourceFamilies(tt.prefixes)
			assert.Equal(t, tt.v4, v4, "IPv4")
			assert.Equal(t, tt.v6, v6, "IPv6")
		})
	}
}

func TestNsgAllowsInternetIngressPerPortUnion(t *testing.T) {
	// Synthetic: NSG effective rules built for the per-port union and the
	// strict deny reading.
	allow := func(prio float64, port string, sources ...any) map[string]any {
		return map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefixes": sources,
			"protocol": "Tcp", "destinationPortRange": port, "priority": prio,
			"destinationAddressPrefix": "*",
		}
	}
	deny := func(prio float64, sources ...any) map[string]any {
		return map[string]any{
			"direction": "Inbound", "access": "Deny", "sourceAddressPrefixes": sources,
			"protocol": "*", "destinationPortRange": "*", "priority": prio,
			"destinationAddressPrefix": "*",
		}
	}
	lower, upper := allow(300, "22", "2.0.0.0/8"), allow(310, "22", "3.0.0.0/8")

	open, rules := nsgAllowsInternetIngress([]map[string]any{lower, upper})
	assert.True(t, open, "two rules for the halves of a /7 on one port")
	assert.Len(t, rules, 2)

	open, _ = nsgAllowsInternetIngress([]map[string]any{lower, allow(310, "443", "3.0.0.0/8")})
	assert.False(t, open, "the same halves on different ports")

	open, _ = nsgAllowsInternetIngress([]map[string]any{lower, upper, deny(100, "0.0.0.0/1", "128.0.0.0/1")})
	assert.False(t, open, "a deny holding every address shadows both")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "0.0.0.0/0"), deny(100, "0.0.0.0/1")})
	assert.True(t, open, "a deny holding half the space is not read as every address")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "0.0.0.0/0"), deny(100, "10.1.2.3/0")})
	assert.True(t, open, "a deny with host bits set is not read wider than written")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "::/0"), deny(100, "0.0.0.0/0")})
	assert.True(t, open, "an IPv4 deny does not hide an IPv6 allow")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "0.0.0.0/0", "::/0"), deny(100, "0.0.0.0/0")})
	assert.True(t, open, "an allow of both families survives a deny of one")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "0.0.0.0/0", "::/0"), deny(100, "0.0.0.0/0", "::/0")})
	assert.False(t, open, "a deny of both families shadows an allow of both")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "Internet"), deny(100, "0.0.0.0/0")})
	assert.True(t, open, "an Internet-tag allow admits IPv6 too, which an IPv4 deny leaves open")

	open, _ = nsgAllowsInternetIngress([]map[string]any{allow(300, "22", "::/0"), deny(100, "*")})
	assert.False(t, open, "an any-source deny covers both families")
}

func TestNsgAllowsInternetIngress(t *testing.T) {
	allowSsh := map[string]any{
		"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*",
		"protocol": "Tcp", "destinationPortRange": "22", "priority": float64(300),
		"destinationAddressPrefix": "*",
	}
	denyAllHigh := map[string]any{
		"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*",
		"protocol": "*", "destinationPortRange": "*", "priority": float64(100),
		"destinationAddressPrefix": "*",
	}
	denyAllLow := map[string]any{
		"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*",
		"protocol": "*", "destinationPortRange": "*", "priority": float64(4000),
		"destinationAddressPrefix": "*",
	}

	t.Run("allow with no deny is open", func(t *testing.T) {
		open, surviving := nsgAllowsInternetIngress([]map[string]any{allowSsh})
		assert.True(t, open)
		assert.Len(t, surviving, 1)
	})
	t.Run("higher-priority deny-all shadows the allow", func(t *testing.T) {
		open, surviving := nsgAllowsInternetIngress([]map[string]any{allowSsh, denyAllHigh})
		assert.False(t, open)
		assert.Empty(t, surviving)
	})
	t.Run("lower-priority deny-all does not shadow the allow", func(t *testing.T) {
		open, surviving := nsgAllowsInternetIngress([]map[string]any{allowSsh, denyAllLow})
		assert.True(t, open)
		assert.Len(t, surviving, 1)
	})
	t.Run("deny on a different port leaves the allow open", func(t *testing.T) {
		denyHttp := map[string]any{
			"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*",
			"protocol": "Tcp", "destinationPortRange": "80", "priority": float64(100),
			"destinationAddressPrefix": "*",
		}
		open, _ := nsgAllowsInternetIngress([]map[string]any{allowSsh, denyHttp})
		assert.True(t, open)
	})
	t.Run("no internet-source rule admits nothing", func(t *testing.T) {
		vnetAllow := map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "VirtualNetwork",
			"protocol": "*", "destinationPortRange": "*", "priority": float64(100),
		}
		open, surviving := nsgAllowsInternetIngress([]map[string]any{vnetAllow})
		assert.False(t, open)
		assert.Empty(t, surviving)
	})
	t.Run("deny-internet only admits nothing", func(t *testing.T) {
		open, _ := nsgAllowsInternetIngress([]map[string]any{denyAllHigh})
		assert.False(t, open)
	})
	t.Run("one allow shadowed, another open", func(t *testing.T) {
		allowHttp := map[string]any{
			"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*",
			"protocol": "Tcp", "destinationPortRange": "443", "priority": float64(200),
			"destinationAddressPrefix": "*",
		}
		denySshHigh := map[string]any{
			"direction": "Inbound", "access": "Deny", "sourceAddressPrefix": "*",
			"protocol": "Tcp", "destinationPortRange": "22", "priority": float64(150),
			"destinationAddressPrefix": "*",
		}
		open, surviving := nsgAllowsInternetIngress([]map[string]any{allowSsh, allowHttp, denySshHigh})
		assert.True(t, open)
		assert.Len(t, surviving, 1, "only the HTTPS allow survives")
	})
}

// --- Exposure verdicts: a read that did not happen reports null ---

// TestResolveExposureVerdicts pins the verdict that a deallocated VM used to
// get wrong. Azure computes effective NSG rules only for a NIC attached to a
// running VM and answers 400 otherwise, so stopping a machine flipped
// internetReachable from true to false while its NSG still allowed 22/tcp from
// anywhere -- and a policy asserting "not reachable from the internet" started
// passing on it. The same 400 comes back for a scanner running as Reader, which
// does not hold the effectiveNetworkSecurityGroups action.
func TestResolveExposureVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name string
		obs  exposureObservations
		want exposureVerdicts
	}{
		{
			name: "unread NSGs on a machine with a public IP leaves reachability unknown",
			obs: exposureObservations{
				hasPublicIp: true, loadBalancersEvaluated: true,
				sgAllowsIngress: false, nsgsEvaluated: false,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: false},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: false, known: false},
			},
		},
		{
			name: "evaluated NSGs that admit ingress on a machine with a public IP is reachable",
			obs: exposureObservations{
				hasPublicIp: true, loadBalancersEvaluated: true,
				sgAllowsIngress: true, nsgsEvaluated: true,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: true, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: true, known: true},
			},
		},
		{
			name: "evaluated NSGs that deny ingress on a machine with a public IP is not reachable",
			obs: exposureObservations{
				hasPublicIp: true, loadBalancersEvaluated: true,
				sgAllowsIngress: false, nsgsEvaluated: true,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: false, known: true},
			},
		},
		{
			// The NSGs went unread, but nothing can reach the machine in the
			// first place, so the answer is settled without them.
			name: "no public IP and no load balancer is a determined false even with unread NSGs",
			obs: exposureObservations{
				hasPublicIp: false, loadBalancersEvaluated: true,
				sgAllowsIngress: false, nsgsEvaluated: false,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: false, known: false},
			},
		},
		{
			// securityGroupAllowsIngress is an OR across the NICs: one NIC that
			// admits internet ingress settles it however many went unread.
			name: "one NIC admitting ingress settles the OR even with another unread",
			obs: exposureObservations{
				hasPublicIp: true, loadBalancersEvaluated: true,
				sgAllowsIngress: true, nsgsEvaluated: false,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: true, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: true, known: true},
			},
		},
		{
			name: "a public load balancer in front of open NSGs is reachable without a public IP",
			obs: exposureObservations{
				hasPublicIp: false, behindPublicLb: true, loadBalancersEvaluated: true,
				sgAllowsIngress: true, nsgsEvaluated: true,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: true, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: true, known: true},
				securityGroupAllowsIngress: exposureVerdict{value: true, known: true},
			},
		},
		{
			// The load-balancer listing failed, so whether traffic can arrive is
			// unknown and the open NSGs cannot settle it either way.
			name: "unreadable load balancers with no public IP leaves reachability unknown",
			obs: exposureObservations{
				hasPublicIp: false, loadBalancersEvaluated: false,
				sgAllowsIngress: true, nsgsEvaluated: true,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: false},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: false},
				securityGroupAllowsIngress: exposureVerdict{value: true, known: true},
			},
		},
		{
			name: "unreadable load balancers with closed NSGs is still a determined false",
			obs: exposureObservations{
				hasPublicIp: false, loadBalancersEvaluated: false,
				sgAllowsIngress: false, nsgsEvaluated: true,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: true},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: false},
				securityGroupAllowsIngress: exposureVerdict{value: false, known: true},
			},
		},
		{
			name: "nothing readable at all on a machine with a public IP is unknown",
			obs: exposureObservations{
				hasPublicIp: true, loadBalancersEvaluated: false,
				sgAllowsIngress: false, nsgsEvaluated: false,
			},
			want: exposureVerdicts{
				internetReachable:          exposureVerdict{value: false, known: false},
				behindPublicLoadBalancer:   exposureVerdict{value: false, known: false},
				securityGroupAllowsIngress: exposureVerdict{value: false, known: false},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolveExposureVerdicts(tc.obs))
		})
	}
}

// TestRawVerdict pins the rendering, which is where a null verdict either
// reaches the user as null or collapses back into the false this whole change
// exists to remove.
func TestRawVerdict(t *testing.T) {
	t.Run("a determined verdict renders its boolean", func(t *testing.T) {
		assert.Equal(t, true, rawVerdict(exposureVerdict{value: true, known: true}).Value)
		assert.Equal(t, false, rawVerdict(exposureVerdict{value: false, known: true}).Value)
	})

	t.Run("an undetermined verdict renders null", func(t *testing.T) {
		assert.Nil(t, rawVerdict(exposureVerdict{value: false, known: false}).Value)

		// and the runtime reads that as set-and-null rather than as false
		tv, ok := plugin.RawToTValue[bool](rawVerdict(exposureVerdict{}).Value, nil)
		require.True(t, ok)
		assert.True(t, tv.IsSet(), "an unset field is a different failure mode from null")
		assert.True(t, tv.IsNull())
		assert.False(t, tv.Data)
	})
}

// --- Effective rules: an unevaluated NIC reports null, not an empty list ---

func newTestNic(runtime *plugin.Runtime, evaluated bool, groups []effectiveNsgGroup) *mqlAzureSubscriptionNetworkServiceInterface {
	nic := &mqlAzureSubscriptionNetworkServiceInterface{
		MqlRuntime: runtime,
		Id:         plugin.TValue[string]{Data: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic", State: plugin.StateIsSet},
	}
	nic.effNsgLoaded = true
	nic.effNsgEvaluated = evaluated
	nic.effNsgGroups = groups
	return nic
}

// TestEffectiveRulesNullWhenNotEvaluated pins the degrade. Both accessors used
// to discard the "evaluated" flag, and an unset nil slice renders as an empty
// list -- so `effectiveRules.none(access == "Allow" && direction == "Inbound"
// && sourceAddressPrefix == "*")` passed vacuously on every stopped VM and in
// every subscription where the scanning identity cannot read effective NSGs.
func TestEffectiveRulesNullWhenNotEvaluated(t *testing.T) {
	t.Run("raw rules", func(t *testing.T) {
		nic := newTestNic(nil, false, nil)
		res, err := nic.effectiveSecurityRules()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, nic.EffectiveSecurityRules.IsSet())
		assert.True(t, nic.EffectiveSecurityRules.IsNull())
	})

	t.Run("typed rules", func(t *testing.T) {
		nic := newTestNic(nil, false, nil)
		res, err := nic.effectiveRules()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, nic.EffectiveRules.IsSet())
		assert.True(t, nic.EffectiveRules.IsNull())
	})
}

// TestEffectiveRulesEmptyWhenEvaluated is the other half of the same contract:
// Azure answering with no rules is a real empty list, and must not be reported
// as null. Null and empty mean different things and both have to survive.
func TestEffectiveRulesEmptyWhenEvaluated(t *testing.T) {
	t.Run("raw rules", func(t *testing.T) {
		nic := newTestNic(nil, true, nil)
		res, err := nic.effectiveSecurityRules()
		require.NoError(t, err)
		assert.Equal(t, []any{}, res)
		assert.False(t, nic.EffectiveSecurityRules.IsNull())
	})

	t.Run("typed rules", func(t *testing.T) {
		nic := newTestNic(cacheIDTestRuntime(), true, nil)
		res, err := nic.effectiveRules()
		require.NoError(t, err)
		assert.Equal(t, []any{}, res)
		assert.False(t, nic.EffectiveRules.IsNull())
	})
}

// TestEffectiveRulesReturnedWhenEvaluated pins that the degrade guard did not
// swallow the ordinary path.
func TestEffectiveRulesReturnedWhenEvaluated(t *testing.T) {
	groups := []effectiveNsgGroup{{
		nsgID: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg",
		rules: []map[string]any{{
			"name": "AllowSshFromAnywhere", "direction": "Inbound", "access": "Allow",
			"protocol": "Tcp", "destinationPortRange": "22", "sourceAddressPrefix": "*",
			"priority": float64(300),
		}},
	}}

	t.Run("raw rules", func(t *testing.T) {
		nic := newTestNic(nil, true, groups)
		res, err := nic.effectiveSecurityRules()
		require.NoError(t, err)
		require.Len(t, res, 1)
		assert.Equal(t, "AllowSshFromAnywhere", res[0].(map[string]any)["name"])
		assert.False(t, nic.EffectiveSecurityRules.IsNull())
	})

	t.Run("typed rules", func(t *testing.T) {
		nic := newTestNic(cacheIDTestRuntime(), true, groups)
		res, err := nic.effectiveRules()
		require.NoError(t, err)
		require.Len(t, res, 1)
		rule := res[0].(*mqlAzureSubscriptionNetworkServiceInterfaceEffectiveSecurityRule)
		assert.Equal(t, "AllowSshFromAnywhere", rule.Name.Data)
		assert.Equal(t, "*", rule.SourceAddressPrefix.Data)
		assert.False(t, nic.EffectiveRules.IsNull())
	})
}

// --- Database firewall rules are judged as a union ---

// TestDatabaseFirewallRangesJudgedAsUnion is the case that was live-confirmed
// on an Azure SQL server: five rules, no catch-all, and between them every
// address on the internet. Each rule was judged on its own, none of them
// reached the threshold, and the server reported internetReachable: false.
func TestDatabaseFirewallRangesJudgedAsUnion(t *testing.T) {
	thirds := [][2]string{
		{"0.0.0.0", "84.255.255.255"},
		{"85.0.0.0", "169.255.255.255"},
		{"170.0.0.0", "255.255.255.255"},
	}

	// Synthetic expectation change: each third used to read closed on its
	// own; netx counts a range holding an aligned /7 as admitting the internet.
	t.Run("each third holds an aligned /7 and is open on its own", func(t *testing.T) {
		for _, r := range thirds {
			assert.Truef(t, firewallRuleAllowsAnyInternet(r[0], r[1]), "%s-%s", r[0], r[1])
		}
	})
	t.Run("the three together are the whole internet", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", thirds))
	})
	t.Run("the live rule set, sentinel and overlap included", func(t *testing.T) {
		live := append([][2]string{}, thirds...)
		live = append(live,
			[2]string{"1.0.0.0", "127.255.255.255"}, // overlaps the first two thirds
			[2]string{"0.0.0.0", "0.0.0.0"},         // the allow-all-Azure-services sentinel
		)
		assert.True(t, databaseInternetReachable("Enabled", live))
	})
	t.Run("public network access disabled still wins over the union", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Disabled", thirds))
	})

	t.Run("two adjacent halves are the whole internet", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{
			{"0.0.0.0", "127.255.255.255"}, {"128.0.0.0", "255.255.255.255"},
		}))
	})
	// Synthetic expectation change: the upper half used to read closed; it
	// holds 128.0.0.0/7, so netx counts it.
	t.Run("the upper half alone is open", func(t *testing.T) {
		assert.True(t, firewallRuleAllowsAnyInternet("128.0.0.0", "255.255.255.255"))
	})
	t.Run("1.0.0.0 to 127.255.255.255 alone is open", func(t *testing.T) {
		assert.True(t, firewallRuleAllowsAnyInternet("1.0.0.0", "127.255.255.255"))
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{{"1.0.0.0", "127.255.255.255"}}))
	})
	// Synthetic: rules for the halves of 2.0.0.0/7 open the server between
	// them; neither does alone.
	t.Run("two rules for the halves of a /7", func(t *testing.T) {
		assert.False(t, firewallRuleAllowsAnyInternet("2.0.0.0", "2.255.255.255"))
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{
			{"2.0.0.0", "2.255.255.255"}, {"3.0.0.0", "3.255.255.255"},
		}))
	})

	t.Run("the allow-all-Azure-services sentinel alone is not exposure", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{{"0.0.0.0", "0.0.0.0"}}))
	})
	t.Run("an office allowlist is not exposure", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{
			{"20.10.0.0", "20.10.0.255"}, {"52.1.2.0", "52.1.2.255"},
		}))
	})
	t.Run("private ranges do not accumulate into exposure", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{
			{"10.0.0.0", "10.255.255.255"},
			{"172.16.0.0", "172.31.255.255"},
			{"192.168.0.0", "192.168.255.255"},
			{"127.0.0.0", "127.255.255.255"},
		}))
	})
}

// TestFirewallRangeEntries pins the pairs that describe no coherent range: they
// must not be read as admitting anything.
func TestFirewallRangeEntries(t *testing.T) {
	// Synthetic: malformed firewall rule pairs.
	for _, r := range [][2]string{
		{"0.0.0.0", ""},
		{"not-an-address", "255.255.255.255"},
		{"255.255.255.255", "0.0.0.0"},
		{"0.0.0.0", "ffff::"},
	} {
		assert.Falsef(t, firewallRangesAdmitInternet([][2]string{r}), "%s-%s", r[0], r[1])
	}
	assert.Equal(t, []string{"1.2.3.4-1.2.3.5"}, firewallRangeEntries([][2]string{{" 1.2.3.4 ", "1.2.3.5"}, {"", "1.2.3.4"}}))
}

// TestIPv6RangesAdmitInternet mirrors the IPv4 union for the family Azure keeps
// in a rule list of its own.
func TestIPv6RangesAdmitInternet(t *testing.T) {
	halves := [][2]string{
		{"::", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	t.Run("the two IPv6 halves together are open", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", halves))
	})
	t.Run("a documentation prefix is not", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{{"2001:db8::", "2001:db8::ffff"}}))
	})
	t.Run("quarters of the space together are open", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{
			{"::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			{"4000::", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		}))
	})
	// Synthetic expectation change: a quarter of the space used to read closed
	// because it is not half of all IPv6; it holds all of 2000::/3, the routed
	// IPv6 internet, so netx counts it.
	t.Run("the lowest quarter holds 2000::/3 and is open", func(t *testing.T) {
		assert.True(t, databaseInternetReachable("Enabled", [][2]string{
			{"::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		}))
	})
	t.Run("a quarter outside 2000::/3 is not", func(t *testing.T) {
		assert.False(t, databaseInternetReachable("Enabled", [][2]string{
			{"c000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		}))
	})
}

// TestRawOpenIngressRules pins the list form of the same rule. An empty
// openIngressRules on a VM whose NICs could not be read says "nothing admits
// internet traffic here", which is the claim a `.none(...)` check passes on.
func TestRawOpenIngressRules(t *testing.T) {
	rule := map[string]any{"name": "AllowSshFromAnywhere", "access": "Allow"}

	t.Run("nothing evaluated and nothing found is null", func(t *testing.T) {
		assert.Nil(t, rawOpenIngressRules([]any{}, false).Value)
		assert.Nil(t, rawOpenIngressRules(nil, false).Value)
	})
	t.Run("rules found on a readable NIC survive an unreadable sibling", func(t *testing.T) {
		assert.Equal(t, []any{rule}, rawOpenIngressRules([]any{rule}, false).Value)
	})
	t.Run("evaluated and empty is a real empty list", func(t *testing.T) {
		assert.Equal(t, []any{}, rawOpenIngressRules([]any{}, true).Value)
	})
	t.Run("evaluated with rules is the list", func(t *testing.T) {
		assert.Equal(t, []any{rule}, rawOpenIngressRules([]any{rule}, true).Value)
	})
}

// TestNicIngressVerdict covers how a NIC's effective groups combine, including
// the entry of Virtual Network Manager security admin rules Azure lists beside
// the network security groups.
func TestNicIngressVerdict(t *testing.T) {
	groups, err := decodeEffectiveNsgGroups(strings.NewReader(effectiveNsgPayload))
	require.NoError(t, err)
	nsg, admin := groups[0], groups[1]

	// An admin entry with only outbound rules leaves inbound to the NSG, which
	// admits 22/tcp from the Internet tag. It used to be judged as an NSG that
	// allows nothing, and the open NIC read as closed.
	v := nicIngressVerdict([]effectiveNsgGroup{nsg, admin})
	assert.True(t, v.known)
	assert.True(t, v.admits)
	require.Len(t, v.rules, 1)
	assert.Equal(t, "securityRules/allow-ssh-any", v.rules[0]["name"])

	// The same without the admin entry gives the same verdict.
	v = nicIngressVerdict([]effectiveNsgGroup{nsg})
	assert.True(t, v.known)
	assert.True(t, v.admits)

	// Only an admin entry, with no inbound rule: no NSG applies.
	v = nicIngressVerdict([]effectiveNsgGroup{admin})
	assert.True(t, v.noNsg)
	assert.True(t, v.known)
	assert.False(t, v.admits)

	// No group at all: no NSG applies.
	v = nicIngressVerdict(nil)
	assert.True(t, v.noNsg)

	// Admin rules with an inbound rule are not evaluated, so the verdict is
	// unknown rather than closed or open.
	inboundAdmin := effectiveNsgGroup{adminRules: true, rules: []map[string]any{{
		"name": "securityRules/deny-ssh", "direction": "Inbound", "access": "Deny", "priority": 10,
		"protocol": "Tcp", "sourceAddressPrefix": "*", "destinationPortRange": "22-22",
	}}}
	v = nicIngressVerdict([]effectiveNsgGroup{nsg, inboundAdmin})
	assert.False(t, v.known)
	assert.False(t, v.admits)

	// An NSG that admits nothing closes the NIC even when another admits.
	closed := effectiveNsgGroup{nsgID: "subnet-nsg", rules: []map[string]any{nsg.rules[1]}}
	v = nicIngressVerdict([]effectiveNsgGroup{closed, nsg, admin})
	assert.True(t, v.known)
	assert.False(t, v.admits)
	assert.False(t, v.noNsg)
}
