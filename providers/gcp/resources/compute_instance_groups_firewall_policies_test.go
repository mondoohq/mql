// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

const regionalTemplateURL = "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1"

// igmWithTemplate builds an instance group manager whose template URL is the
// regional template above, served with the given status and body.
func igmWithTemplate(t *testing.T, status int, body string) *mqlGcpProjectComputeServiceInstanceGroupManager {
	t.Helper()
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})
	env.Mux.HandleFunc("/compute/v1/projects/test-project/regions/us-central1/instanceTemplates/gke-pool-1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	res, err := CreateResource(env.Runtime, "gcp.project.computeService.instanceGroupManager", map[string]*llx.RawData{
		"id":        llx.StringData("1"),
		"projectId": llx.StringData(testProjectId),
	})
	require.NoError(t, err)
	igm := res.(*mqlGcpProjectComputeServiceInstanceGroupManager)
	igm.cacheInstanceTemplateUrl = regionalTemplateURL
	return igm
}

// A group built from a regional template (as GKE node pools are) resolves
// that template, which the project's global instanceTemplates list lacks.
// Synthetic: shaped like a regionInstanceTemplates.get answer; ids invented.
func TestInstanceGroupManagerRegionalInstanceTemplate(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	t.Run("readable", func(t *testing.T) {
		igm := igmWithTemplate(t, http.StatusOK, `{"id":"42","name":"gke-pool-1","selfLink":"`+regionalTemplateURL+`","region":"us-central1","properties":{"machineType":"e2-medium"}}`)
		tmpl := igm.GetInstanceTemplate()
		require.NoError(t, tmpl.Error)
		require.NotNil(t, tmpl.Data)
		assert.Equal(t, "gke-pool-1", tmpl.Data.Name.Data)
		assert.Equal(t, "42", tmpl.Data.Id.Data)
	})

	denied := `{"error":{"code":403,"message":"Required 'compute.instanceTemplates.get' permission","status":"PERMISSION_DENIED"}}`
	t.Run("refused without structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		tmpl := igmWithTemplate(t, http.StatusForbidden, denied).GetInstanceTemplate()
		require.NoError(t, tmpl.Error)
		assert.True(t, tmpl.IsNull())
	})

	t.Run("refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		tmpl := igmWithTemplate(t, http.StatusForbidden, denied).GetInstanceTemplate()
		require.Error(t, tmpl.Error)
		assert.True(t, errors.Is(tmpl.Error, llx.ErrForbidden))
	})

	// A template that no longer exists is a broken reference, not a null.
	t.Run("deleted template", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		tmpl := igmWithTemplate(t, http.StatusNotFound, `{"error":{"code":404,"message":"not found","status":"NOT_FOUND"}}`).GetInstanceTemplate()
		require.Error(t, tmpl.Error)
	})
}

// TestPolicyRuleInternetExposure covers the derived exposure predicates of a
// firewall policy rule. No live target was available: every case is synthetic,
// shaped like the rules firewallPolicies.get returns.
func TestPolicyRuleInternetExposure(t *testing.T) {
	l4 := func(protocol string, ports ...any) []any {
		return []any{map[string]any{"ipProtocol": protocol, "ports": ports}}
	}
	base := func(mod func(in *policyRuleExposureInput)) policyRuleExposureInput {
		in := policyRuleExposureInput{
			direction:   "INGRESS",
			action:      "allow",
			srcIpRanges: []any{"0.0.0.0/0"},
			layer4:      l4("tcp", "22"),
		}
		if mod != nil {
			mod(&in)
		}
		return in
	}

	cases := []struct {
		name     string
		in       policyRuleExposureInput
		wantOpen bool
		wantSsh  bool
		wantRdp  bool
	}{
		// Synthetic: IPv4 any-source allow on tcp/22.
		{"ipv4 any source, tcp 22", base(nil), true, true, false},
		// Synthetic: IPv6 any-source allow on tcp/3389.
		{"ipv6 any source, tcp 3389", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = []any{"::/0"}
			in.layer4 = l4("tcp", "3389")
		}), true, false, true},
		// Synthetic: two halves of the IPv4 space together are the internet.
		{"ipv4 halves", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = []any{"0.0.0.0/1", "128.0.0.0/1"}
		}), true, true, false},
		// Synthetic: a narrow corporate range is not the internet.
		{"narrow source", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = []any{"203.0.113.0/24"}
		}), false, false, false},
		// Synthetic: egress rules never admit inbound traffic.
		{"egress", base(func(in *policyRuleExposureInput) { in.direction = "EGRESS" }), false, false, false},
		// Synthetic: Compute defaults an absent direction to INGRESS.
		{"absent direction is ingress", base(func(in *policyRuleExposureInput) { in.direction = "" }), true, true, false},
		// Synthetic: a deny rule on the same match allows nothing.
		{"deny action", base(func(in *policyRuleExposureInput) { in.action = "deny" }), false, false, false},
		// Synthetic: goto_next delegates the decision and allows nothing itself.
		{"goto_next action", base(func(in *policyRuleExposureInput) { in.action = "goto_next" }), false, false, false},
		// Synthetic: inspected traffic is allowed through.
		{"apply_security_profile_group action", base(func(in *policyRuleExposureInput) {
			in.action = "apply_security_profile_group"
		}), true, true, false},
		// Synthetic: an action this code does not know is not read as allow.
		{"unknown action", base(func(in *policyRuleExposureInput) { in.action = "mirror" }), false, false, false},
		// Synthetic: a disabled rule is not enforced.
		{"disabled rule", base(func(in *policyRuleExposureInput) { in.disabled = true }), false, false, false},
		// Synthetic: port ranges containing 22 and 3389.
		{"range containing 22", base(func(in *policyRuleExposureInput) { in.layer4 = l4("tcp", "20-25") }), true, true, false},
		{"range containing 3389", base(func(in *policyRuleExposureInput) { in.layer4 = l4("tcp", "3000-4000") }), true, false, true},
		{"range containing both", base(func(in *policyRuleExposureInput) { in.layer4 = l4("tcp", "1-65535") }), true, true, true},
		// Synthetic: a port list that names neither port.
		{"other ports only", base(func(in *policyRuleExposureInput) { in.layer4 = l4("tcp", "443", "8000-8080") }), true, false, false},
		// Synthetic: tcp with no ports is every TCP port.
		{"tcp without ports", base(func(in *policyRuleExposureInput) { in.layer4 = l4("tcp") }), true, true, true},
		// Synthetic: protocol all covers TCP.
		{"protocol all", base(func(in *policyRuleExposureInput) { in.layer4 = l4("all") }), true, true, true},
		// Synthetic: udp/22 is not SSH.
		{"udp 22", base(func(in *policyRuleExposureInput) { in.layer4 = l4("udp", "22") }), true, false, false},
		// Synthetic: several entries, one of which carries tcp/3389.
		{"second entry matches", base(func(in *policyRuleExposureInput) {
			in.layer4 = append(l4("udp", "53"), l4("tcp", "3389")...)
		}), true, false, true},
		// Synthetic: a match with no layer 4 entries reads as every protocol and port.
		{"no layer 4 entries", base(func(in *policyRuleExposureInput) { in.layer4 = nil }), true, true, true},
		// Synthetic: absent match, no sources at all.
		{"absent match", policyRuleExposureInput{direction: "INGRESS", action: "allow"}, false, false, false},
		// Synthetic: INTERNET network scope with no other source is every internet address.
		{"internet scope without sources", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = nil
			in.srcNetworkScope = "INTERNET"
		}), true, true, false},
		// Synthetic: INTERNET scope narrowed by a region code is not the whole internet.
		{"internet scope with region codes", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = nil
			in.srcNetworkScope = "INTERNET"
			in.otherSources = true
		}), false, false, false},
		// Synthetic: INTERNET scope narrowed by a small range.
		{"internet scope with narrow range", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = []any{"203.0.113.0/24"}
			in.srcNetworkScope = "INTERNET"
		}), false, false, false},
		// Synthetic: a non-internet scope matches no internet source even with 0.0.0.0/0.
		{"non-internet scope", base(func(in *policyRuleExposureInput) { in.srcNetworkScope = "NON_INTERNET" }), false, false, false},
		{"vpc networks scope", base(func(in *policyRuleExposureInput) { in.srcNetworkScope = "VPC_NETWORKS" }), false, false, false},
		// Synthetic: only non-CIDR sources, which are not counted.
		{"address groups only", base(func(in *policyRuleExposureInput) {
			in.srcIpRanges = nil
			in.otherSources = true
		}), false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantOpen, policyRuleOpenToInternet(tc.in), "openToInternet")
			assert.Equal(t, tc.wantSsh, policyRuleOpenToInternetTcp(tc.in, 22), "ssh")
			assert.Equal(t, tc.wantRdp, policyRuleOpenToInternetTcp(tc.in, 3389), "rdp")
		})
	}
}

// TestFirewallPolicyRuleMatcherFields reads the matcher fields and the exposure
// predicates off rule resources built from API rules.
// Synthetic: rules shaped like a firewallPolicies.get answer; names invented.
func TestFirewallPolicyRuleMatcherFields(t *testing.T) {
	env := setupTestEnv(t, []string{compute.CloudPlatformScope})
	rules, err := mqlFirewallPolicyRules(env.Runtime, "policy-1", []*compute.FirewallPolicyRule{
		{
			Priority:   100,
			Action:     "apply_security_profile_group",
			Direction:  "INGRESS",
			TlsInspect: true,
			Match: &compute.FirewallPolicyRuleMatcher{
				SrcIpRanges:             []string{"::/0"},
				SrcFqdns:                []string{"src.example.test"},
				DestFqdns:               []string{"dest.example.test"},
				SrcRegionCodes:          []string{"US"},
				DestRegionCodes:         []string{"DE"},
				SrcThreatIntelligences:  []string{"iplist-tor-exit-nodes"},
				DestThreatIntelligences: []string{"iplist-known-malicious-ips"},
				Layer4Configs: []*compute.FirewallPolicyRuleMatcherLayer4Config{
					{IpProtocol: "tcp", Ports: []string{"3000-4000"}},
				},
			},
		},
		{
			// The source network scope is read from the raw match.
			Priority:  200,
			Action:    "allow",
			Direction: "INGRESS",
			Match: &compute.FirewallPolicyRuleMatcher{
				SrcIpRanges:       []string{"0.0.0.0/0"},
				SrcNetworkContext: "NON_INTERNET",
				Layer4Configs:     []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "all"}},
			},
		},
		{
			// The older srcNetworkType spelling, with no source named.
			Priority:  300,
			Action:    "allow",
			Direction: "INGRESS",
			Match: &compute.FirewallPolicyRuleMatcher{
				SrcNetworkType: "INTERNET",
				Layer4Configs:  []*compute.FirewallPolicyRuleMatcherLayer4Config{{IpProtocol: "tcp", Ports: []string{"22"}}},
			},
		},
		// A rule with no match at all.
		{Priority: 400, Action: "allow", Direction: "INGRESS"},
	})
	require.NoError(t, err)
	require.Len(t, rules, 4)

	inspected := rules[0].(*mqlGcpProjectComputeServiceFirewallPolicyRule)
	assert.Equal(t, []any{"src.example.test"}, inspected.SrcFqdns.Data)
	assert.Equal(t, []any{"dest.example.test"}, inspected.DestFqdns.Data)
	assert.Equal(t, []any{"US"}, inspected.SrcRegionCodes.Data)
	assert.Equal(t, []any{"DE"}, inspected.DestRegionCodes.Data)
	assert.Equal(t, []any{"iplist-tor-exit-nodes"}, inspected.SrcThreatIntelligences.Data)
	assert.Equal(t, []any{"iplist-known-malicious-ips"}, inspected.DestThreatIntelligences.Data)
	assert.True(t, inspected.TlsInspectionEnabled.Data)
	assert.True(t, inspected.GetOpenToInternet().Data)
	assert.False(t, inspected.GetAllowsSshFromInternet().Data)
	assert.True(t, inspected.GetAllowsRdpFromInternet().Data)

	nonInternet := rules[1].(*mqlGcpProjectComputeServiceFirewallPolicyRule)
	assert.False(t, nonInternet.TlsInspectionEnabled.Data)
	assert.False(t, nonInternet.GetOpenToInternet().Data)
	assert.False(t, nonInternet.GetAllowsSshFromInternet().Data)

	internetScope := rules[2].(*mqlGcpProjectComputeServiceFirewallPolicyRule)
	assert.True(t, internetScope.GetOpenToInternet().Data)
	assert.True(t, internetScope.GetAllowsSshFromInternet().Data)
	assert.False(t, internetScope.GetAllowsRdpFromInternet().Data)

	noMatch := rules[3].(*mqlGcpProjectComputeServiceFirewallPolicyRule)
	assert.Empty(t, noMatch.SrcFqdns.Data)
	open := noMatch.GetOpenToInternet()
	require.NoError(t, open.Error)
	assert.False(t, open.Data)
}
