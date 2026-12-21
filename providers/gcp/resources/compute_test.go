// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

// TestComputeAddressIsExternal drives the derived internet-facing predicate.
// Synthetic: no target showed this; it covers both states and the absent case.
func TestComputeAddressIsExternal(t *testing.T) {
	cases := []struct {
		addressType string
		want        bool
	}{
		{"EXTERNAL", true},
		{"INTERNAL", false},
		{"", false},
	}
	for _, c := range cases {
		addr := &mqlGcpProjectComputeServiceAddress{
			AddressType: plugin.TValue[string]{Data: c.addressType, State: plugin.StateIsSet},
		}
		got, err := addr.isExternal()
		assert.NoError(t, err)
		assert.Equal(t, c.want, got, "addressType=%q", c.addressType)
	}
}

func TestCustomerEncryptionKeyToDict(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		assert.Nil(t, customerEncryptionKeyToDict(nil))
	})

	t.Run("populated key maps every field", func(t *testing.T) {
		got := customerEncryptionKeyToDict(&compute.CustomerEncryptionKey{
			KmsKeyName:           "projects/p/locations/us/keyRings/r/cryptoKeys/k",
			KmsKeyServiceAccount: "sa@p.iam.gserviceaccount.com",
			RawKey:               "raw",
			RsaEncryptedKey:      "rsa",
			Sha256:               "deadbeef",
		})
		assert.Equal(t, map[string]any{
			"kmsKeyName":           "projects/p/locations/us/keyRings/r/cryptoKeys/k",
			"kmsKeyServiceAccount": "sa@p.iam.gserviceaccount.com",
			"rawKey":               "raw",
			"rsaEncryptedKey":      "rsa",
			"sha256":               "deadbeef",
		}, got)
	})

	t.Run("empty key still returns a map", func(t *testing.T) {
		// A non-nil key with all-empty fields should still produce a dict
		// (with empty-string values), so callers can distinguish "no key
		// configured" (nil) from "key configured but raw value not returned"
		// (populated dict with empty strings — common for KMS responses).
		got := customerEncryptionKeyToDict(&compute.CustomerEncryptionKey{})
		assert.NotNil(t, got)
		assert.Equal(t, "", got["kmsKeyName"])
		assert.Equal(t, "", got["sha256"])
	})
}

func TestVpnTunnelCipherSuiteArgs(t *testing.T) {
	cipherFields := []string{
		"phase1EncryptionAlgorithms", "phase1IntegrityAlgorithms", "phase1PrfAlgorithms", "phase1DhGroups",
		"phase2EncryptionAlgorithms", "phase2IntegrityAlgorithms", "phase2PfsGroups",
	}

	// Synthetic: a tunnel with every role configured; values are taken from the
	// Cloud VPN supported IKE ciphers table, no live tunnel showed this.
	t.Run("full suite maps each role to its own field", func(t *testing.T) {
		got := vpnTunnelCipherSuiteArgs(&compute.VpnTunnelCipherSuite{
			Phase1: &compute.VpnTunnelPhase1Algorithms{
				Encryption: []string{"AES-CBC-256", "3DES-CBC"},
				Integrity:  []string{"HMAC-SHA2-256-128"},
				Prf:        []string{"PRF-HMAC-SHA2-256"},
				Dh:         []string{"Group-14", "Group-2"},
			},
			Phase2: &compute.VpnTunnelPhase2Algorithms{
				Encryption: []string{"AES-GCM-16-256"},
				Integrity:  []string{"HMAC-SHA1-96"},
				Pfs:        []string{"Group-20"},
			},
		})
		assert.Equal(t, []any{"AES-CBC-256", "3DES-CBC"}, got["phase1EncryptionAlgorithms"].Value)
		assert.Equal(t, []any{"HMAC-SHA2-256-128"}, got["phase1IntegrityAlgorithms"].Value)
		assert.Equal(t, []any{"PRF-HMAC-SHA2-256"}, got["phase1PrfAlgorithms"].Value)
		assert.Equal(t, []any{"Group-14", "Group-2"}, got["phase1DhGroups"].Value)
		assert.Equal(t, []any{"AES-GCM-16-256"}, got["phase2EncryptionAlgorithms"].Value)
		assert.Equal(t, []any{"HMAC-SHA1-96"}, got["phase2IntegrityAlgorithms"].Value)
		assert.Equal(t, []any{"Group-20"}, got["phase2PfsGroups"].Value)
		assert.Equal(t, types.Array(types.String), got["phase1DhGroups"].Type)
	})

	// Synthetic: only phase 2 configured; no live tunnel showed this.
	t.Run("phase2 only leaves phase1 roles null", func(t *testing.T) {
		got := vpnTunnelCipherSuiteArgs(&compute.VpnTunnelCipherSuite{
			Phase2: &compute.VpnTunnelPhase2Algorithms{
				Encryption: []string{"AES-CBC-128"},
				Pfs:        []string{"Group-14"},
			},
		})
		assert.Nil(t, got["phase1EncryptionAlgorithms"].Value)
		assert.Nil(t, got["phase1IntegrityAlgorithms"].Value)
		assert.Nil(t, got["phase1PrfAlgorithms"].Value)
		assert.Nil(t, got["phase1DhGroups"].Value)
		assert.Equal(t, []any{"AES-CBC-128"}, got["phase2EncryptionAlgorithms"].Value)
		assert.Nil(t, got["phase2IntegrityAlgorithms"].Value, "an empty role inside a configured phase is null, not an empty list")
		assert.Equal(t, []any{"Group-14"}, got["phase2PfsGroups"].Value)
	})

	// Synthetic: a tunnel with no cipherSuite, which the API omits when nothing
	// is configured.
	t.Run("nil cipher suite yields null for every role", func(t *testing.T) {
		got := vpnTunnelCipherSuiteArgs(nil)
		assert.Len(t, got, len(cipherFields))
		for _, f := range cipherFields {
			if assert.Contains(t, got, f) {
				assert.Nil(t, got[f].Value, f)
			}
		}
	})

	// Synthetic: cipherSuite present with empty phases.
	t.Run("empty phases yield null for every role", func(t *testing.T) {
		got := vpnTunnelCipherSuiteArgs(&compute.VpnTunnelCipherSuite{
			Phase1: &compute.VpnTunnelPhase1Algorithms{},
			Phase2: &compute.VpnTunnelPhase2Algorithms{Encryption: []string{}},
		})
		for _, f := range cipherFields {
			assert.Nil(t, got[f].Value, f)
		}
	})
}

func TestFirewallSourceRangesContainPublic(t *testing.T) {
	cases := []struct {
		name   string
		ranges []any
		want   bool
	}{
		{"ipv4 any", []any{"0.0.0.0/0"}, true},
		{"ipv6 any", []any{"::/0"}, true},
		{"ipv4 halves", []any{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"one ipv4 half", []any{"128.0.0.0/1"}, true},
		{"ipv4 /7", []any{"8.0.0.0/7"}, true},
		{"ipv6 /3 global unicast", []any{"2000::/3"}, true},
		{"surrounding whitespace", []any{" 0.0.0.0/0 "}, true},
		{"rfc1918 /8", []any{"10.0.0.0/8"}, false},
		{"ipv6 unique local", []any{"fc00::/7"}, false},
		{"ipv4 multicast and reserved", []any{"224.0.0.0/3"}, false},
		{"ipv4 reserved", []any{"240.0.0.0/4"}, false},
		{"ipv6 /11 inside global unicast", []any{"2000::/11"}, true},
		{"ipv6 /12 not broad enough", []any{"2000::/12"}, false},
		{"single host", []any{"203.0.113.7/32"}, false},
		{"bare address", []any{"203.0.113.7"}, false},
		{"empty", []any{}, false},
		{"non-string", []any{42}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, firewallSourceRangesContainPublic(tc.ranges))
		})
	}
}

// v4Slash8s returns first.0.0.0/8 through last.0.0.0/8, stepping by step.
func v4Slash8s(first, last, step int) []any {
	out := []any{}
	for i := first; i <= last; i += step {
		out = append(out, fmt.Sprintf("%d.0.0.0/8", i))
	}
	return out
}

// v4Slash9s returns the two /9s of every /8 from first through last.
func v4Slash9s(first, last int) []any {
	out := []any{}
	for i := first; i <= last; i++ {
		out = append(out, fmt.Sprintf("%d.0.0.0/9", i), fmt.Sprintf("%d.128.0.0/9", i))
	}
	return out
}

// v6OddSlash12s returns every other /12 inside 2000::/3, 256 in all.
func v6OddSlash12s() []any {
	out := []any{}
	for i := 1; i < 512; i += 2 {
		out = append(out, fmt.Sprintf("%x::/12", 0x2000+i<<4))
	}
	return out
}

func TestInternetSourceFamilies(t *testing.T) {
	cases := []struct {
		name   string
		ranges []any
		wantV4 bool
		wantV6 bool
	}{
		{"256 /8s cover all of ipv4", v4Slash8s(0, 255, 1), true, false},
		{"448 /9s cover 0.0.0.0 through 223.255.255.255", v4Slash9s(0, 223), true, false},
		{"128 /9s span 0.0.0.0/2", v4Slash9s(0, 63), true, false},
		{"odd /8s cover half the routable space with no aligned /7", v4Slash8s(1, 223, 2), true, false},
		{"odd /8s one short of half", v4Slash8s(1, 221, 2), false, false},
		{"two /8s straddling a /7 boundary", []any{"1.0.0.0/8", "2.0.0.0/8"}, false, false},
		{"two /8s forming an aligned /7", []any{"2.0.0.0/8", "3.0.0.0/8"}, true, false},
		{"/8s inside multicast and reserved", v4Slash8s(224, 255, 1), false, false},
		{"private ranges", []any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false, false},
		{"mixed families both open", append(v4Slash8s(0, 255, 1), "2000::/4", "3000::/4"), true, true},
		{"ipv6 /12s forming an aligned /11", []any{"2000::/12", "2010::/12"}, false, true},
		{"ipv6 /12s with a gap", []any{"2000::/12", "2020::/12"}, false, false},
		{"ipv6 every other /12 covers half of 2000::/3", v6OddSlash12s(), false, true},
		{"ipv6 hosts are ignored", []any{"2001:db8::1/128", "2001:db8::2/128"}, false, false},
		{"ipv4 open, ipv6 gap", append(v4Slash9s(0, 223), "2000::/12", "2020::/12"), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := internetSourceFamilies(tc.ranges)
			assert.Equal(t, tc.wantV4, v4, "ipv4")
			assert.Equal(t, tc.wantV6, v6, "ipv6")
			assert.Equal(t, tc.wantV4 || tc.wantV6, firewallSourceRangesContainPublic(tc.ranges))
		})
	}
}

func TestAllowedRulePermitsPortWithHalvesSourceRanges(t *testing.T) {
	// allowsSshFromInternet combines the source-range test with the port test.
	ranges := []any{"0.0.0.0/1", "128.0.0.0/1"}
	rule := map[string]any{"IPProtocol": "tcp", "ports": []any{"22", "3389"}}
	assert.True(t, firewallSourceRangesContainPublic(ranges))
	assert.True(t, allowedRulePermitsPort(rule, 22))
	assert.True(t, allowedRulePermitsPort(rule, 3389))
}

func TestFirewallResourceId(t *testing.T) {
	// Synthetic: the same firewall id read from two projects.
	assert.NotEqual(t, firewallResourceId("host", "123"), firewallResourceId("svc", "123"))
	assert.Equal(t, "gcloud.compute.firewall/host/123", firewallResourceId("host", "123"))
}

func TestFlattenBackendServiceTlsSettings(t *testing.T) {
	// Measured: global EXTERNAL_MANAGED backend service, 2026-12-03, as
	// gcloud compute backend-services describe returned its tlsSettings.
	got := flattenBackendServiceTlsSettings(&compute.BackendServiceTlsSettings{
		AuthenticationConfig: "//networksecurity.googleapis.com/projects/p/locations/global/backendAuthenticationConfigs/mqlv-bac",
		Sni:                  "backend.mqlv.example.test",
		SubjectAltNames: []*compute.BackendServiceTlsSettingsSubjectAltName{
			{DnsName: "backend.mqlv.example.test"},
			{UniformResourceIdentifier: "spiffe://mqlv.example.test/ns/default/sa/backend"},
		},
	})
	assert.Equal(t, "backend.mqlv.example.test", got.sni)
	assert.Equal(t, "//networksecurity.googleapis.com/projects/p/locations/global/backendAuthenticationConfigs/mqlv-bac", got.authenticationConfig)
	assert.Equal(t, []any{"backend.mqlv.example.test", "spiffe://mqlv.example.test/ns/default/sa/backend"}, got.subjectAltNames)
	assert.Empty(t, got.identity)

	// Synthetic: managed identity set, nil and empty SAN entries; no target showed this.
	got = flattenBackendServiceTlsSettings(&compute.BackendServiceTlsSettings{
		Identity:        "//td.example/ns/default/sa/lb",
		SubjectAltNames: []*compute.BackendServiceTlsSettingsSubjectAltName{nil, {}},
	})
	assert.Equal(t, "//td.example/ns/default/sa/lb", got.identity)
	assert.Equal(t, []any{}, got.subjectAltNames)

	// Synthetic: no TLS settings yields empty values, not a nil list; no target showed this.
	got = flattenBackendServiceTlsSettings(nil)
	assert.Empty(t, got.sni)
	assert.Empty(t, got.authenticationConfig)
	assert.Equal(t, []any{}, got.subjectAltNames)
}

// TestParavisorSettings reads the Confidential Paravisor (SVSM) settings off an
// instance's confidential config.
func TestParavisorSettings(t *testing.T) {
	// Synthetic: an instance without a confidential config, or one without
	// paravisor settings, reads null rather than an empty string.
	assert.Nil(t, paravisorTpmType(nil))
	assert.Nil(t, paravisorSevSnpIrqMode(nil))
	noParavisor := &compute.ConfidentialInstanceConfig{EnableConfidentialCompute: true, ConfidentialInstanceType: "SEV_SNP"}
	assert.Nil(t, paravisorTpmType(noParavisor))
	assert.Nil(t, paravisorSevSnpIrqMode(noParavisor))

	// Synthetic: values taken from the enum lists in the compute API docs.
	withParavisor := &compute.ConfidentialInstanceConfig{
		EnableConfidentialCompute: true,
		ConfidentialInstanceType:  "SEV_SNP",
		ConfidentialParavisorConfig: &compute.ConfidentialParavisorConfig{
			ConfidentialTpmType: "EPHEMERAL",
			SevSnpIrqMode:       "RESTRICTED",
		},
	}
	tpm := paravisorTpmType(withParavisor)
	irq := paravisorSevSnpIrqMode(withParavisor)
	if assert.NotNil(t, tpm) && assert.NotNil(t, irq) {
		assert.Equal(t, "EPHEMERAL", *tpm)
		assert.Equal(t, "RESTRICTED", *irq)
	}
}

func TestAcceleratorTypeName(t *testing.T) {
	cases := []struct{ in, want string }{
		// Synthetic: instances report a zonal self-link.
		{"https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/acceleratorTypes/nvidia-tesla-t4", "nvidia-tesla-t4"},
		// Synthetic: a partial path.
		{"projects/p/zones/us-central1-a/acceleratorTypes/nvidia-l4", "nvidia-l4"},
		// Synthetic: instance templates and machine images report the bare name.
		{"nvidia-h100-80gb", "nvidia-h100-80gb"},
		{"zones/z/acceleratorTypes/nvidia-l4/", "nvidia-l4"},
		{"", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, acceleratorTypeName(c.in), c.in)
	}
}

// TestComputeServiceProjectSshKeys reads the project-wide SSH keys from the
// project's commonInstanceMetadata through the Compute projects.get call.
func TestComputeServiceProjectSshKeys(t *testing.T) {
	newService := func(env *testEnv) *mqlGcpProjectComputeService {
		s := &mqlGcpProjectComputeService{MqlRuntime: env.Runtime}
		s.ProjectId = plugin.TValue[string]{Data: testProjectId, State: plugin.StateIsSet}
		return s
	}

	// Synthetic: ssh-keys and legacy sshKeys both set project-wide, with an
	// unrelated key that must not be parsed; no target showed the legacy key.
	t.Run("ssh-keys and legacy sshKeys", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		items := fmt.Sprintf(`{"key": "enable-oslogin", "value": "FALSE"},
			{"key": "ssh-keys", "value": %q},
			{"key": "sshKeys", "value": %q}`,
			"alice:"+testEd25519Key+"\n", "bob:"+testRSA2048Key)
		seedProjectMetadataEndpoints(t, env, items)

		got, err := newService(env).projectSshKeys()
		require.NoError(t, err)
		require.Len(t, got, 2)
		first := got[0].(map[string]any)
		assert.Equal(t, "alice", first["username"])
		assert.Equal(t, "ssh-ed25519", first["algorithm"])
		assert.Equal(t, int64(256), first["bits"])
		second := got[1].(map[string]any)
		assert.Equal(t, "bob", second["username"])
		assert.Equal(t, "ssh-rsa", second["algorithm"])
		assert.Equal(t, int64(2048), second["bits"])
	})

	// Synthetic: a project with metadata but no SSH keys.
	t.Run("no project keys", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		seedProjectMetadataEndpoints(t, env, `{"key": "enable-oslogin", "value": "TRUE"}`)

		got, err := newService(env).projectSshKeys()
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.NotNil(t, got)
	})
}

// A peer network in a project the identity cannot read, such as the
// Google-managed producer network behind private services access.
// Synthetic: the 403 status and permission match the live answer for a
// servicenetworking tenant project; the project id and message are invented.
func TestNetworkPeeringUnreadablePeerNetwork(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	peering := func(t *testing.T) *mqlGcpProjectComputeServiceNetworkPeering {
		env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})
		env.Mux.HandleFunc("/v3/projects/tenant-tp", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Permission 'resourcemanager.projects.get' denied","status":"PERMISSION_DENIED"}}`))
		})
		res, err := CreateResource(env.Runtime, "gcp.project.computeService.network.peering", map[string]*llx.RawData{
			"id":   llx.StringData("gcloud.compute.network/1/peering/servicenetworking-googleapis-com"),
			"name": llx.StringData("servicenetworking-googleapis-com"),
		})
		require.NoError(t, err)
		p := res.(*mqlGcpProjectComputeServiceNetworkPeering)
		p.cacheNetworkUrl = "https://www.googleapis.com/compute/v1/projects/tenant-tp/global/networks/servicenetworking"
		return p
	}

	// Without structured errors the peer is null, so the other peerings in
	// the list survive.
	t.Run("null without structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		net := peering(t).GetNetwork()
		require.NoError(t, net.Error)
		assert.Nil(t, net.Data)
		assert.True(t, net.IsNull())
	})

	t.Run("classified with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		net := peering(t).GetNetwork()
		require.Error(t, net.Error)
		assert.True(t, errors.Is(net.Error, llx.ErrForbidden))
	})
}

// A disk built from a public image must resolve sourceImage with images.get
// in the image's project, without listing the services of that project, which
// the caller cannot read.
func TestDiskSourceImageFromPublicImageProject(t *testing.T) {
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})

	// Synthetic: images.get response trimmed to the fields under test, named
	// like debian-cloud's images.
	env.Mux.HandleFunc("/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm-v20261201", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1234567890","name":"debian-12-bookworm-v20261201","family":"debian-12","status":"READY"}`))
	})
	// Synthetic: an image in a project the caller cannot read; no target
	// showed this.
	env.Mux.HandleFunc("/compute/v1/projects/private-project/global/images/hidden", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Required 'compute.images.get' permission","status":"PERMISSION_DENIED"}}`))
	})

	t.Run("public image", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		disk.cacheSourceImageUrl = "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm-v20261201"
		img, err := disk.sourceImage()
		require.NoError(t, err)
		require.NotNil(t, img)
		assert.Equal(t, "debian-12-bookworm-v20261201", img.Name.Data)
		assert.Equal(t, "debian-cloud", img.ProjectId.Data)
		assert.Equal(t, "debian-12", img.Family.Data)
	})

	t.Run("unreadable image is null", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		disk.cacheSourceImageUrl = "https://www.googleapis.com/compute/v1/projects/private-project/global/images/hidden"
		img, err := disk.sourceImage()
		require.NoError(t, err)
		assert.Nil(t, img)
	})

	t.Run("no source image is null", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		img, err := disk.sourceImage()
		require.NoError(t, err)
		assert.Nil(t, img)
	})
}

// A deprecated image usually names an image family as its replacement; the
// replacement is the family's latest image.
func TestImageReplacementFromFamily(t *testing.T) {
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})

	// Measured: the replacement of an image deprecated with the debian-cloud
	// debian-12 family resolved to debian-12-bookworm-v20261215, 2026-12-21;
	// the response is trimmed to the fields under test.
	env.Mux.HandleFunc("/compute/v1/projects/debian-cloud/global/images/family/debian-12", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"222","name":"debian-12-bookworm-v20261215","family":"debian-12","status":"READY"}`))
	})
	// Synthetic: a replacement named by image URL; no target showed this.
	env.Mux.HandleFunc("/compute/v1/projects/my-project/global/images/my-image-v2", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"333","name":"my-image-v2","status":"READY"}`))
	})

	for name, tc := range map[string]struct {
		url  string
		want string
	}{
		"family url": {"https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/family/debian-12", "debian-12-bookworm-v20261215"},
		"image url":  {"https://www.googleapis.com/compute/v1/projects/my-project/global/images/my-image-v2", "my-image-v2"},
		"no url":     {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			img := &mqlGcpProjectComputeServiceImage{MqlRuntime: env.Runtime}
			img.cacheReplacementUrl = tc.url
			got, err := img.replacement()
			require.NoError(t, err)
			if tc.want == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.want, got.Name.Data)
		})
	}
}

// Synthetic: the URL forms the API uses for families, and an image URL.
func TestComputeImageFamilyRef(t *testing.T) {
	p, f := computeImageFamilyRef("https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/family/debian-12")
	assert.Equal(t, "debian-cloud", p)
	assert.Equal(t, "debian-12", f)
	p, f = computeImageFamilyRef("projects/debian-cloud/global/images/family/debian-12")
	assert.Equal(t, "debian-cloud", p)
	assert.Equal(t, "debian-12", f)
	p, _ = computeImageFamilyRef("https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm")
	assert.Empty(t, p)
}
