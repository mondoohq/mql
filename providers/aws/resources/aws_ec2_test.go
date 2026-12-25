// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

func TestShouldExcludeInstance(t *testing.T) {
	instance := ec2types.Instance{
		InstanceId: aws.String("iid"),
		Tags: []ec2types.Tag{
			{
				Key:   aws.String("key-1"),
				Value: aws.String("val-1"),
			},
			{
				Key:   aws.String("key-2"),
				Value: aws.String("val-2"),
			},
		},
	}

	t.Run("should exclude instance by id", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-3": "val3",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{
					"iid",
				},
			},
		}
		require.True(t, shouldExcludeInstance(instance, filters))
	})

	t.Run("should exclude instance by matching tag", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-2": "val2",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{
					"iid-2",
				},
			},
		}
		require.False(t, shouldExcludeInstance(instance, filters))
	})

	t.Run("should not exclude instance with only a matching tag key", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-2": "val3",
					"key-3": "val3",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{
					"iid-2",
				},
			},
		}
		require.False(t, shouldExcludeInstance(instance, filters))
	})

	t.Run("should not exclude instance when instance id and tags don't match", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-3": "val3",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{
					"iid-2",
				},
			},
		}
		require.False(t, shouldExcludeInstance(instance, filters))
	})

	t.Run("should exclude instances with matching values for the same tag", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-1": "val-1,val-2,val-3",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{},
			},
		}
		require.True(t, shouldExcludeInstance(instance, filters))
	})

	t.Run("should not exclude instances when no tag values match", func(t *testing.T) {
		filters := connection.DiscoveryFilters{
			General: connection.GeneralDiscoveryFilters{
				ExcludeTags: map[string]string{
					"key-1": "val-2,val-3",
					"key-2": "val-1,val-3",
					"key-3": "val-1,val-2",
				},
			},
			Ec2: connection.Ec2DiscoveryFilters{
				ExcludeInstanceIds: []string{},
			},
		}
		require.False(t, shouldExcludeInstance(instance, filters))
	})
}

func TestImdsSupport(t *testing.T) {
	t.Run("empty value returns none", func(t *testing.T) {
		assert.Equal(t, "none", imdsSupport(""))
	})

	t.Run("v2.0 value is preserved", func(t *testing.T) {
		assert.Equal(t, "v2.0", imdsSupport(ec2types.ImdsSupportValuesV20))
	})
}

func TestImageScanResultArgs(t *testing.T) {
	keys := []string{
		"inspectorScannedAt", "inspectorHighestSeverity",
		"inspectorCriticalFixAvailableSince", "inspectorHighFixAvailableSince",
		"inspectorMediumFixAvailableSince", "inspectorLowFixAvailableSince",
		"inspectorInformationalFixAvailableSince",
	}

	// Synthetic: an AMI Inspector never scanned carries no ScanResults.
	t.Run("not scanned is null, not zero", func(t *testing.T) {
		args := imageScanResultArgs(nil)
		require.Len(t, args, len(keys))
		for _, k := range keys {
			assert.Same(t, llx.NilData, args[k], k)
		}
	})

	// Synthetic: a scanned AMI without findings has a scan date and no label.
	t.Run("scanned without findings has a null severity", func(t *testing.T) {
		scanned := time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)
		args := imageScanResultArgs(&ec2types.ScanResults{FindingScanDate: &scanned})
		assert.Equal(t, &scanned, args["inspectorScannedAt"].Value)
		assert.Same(t, llx.NilData, args["inspectorHighestSeverity"])
		assert.Same(t, llx.NilData, args["inspectorCriticalFixAvailableSince"])
	})

	// Synthetic: each severity's date lands on its own field.
	t.Run("fix dates map to their severity", func(t *testing.T) {
		day := func(d int) *time.Time {
			v := time.Date(2026, 10, d, 0, 0, 0, 0, time.UTC)
			return &v
		}
		args := imageScanResultArgs(&ec2types.ScanResults{
			FindingScanDate:                day(29),
			HighestFindingSeverityLabel:    ec2types.SeverityLabelCritical,
			CriticalFixAvailableSince:      day(1),
			HighFixAvailableSince:          day(2),
			MediumFixAvailableSince:        day(3),
			LowFixAvailableSince:           day(4),
			InformationalFixAvailableSince: day(5),
		})
		assert.Equal(t, "critical", args["inspectorHighestSeverity"].Value)
		assert.Equal(t, day(1), args["inspectorCriticalFixAvailableSince"].Value)
		assert.Equal(t, day(2), args["inspectorHighFixAvailableSince"].Value)
		assert.Equal(t, day(3), args["inspectorMediumFixAvailableSince"].Value)
		assert.Equal(t, day(4), args["inspectorLowFixAvailableSince"].Value)
		assert.Equal(t, day(5), args["inspectorInformationalFixAvailableSince"].Value)
	})
}

func TestImageFindingsArgs(t *testing.T) {
	const imageKey = "us-east-1/ami-0123456789abcdef0"
	observed := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	updated := time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)

	// Synthetic: every field of a fully populated finding lands on its own key.
	t.Run("maps every field", func(t *testing.T) {
		args := imageFindingsArgs(imageKey, []ec2types.ImageFinding{{
			Title:           aws.String("CVE-2026-0001 - openssl"),
			SeverityLabel:   ec2types.SeverityLabelCritical,
			Score:           aws.Float64(9.8),
			FixAvailable:    aws.Bool(true),
			Paths:           []string{"/usr/lib64/libssl.so.3"},
			SnapshotId:      aws.String("snap-0aaaaaaaaaaaaaaaa"),
			FirstObservedAt: &observed,
			UpdatedAt:       &updated,
		}})
		require.Len(t, args, 1)
		a := args[0]
		assert.Equal(t, "CVE-2026-0001 - openssl", a["title"].Value)
		assert.Equal(t, "critical", a["severity"].Value)
		assert.Equal(t, 9.8, a["score"].Value)
		assert.Equal(t, true, a["fixAvailable"].Value)
		assert.Equal(t, []any{"/usr/lib64/libssl.so.3"}, a["paths"].Value)
		assert.Equal(t, "snap-0aaaaaaaaaaaaaaaa", a["snapshotId"].Value)
		assert.Equal(t, &observed, a["firstObservedAt"].Value)
		assert.Equal(t, &updated, a["updatedAt"].Value)
		assert.Equal(t,
			imageKey+"/inspectorFinding/snap-0aaaaaaaaaaaaaaaa|CVE-2026-0001 - openssl|/usr/lib64/libssl.so.3",
			a["__id"].Value)
	})

	// Synthetic: absent values stay null instead of a zero score, a false fix
	// flag or year-1 dates.
	t.Run("absent values are null, not zero", func(t *testing.T) {
		args := imageFindingsArgs(imageKey, []ec2types.ImageFinding{{Title: aws.String("t")}})
		require.Len(t, args, 1)
		a := args[0]
		for _, k := range []string{"severity", "score", "fixAvailable", "snapshotId", "firstObservedAt", "updatedAt"} {
			assert.Nil(t, a[k].Value, k)
		}
		assert.Equal(t, []any{}, a["paths"].Value)
	})

	// Synthetic: the same title in two snapshots, or on different paths, is two findings.
	t.Run("ids distinguish snapshot and paths", func(t *testing.T) {
		args := imageFindingsArgs(imageKey, []ec2types.ImageFinding{
			{Title: aws.String("CVE-2026-0002 - zlib"), SnapshotId: aws.String("snap-1"), Paths: []string{"/a"}},
			{Title: aws.String("CVE-2026-0002 - zlib"), SnapshotId: aws.String("snap-2"), Paths: []string{"/a"}},
			{Title: aws.String("CVE-2026-0002 - zlib"), SnapshotId: aws.String("snap-1"), Paths: []string{"/b"}},
		})
		ids := map[any]bool{}
		for _, a := range args {
			ids[a["__id"].Value] = true
		}
		assert.Len(t, ids, 3)
	})

	// Synthetic: path order from the API does not change the id.
	t.Run("id ignores path order", func(t *testing.T) {
		a := imageFindingId(imageKey, ec2types.ImageFinding{Title: aws.String("x"), Paths: []string{"/b", "/a"}})
		b := imageFindingId(imageKey, ec2types.ImageFinding{Title: aws.String("x"), Paths: []string{"/a", "/b"}})
		assert.Equal(t, a, b)
	})

	// Synthetic: two images reporting the same finding keep separate ids.
	t.Run("id carries the image", func(t *testing.T) {
		f := ec2types.ImageFinding{Title: aws.String("x"), SnapshotId: aws.String("snap-1")}
		assert.NotEqual(t,
			imageFindingId("us-east-1/ami-1", f),
			imageFindingId("us-west-2/ami-1", f))
	})

	// Synthetic: an exact repeat is kept as its own finding, not collapsed by the cache.
	t.Run("exact repeats get distinct ids", func(t *testing.T) {
		f := ec2types.ImageFinding{Title: aws.String("x"), SnapshotId: aws.String("snap-1")}
		args := imageFindingsArgs(imageKey, []ec2types.ImageFinding{f, f})
		require.Len(t, args, 2)
		assert.NotEqual(t, args[0]["__id"].Value, args[1]["__id"].Value)
	})
}

func TestIsSnapshotNotVisible(t *testing.T) {
	// Measured: aws ec2 describe-snapshots on an unknown id, us-east-1,
	// 2026-10-30, answers InvalidSnapshot.NotFound.
	assert.True(t, isSnapshotNotVisible(&smithy.GenericAPIError{Code: "InvalidSnapshot.NotFound"}))
	// Synthetic: a denial is not an absence.
	assert.False(t, isSnapshotNotVisible(&smithy.GenericAPIError{Code: "UnauthorizedOperation"}))
	// Synthetic: a transport error is not an absence.
	assert.False(t, isSnapshotNotVisible(errors.New("dial tcp: i/o timeout")))
}

func TestDescribeLaunchTemplatesInputTagFilters(t *testing.T) {
	in := describeLaunchTemplatesInput(connection.GeneralDiscoveryFilters{
		Tags: map[string]string{"env": "prod,staging"},
	})
	require.Len(t, in.Filters, 1)
	assert.Equal(t, "tag:env", aws.ToString(in.Filters[0].Name))
	assert.Equal(t, []string{"prod", "staging"}, in.Filters[0].Values)

	in = describeLaunchTemplatesInput(connection.GeneralDiscoveryFilters{})
	assert.Empty(t, in.Filters)
}

func TestNetworkAclRegionAndId(t *testing.T) {
	region, id, ok := networkAclRegionAndId("arn:aws:ec2:us-east-1:123456789012:network-acl/acl-0abc")
	require.True(t, ok)
	assert.Equal(t, "us-east-1", region)
	assert.Equal(t, "acl-0abc", id)

	_, _, ok = networkAclRegionAndId("arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc")
	assert.False(t, ok)
	_, _, ok = networkAclRegionAndId("acl-0abc")
	assert.False(t, ok)
}

func TestVolumeAttachedInstanceIds(t *testing.T) {
	assert.Empty(t, volumeAttachedInstanceIds(nil))
	// Synthetic: a Multi-Attach volume lists one attachment per instance; a
	// service-managed attachment carries no instance id and is skipped.
	got := volumeAttachedInstanceIds([]ec2types.VolumeAttachment{
		{InstanceId: aws.String("i-0aaa")},
		{InstanceId: aws.String("i-0bbb")},
		{InstanceId: aws.String("i-0aaa")},
		{InstanceId: nil, AssociatedResource: aws.String("arn:aws:ecs:us-east-1:123456789012:task/x")},
	})
	assert.Equal(t, []string{"i-0aaa", "i-0bbb"}, got)
}

// Synthetic: snapshot associated KMS keys; no target showed this.
func TestAssociatedKmsKeyArns(t *testing.T) {
	got := associatedKmsKeyArns([]ec2types.AssociatedKmsKey{
		{KmsKeyId: aws.String("arn:aws:kms:us-east-1:123456789012:key/aaaa")},
		{KmsKeyId: nil},
		{KmsKeyId: aws.String("")},
		{KmsKeyId: aws.String("arn:aws:kms:us-east-1:123456789012:key/bbbb")},
	})
	assert.Equal(t, []string{
		"arn:aws:kms:us-east-1:123456789012:key/aaaa",
		"arn:aws:kms:us-east-1:123456789012:key/bbbb",
	}, got)
	assert.Empty(t, associatedKmsKeyArns(nil))
}

// Synthetic: VPN tunnel additional key exchange rounds; no target showed this.
func TestNewMqlVpnAdditionalKeyExchanges(t *testing.T) {
	rounds, err := newMqlVpnAdditionalKeyExchanges(testRuntime(), "vpn-1/tunnelOption/0/1.2.3.4/phase1", []ec2types.VpnAdditionalKeyExchange{
		{
			AdditionalKeyExchangeRound: aws.Int32(1),
			KeyExchangeMethods:         []ec2types.AdditionalKeyExchangeMethodsListValue{{Value: aws.Int32(36)}, {Value: aws.Int32(37)}},
			Requirement:                ec2types.AdditionalKeyExchangeRequirementRequired,
		},
		{
			AdditionalKeyExchangeRound: aws.Int32(2),
			KeyExchangeMethods:         []ec2types.AdditionalKeyExchangeMethodsListValue{{Value: aws.Int32(37)}},
			Requirement:                ec2types.AdditionalKeyExchangeRequirementOptional,
		},
	})
	require.NoError(t, err)
	require.Len(t, rounds, 2)
	r1 := rounds[0].(*mqlAwsEc2VpnconnectionTunnelOptionAdditionalKeyExchange)
	r2 := rounds[1].(*mqlAwsEc2VpnconnectionTunnelOptionAdditionalKeyExchange)
	assert.NotEqual(t, r1.__id, r2.__id)
	assert.Equal(t, int64(1), r1.Round.Data)
	assert.Equal(t, []any{int64(36), int64(37)}, r1.KeyExchangeMethods.Data)
	assert.Equal(t, "required", r1.Requirement.Data)
	assert.Equal(t, int64(2), r2.Round.Data)
	assert.Equal(t, "optional", r2.Requirement.Data)

	// The same round numbers in the other phase must not collide with phase 1.
	phase2, err := newMqlVpnAdditionalKeyExchanges(testRuntime(), "vpn-1/tunnelOption/0/1.2.3.4/phase2", []ec2types.VpnAdditionalKeyExchange{
		{AdditionalKeyExchangeRound: aws.Int32(1), Requirement: ec2types.AdditionalKeyExchangeRequirementOptional},
	})
	require.NoError(t, err)
	assert.NotEqual(t, r1.__id, phase2[0].(*mqlAwsEc2VpnconnectionTunnelOptionAdditionalKeyExchange).__id)
}

func TestEc2InternetReachable(t *testing.T) {
	naclAllowAllIpv4 := naclIngressRule{ruleNumber: 100, allow: true, public: true, protocol: "-1", cidr: "0.0.0.0/0", allPorts: true}
	naclAllowAllIpv6 := naclIngressRule{ruleNumber: 101, allow: true, public: true, protocol: "-1", cidr: "::/0", allPorts: true}
	naclTcp := func(n int, allow bool, cidr string, from, to int64) naclIngressRule {
		return naclIngressRule{ruleNumber: n, allow: allow, public: true, protocol: "6", cidr: cidr, fromPort: from, toPort: to}
	}
	tcp := func(source string, from, to int64) ingressRule {
		return ingressRule{protocol: "tcp", fromPort: from, toPort: to, source: source}
	}
	// open is a public interface in a public subnet whose network ACL is read.
	open := func(naclRules []naclIngressRule, rules ...ingressRule) ingressCandidate {
		return ingressCandidate{
			interfaceId: "eni-1",
			publicIpv4:  true,
			routesIpv4:  triTrue,
			routesIpv6:  triTrue,
			naclRead:    true,
			naclRules:   naclRules,
			rules:       rules,
		}
	}

	tests := []struct {
		name          string
		candidates    []ingressCandidate
		want          tribool
		wantReachable int
	}{
		{
			// Synthetic: the baseline, open on 443 from the internet.
			name:          "public address, public subnet, tcp/443 open, network ACL allows",
			candidates:    []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443))},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: the security group opens 22, the network ACL only 443.
			// ANDing the two halves without comparing ports reads this as reachable.
			name:       "security group tcp/22 and network ACL tcp/443",
			candidates: []ingressCandidate{open([]naclIngressRule{naclTcp(100, true, "0.0.0.0/0", 443, 443)}, tcp("0.0.0.0/0", 22, 22))},
			want:       triFalse,
		},
		{
			// Synthetic: the security group range 8000-9000 overlaps an ACL allow of
			// 8443 only, so part of the range gets through.
			name:          "overlapping port ranges are partial and reachable",
			candidates:    []ingressCandidate{open([]naclIngressRule{naclTcp(100, true, "0.0.0.0/0", 8443, 8443)}, tcp("0.0.0.0/0", 8000, 9000))},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: an all-traffic security group rule against a network ACL
			// that allows only tcp/443 is reachable on 443.
			name: "all traffic security group rule, network ACL tcp/443",
			candidates: []ingressCandidate{open([]naclIngressRule{naclTcp(100, true, "0.0.0.0/0", 443, 443)},
				ingressRule{protocol: "-1", fromPort: -1, toPort: -1, source: "0.0.0.0/0"})},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: an all-traffic rule against an all-traffic ACL allow.
			name: "all traffic security group rule, network ACL allows all",
			candidates: []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv4},
				ingressRule{protocol: "-1", fromPort: -1, toPort: -1, source: "0.0.0.0/0"})},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: the deny numbered 90 is evaluated before the allow numbered
			// 100, whatever order the API lists them in.
			name: "lower-numbered deny wins over a later allow",
			candidates: []ingressCandidate{open([]naclIngressRule{
				naclTcp(90, false, "0.0.0.0/0", 22, 22),
				naclAllowAllIpv4,
			}, tcp("0.0.0.0/0", 22, 22))},
			want: triFalse,
		},
		{
			// Synthetic: a deny on another port does not shadow the allow.
			name: "deny on another port does not block",
			candidates: []ingressCandidate{open([]naclIngressRule{
				naclTcp(90, false, "0.0.0.0/0", 3389, 3389),
				naclAllowAllIpv4,
			}, tcp("0.0.0.0/0", 22, 22))},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: the subnet has no default route to an internet gateway.
			name: "subnet not public",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443))
				c.routesIpv4 = triFalse
				return c
			}()},
			want: triFalse,
		},
		{
			// Synthetic: no public address outranks an unread network ACL.
			name: "no public address with network ACL not read",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open(nil, tcp("0.0.0.0/0", 443, 443))
				c.publicIpv4 = false
				c.naclRead = false
				return c
			}()},
			want: triFalse,
		},
		{
			// Synthetic: an unread network ACL decides nothing.
			name: "network ACL not read",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open(nil, tcp("0.0.0.0/0", 443, 443))
				c.naclRead = false
				return c
			}()},
			want: triUnknown,
		},
		{
			// Synthetic: the subnet's route table did not resolve.
			name: "route table missing",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443))
				c.routesIpv4 = triUnknown
				return c
			}()},
			want: triUnknown,
		},
		{
			// Synthetic: a read deny settles it even when the route table is missing.
			name: "route table missing and network ACL denies",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{naclTcp(100, true, "0.0.0.0/0", 443, 443)}, tcp("0.0.0.0/0", 22, 22))
				c.routesIpv4 = triUnknown
				return c
			}()},
			want: triFalse,
		},
		{
			// Synthetic: a range as wide as the internet from a managed prefix list
			// entry. A lone /8 used to be paired here; internetSources no longer
			// selects one, which TestInternetSources covers.
			name:          "prefix list entry range, network ACL allows",
			candidates:    []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv4}, tcp("2.0.0.0/7", 443, 443))},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: one rule whose two halves together admit the internet;
			// each half is paired with the network ACL.
			name: "split halves, network ACL allows",
			candidates: []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv4},
				tcp("0.0.0.0/1", 443, 443), tcp("128.0.0.0/1", 443, 443))},
			want:          triTrue,
			wantReachable: 2,
		},
		{
			// Synthetic: a security group rule that only references another group
			// contributes no source.
			name:       "no rule with a public source",
			candidates: []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv4})},
			want:       triFalse,
		},
		{
			// Synthetic: no interface at all.
			name: "no candidates",
			want: triFalse,
		},
		{
			// Synthetic: ::/0 on an interface with an IPv6 address and no public IPv4.
			name: "ipv6 source on an interface with an ipv6 address",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{naclAllowAllIpv6}, tcp("::/0", 443, 443))
				c.publicIpv4 = false
				c.hasIpv6 = true
				return c
			}()},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: ::/0 on an interface without an IPv6 address.
			name:       "ipv6 source on an interface without an ipv6 address",
			candidates: []ingressCandidate{open([]naclIngressRule{naclAllowAllIpv6}, tcp("::/0", 443, 443))},
			want:       triFalse,
		},
		{
			// Synthetic: an IPv4 deny-all does not shadow an IPv6 allow.
			name: "ipv4 deny does not block ipv6",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{
					{ruleNumber: 50, allow: false, public: true, protocol: "-1", cidr: "0.0.0.0/0", allPorts: true},
					naclAllowAllIpv6,
				}, tcp("::/0", 443, 443), tcp("0.0.0.0/0", 443, 443))
				c.hasIpv6 = true
				return c
			}()},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: the subnet routes IPv4 to the internet gateway but not IPv6.
			name: "ipv6 source in a subnet without an ipv6 default route",
			candidates: []ingressCandidate{func() ingressCandidate {
				c := open([]naclIngressRule{naclAllowAllIpv6}, tcp("::/0", 443, 443))
				c.hasIpv6 = true
				c.routesIpv6 = triFalse
				return c
			}()},
			want: triFalse,
		},
		{
			// Synthetic: one interface closed, the second open; any reachable
			// interface makes the instance reachable.
			name: "second interface reachable",
			candidates: []ingressCandidate{
				func() ingressCandidate {
					c := open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443))
					c.publicIpv4 = false
					return c
				}(),
				open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443)),
			},
			want:          triTrue,
			wantReachable: 1,
		},
		{
			// Synthetic: a read true on one interface outranks an unknown on another.
			name: "true on one interface outranks unknown on another",
			candidates: []ingressCandidate{
				func() ingressCandidate {
					c := open(nil, tcp("0.0.0.0/0", 443, 443))
					c.naclRead = false
					return c
				}(),
				open([]naclIngressRule{naclAllowAllIpv4}, tcp("0.0.0.0/0", 443, 443)),
			},
			want:          triTrue,
			wantReachable: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, pairings := ec2InternetReachable(test.candidates)
			assert.Equal(t, test.want, got)
			reachable := 0
			for _, p := range pairings {
				if p.reachable == triTrue {
					reachable++
					assert.Contains(t, []string{naclVerdictAllow, naclVerdictPartial}, p.verdict)
				}
			}
			assert.Equal(t, test.wantReachable, reachable)
		})
	}
}

func TestEc2InternetReachableDecidingEntry(t *testing.T) {
	// Synthetic: the deciding network ACL entry is the first match by rule
	// number, here the tcp/443 allow numbered 100, not the allow-all at 200.
	c := ingressCandidate{
		publicIpv4: true,
		routesIpv4: triTrue,
		naclRead:   true,
		naclRules: []naclIngressRule{
			{ruleNumber: 100, allow: true, public: true, protocol: "6", cidr: "0.0.0.0/0", fromPort: 443, toPort: 443},
			{ruleNumber: 200, allow: true, public: true, protocol: "-1", cidr: "0.0.0.0/0", allPorts: true},
		},
		rules: []ingressRule{{protocol: "tcp", fromPort: 443, toPort: 443, source: "0.0.0.0/0"}},
	}
	got, pairings := ec2InternetReachable([]ingressCandidate{c})
	assert.Equal(t, triTrue, got)
	require.Len(t, pairings, 1)
	assert.Equal(t, 0, pairings[0].naclIndex)
	assert.Equal(t, naclVerdictAllow, pairings[0].verdict)
}

func TestInstanceInterfaces(t *testing.T) {
	t.Run("public address on the second interface", func(t *testing.T) {
		// Synthetic: a primary private interface and a secondary interface with
		// an Elastic IP in another subnet.
		inst := ec2types.Instance{
			SubnetId:        aws.String("subnet-a"),
			PublicIpAddress: aws.String("198.51.100.10"),
			NetworkInterfaces: []ec2types.InstanceNetworkInterface{
				{
					NetworkInterfaceId: aws.String("eni-1"),
					SubnetId:           aws.String("subnet-a"),
					Groups:             []ec2types.GroupIdentifier{{GroupId: aws.String("sg-1")}},
				},
				{
					NetworkInterfaceId: aws.String("eni-2"),
					SubnetId:           aws.String("subnet-b"),
					Groups:             []ec2types.GroupIdentifier{{GroupId: aws.String("sg-2")}, {GroupId: aws.String("sg-3")}},
					Association:        &ec2types.InstanceNetworkInterfaceAssociation{PublicIp: aws.String("198.51.100.10")},
					Ipv6Addresses:      []ec2types.InstanceIpv6Address{{Ipv6Address: aws.String("2001:db8::1")}},
				},
			},
		}
		got := instanceInterfaces(inst)
		assert.Equal(t, []instanceInterface{
			{id: "eni-1", subnetId: "subnet-a", securityGroupIds: []string{"sg-1"}},
			{id: "eni-2", subnetId: "subnet-b", securityGroupIds: []string{"sg-2", "sg-3"}, publicIpv4: true, hasIpv6: true},
		}, got)
	})

	t.Run("no interface list falls back to the instance fields", func(t *testing.T) {
		// Synthetic: a record that lists no network interfaces.
		inst := ec2types.Instance{
			SubnetId:        aws.String("subnet-a"),
			PublicIpAddress: aws.String("198.51.100.10"),
			SecurityGroups:  []ec2types.GroupIdentifier{{GroupId: aws.String("sg-1")}},
		}
		assert.Equal(t, []instanceInterface{
			{id: instanceFallbackInterfaceId, subnetId: "subnet-a", securityGroupIds: []string{"sg-1"}, publicIpv4: true},
		}, instanceInterfaces(inst))
	})

	t.Run("nil pointers are skipped", func(t *testing.T) {
		// Synthetic: nil pointers in every SDK slice the builder reads.
		inst := ec2types.Instance{
			NetworkInterfaces: []ec2types.InstanceNetworkInterface{{
				NetworkInterfaceId: aws.String("eni-1"),
				Groups:             []ec2types.GroupIdentifier{{GroupId: nil}, {GroupId: aws.String("sg-1")}},
				Association:        &ec2types.InstanceNetworkInterfaceAssociation{PublicIp: nil},
				Ipv6Addresses:      []ec2types.InstanceIpv6Address{{Ipv6Address: nil}},
			}},
		}
		assert.Equal(t, []instanceInterface{
			{id: "eni-1", securityGroupIds: []string{"sg-1"}},
		}, instanceInterfaces(inst))
	})
}

// TestNetworkAclEntryOpenToInternet checks that the deprecated isPublic answers
// the same as openToInternet.
func TestNetworkAclEntryOpenToInternet(t *testing.T) {
	// Synthetic: CIDR arithmetic on fixed ranges; no target showed these.
	cases := []struct {
		ipv4, ipv6 string
		want       bool
	}{
		{"0.0.0.0/0", "", true},
		{"", "::/0", true},
		{"10.0.0.0/8", "", false},
	}
	for _, c := range cases {
		e := &mqlAwsEc2NetworkaclEntry{CidrBlock: setString(c.ipv4), Ipv6CidrBlock: setString(c.ipv6)}
		got, err := e.openToInternet()
		require.NoError(t, err)
		assert.Equal(t, c.want, got, "%s %s", c.ipv4, c.ipv6)
		old, err := e.isPublic()
		require.NoError(t, err)
		assert.Equal(t, got, old, "isPublic must match openToInternet")
	}
}

// TestNetworkInterfaceIpv6 reads the IPv6 fields through every path that builds
// a network interface: the interfaces of a security group, the interfaces of an
// instance, and the lookup by id with and without a region.
func TestNetworkInterfaceIpv6(t *testing.T) {
	// Synthetic: interfaces with two addresses and a nil entry, with internet
	// gateway traffic dropped, and with IPv4 only; no target showed these.
	enis := []ec2types.NetworkInterface{
		{
			NetworkInterfaceId: aws.String("eni-1"),
			Ipv6Addresses: []ec2types.NetworkInterfaceIpv6Address{
				{Ipv6Address: aws.String("2001:db8::1"), IsPrimaryIpv6: aws.Bool(true)},
				{Ipv6Address: nil},
				{Ipv6Address: aws.String("2001:db8::2")},
			},
			DenyAllIgwTraffic: aws.Bool(false),
		},
		{
			NetworkInterfaceId: aws.String("eni-2"),
			Ipv6Addresses:      []ec2types.NetworkInterfaceIpv6Address{{Ipv6Address: aws.String("2001:db8::3")}},
			DenyAllIgwTraffic:  aws.Bool(true),
		},
		{
			NetworkInterfaceId: aws.String("eni-3"),
			PrivateIpAddress:   aws.String("10.0.0.3"),
		},
	}
	newRuntime := func(t *testing.T) *plugin.Runtime {
		rt := testRuntime()
		conn := stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*ec2.DescribeNetworkInterfacesInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			if len(in.NetworkInterfaceIds) == 0 {
				return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: enis}, nil
			}
			for _, eni := range enis {
				if *eni.NetworkInterfaceId == in.NetworkInterfaceIds[0] {
					return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: []ec2types.NetworkInterface{eni}}, nil
				}
			}
			return &ec2.DescribeNetworkInterfacesOutput{}, nil
		})
		conn.Filters = connection.DiscoveryFilters{General: connection.GeneralDiscoveryFilters{Regions: []string{"us-east-1"}}}
		rt.Connection = conn
		return rt
	}
	byId := func(args map[string]*llx.RawData) func(*plugin.Runtime) ([]any, error) {
		return func(rt *plugin.Runtime) ([]any, error) {
			res := []any{}
			for _, eni := range enis {
				lookup := map[string]*llx.RawData{"id": llx.StringDataPtr(eni.NetworkInterfaceId)}
				maps.Copy(lookup, args)
				r, err := NewResource(rt, ResourceAwsEc2Networkinterface, lookup)
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
			return res, nil
		}
	}

	for name, list := range map[string]func(*plugin.Runtime) ([]any, error){
		"security group": func(rt *plugin.Runtime) ([]any, error) {
			return networkInterfacesByFilter(rt, "us-east-1", "group-id", "sg-1")
		},
		"instance": func(rt *plugin.Runtime) ([]any, error) {
			return (&mqlAwsEc2Instance{MqlRuntime: rt, Region: setString("us-east-1"), InstanceId: setString("i-1")}).networkInterfaces()
		},
		"id and region": byId(map[string]*llx.RawData{"region": llx.StringData("us-east-1")}),
		"id only":       byId(nil),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := list(newRuntime(t))
			require.NoError(t, err)
			require.Len(t, got, 3)
			dual, denied, ipv4 := got[0].(*mqlAwsEc2Networkinterface), got[1].(*mqlAwsEc2Networkinterface), got[2].(*mqlAwsEc2Networkinterface)

			assert.Equal(t, plugin.TValue[[]any]{Data: []any{"2001:db8::1", "2001:db8::2"}, State: plugin.StateIsSet}, dual.Ipv6Addresses)
			assert.Equal(t, plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}, dual.InternetGatewayTrafficDenied)

			assert.Equal(t, []any{"2001:db8::3"}, denied.Ipv6Addresses.Data)
			assert.True(t, denied.InternetGatewayTrafficDenied.Data)

			assert.Equal(t, plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}, ipv4.Ipv6Addresses, "no address is an empty list")
			assert.True(t, ipv4.InternetGatewayTrafficDenied.IsNull(), "an unreported setting is null")
		})
	}
}

func TestVolumeTrimOnAttach(t *testing.T) {
	// Synthetic: both enum values and an unreported setting; no target showed these.
	assert.Equal(t, true, volumeTrimOnAttach(ec2types.TrimOnAttachEnabled).Value)
	assert.Equal(t, false, volumeTrimOnAttach(ec2types.TrimOnAttachDisabled).Value)
	assert.Nil(t, volumeTrimOnAttach("").Value)
}

func TestVolumePerformanceIsNullWhenAwsSendsNone(t *testing.T) {
	// Synthetic: an st1 volume carries neither value, a gp3 volume both.
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		if _, ok := params.(*ec2.DescribeVolumesInput); ok {
			return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{
				{VolumeId: aws.String("vol-1"), VolumeType: ec2types.VolumeTypeSt1},
				{VolumeId: aws.String("vol-2"), VolumeType: ec2types.VolumeTypeGp3, Iops: aws.Int32(3000), Throughput: aws.Int32(125)},
			}}, nil
		}
		return nil, fmt.Errorf("unexpected operation %T", params)
	})
	conn.Filters = connection.DiscoveryFilters{General: connection.GeneralDiscoveryFilters{Regions: []string{"us-east-1"}}}
	rt.Connection = conn
	volumes, err := (&mqlAwsEc2{MqlRuntime: rt}).volumes()
	require.NoError(t, err)
	require.Len(t, volumes, 2)
	st1, gp3 := volumes[0].(*mqlAwsEc2Volume), volumes[1].(*mqlAwsEc2Volume)
	assert.True(t, st1.Iops.IsNull())
	assert.True(t, st1.Throughput.IsNull())
	assert.Equal(t, plugin.TValue[int64]{Data: 3000, State: plugin.StateIsSet}, gp3.Iops)
	assert.Equal(t, plugin.TValue[int64]{Data: 125, State: plugin.StateIsSet}, gp3.Throughput)
}

func TestVolumeMultiAzConfiguration(t *testing.T) {
	// Synthetic: a volume that is not a Multi-AZ volume; no target showed this.
	assert.Nil(t, volumeMultiAzConfigurationType(nil))
	assert.Nil(t, volumeMultiAzStandbyZones(nil).Value)

	// Synthetic: a multi-az-1 volume with one standby zone and an entry without a name.
	cfg := &ec2types.MultiAvailabilityZoneVolumeConfiguration{
		ConfigurationType: ec2types.MultiAzConfigurationTypeMultiAz1,
		StandbyAvailabilityZones: []ec2types.StandbyVolumeAvailabilityZone{
			{AvailabilityZone: aws.String("us-east-1b"), AvailabilityZoneId: aws.String("use1-az2")},
			{AvailabilityZoneId: aws.String("use1-az3")},
		},
	}
	assert.Equal(t, "multi-az-1", *volumeMultiAzConfigurationType(cfg))
	assert.Equal(t, []any{"us-east-1b"}, volumeMultiAzStandbyZones(cfg).Value)
}

func TestImageOwnerOrganizationPaths(t *testing.T) {
	// Synthetic: an image stamped with two paths, one empty entry and one nil path; no target showed this.
	got := imageOwnerOrganizationPaths([]ec2types.OwnerOrganizationPath{
		{Path: aws.String("o-123/r-ab12/ou-ab12-def/")},
		{Path: nil},
		{Path: aws.String("")},
		{Path: aws.String("o-123/r-ab12/ou-ab12-def/ou-ab12-ghi/")},
	})
	assert.Equal(t, []any{"o-123/r-ab12/ou-ab12-def/", "o-123/r-ab12/ou-ab12-def/ou-ab12-ghi/"}, got)

	// Synthetic: an image published without path stamping; no target showed this.
	empty := imageOwnerOrganizationPaths(nil)
	assert.NotNil(t, empty)
	assert.Empty(t, empty)
}

func TestVolumePlacementPartitionNumber(t *testing.T) {
	// Synthetic: no placement, placement without a partition, and partition 3; no target showed this.
	assert.Nil(t, volumePlacementPartitionNumber(nil).Value)
	assert.Nil(t, volumePlacementPartitionNumber(&ec2types.VolumePlacementResponse{GroupId: aws.String("pg-0123")}).Value)
	assert.Equal(t, int64(3), volumePlacementPartitionNumber(&ec2types.VolumePlacementResponse{PartitionNumber: aws.Int32(3)}).Value)
}

// Synthetic: a refused DescribeSnapshotAttribute leaves who the snapshot is
// shared with unknown.
func TestSnapshotSharingRefused(t *testing.T) {
	snapshot := func(rt *plugin.Runtime) *mqlAwsEc2Snapshot {
		return &mqlAwsEc2Snapshot{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("snap-1")}
	}
	t.Run("sharedExternally", func(t *testing.T) {
		testRefusedRead(t, "ec2:DescribeSnapshotAttribute", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
			return snapshot(rt).GetSharedExternally()
		})
	})
	t.Run("sharedWithAccounts", func(t *testing.T) {
		testRefusedRead(t, "ec2:DescribeSnapshotAttribute", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return snapshot(rt).GetSharedWithAccounts()
		})
	})
}

// Synthetic: permissions that were read answer both fields with a value.
func TestSnapshotSharingRead(t *testing.T) {
	for name, tc := range map[string]struct {
		perms    []ec2types.CreateVolumePermission
		accounts []any
		external bool
	}{
		"private": {accounts: []any{}},
		"shared":  {perms: []ec2types.CreateVolumePermission{{UserId: aws.String("210987654321")}}, accounts: []any{"210987654321"}, external: true},
		"public":  {perms: []ec2types.CreateVolumePermission{{Group: ec2types.PermissionGroupAll}}, accounts: []any{}, external: true},
	} {
		t.Run(name, func(t *testing.T) {
			rt := testRuntime()
			rt.Connection = stubAwsConn(t, func(params any) (any, error) {
				if _, ok := params.(*ec2.DescribeSnapshotAttributeInput); !ok {
					return nil, fmt.Errorf("unexpected operation %T", params)
				}
				return &ec2.DescribeSnapshotAttributeOutput{CreateVolumePermissions: tc.perms}, nil
			})
			s := &mqlAwsEc2Snapshot{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("snap-1")}
			accounts := s.GetSharedWithAccounts()
			require.NoError(t, accounts.Error)
			assert.False(t, accounts.IsNull())
			assert.Equal(t, tc.accounts, accounts.Data)
			external := s.GetSharedExternally()
			require.NoError(t, external.Error)
			assert.False(t, external.IsNull())
			assert.Equal(t, tc.external, external.Data)
		})
	}
}

func TestVolumeSnapshots(t *testing.T) {
	volume := func(rt *plugin.Runtime) *mqlAwsEc2Volume {
		return &mqlAwsEc2Volume{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("vol-1")}
	}

	// Synthetic: two pages of snapshots; no target showed this.
	t.Run("own snapshots of the volume", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*ec2.DescribeSnapshotsInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			assert.Equal(t, []string{"self"}, in.OwnerIds)
			assert.Equal(t, []ec2types.Filter{{Name: aws.String("volume-id"), Values: []string{"vol-1"}}}, in.Filters)
			if in.NextToken == nil {
				return &ec2.DescribeSnapshotsOutput{NextToken: aws.String("next"), Snapshots: []ec2types.Snapshot{{SnapshotId: aws.String("snap-1"), VolumeId: aws.String("vol-1")}}}, nil
			}
			return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{{SnapshotId: aws.String("snap-2"), VolumeId: aws.String("vol-1")}}}, nil
		})
		got := volume(rt).GetSnapshots()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 2)
		assert.Equal(t, "snap-1", got.Data[0].(*mqlAwsEc2Snapshot).Id.Data)
		assert.Equal(t, "snap-2", got.Data[1].(*mqlAwsEc2Snapshot).Id.Data)
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "ec2:DescribeSnapshots", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return volume(rt).GetSnapshots()
		})
	})
}
