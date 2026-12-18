// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package bind9

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSSECAlgorithm(t *testing.T) {
	tests := map[string]int{
		// Synthetic: the spellings lib/dns/rcode.c accepts; named-checkconf
		// 9.20.30 accepted ecdsa256 as algorithm 13.
		"13":                 13,
		"ecdsap256sha256":    13,
		"ECDSAP256SHA256":    13,
		"ecdsa256":           13,
		"ecdsa384":           14,
		"rsasha256":          8,
		"rsasha1":            5,
		"nsec3rsasha1":       7,
		"RSASHA1-NSEC3-SHA1": 7,
		"ed25519":            15,
		"ed448":              16,
		"":                   0,
		"mldsa44":            0,
		"256":                0,
		"-1":                 0,
	}
	for in, want := range tests {
		assert.Equal(t, want, DNSSECAlgorithm(in), in)
	}
}

func TestParsePolicyKey(t *testing.T) {
	// Measured: named-checkconf accepted these lines on BIND 9.18.39 (Ubuntu
	// 24.04) and 9.20.30 (Debian 13), 2026-12-09. Only 9.20 parses the
	// key-store and tag-range line.
	stmts, err := Parse(`keys {
		ksk key-directory lifetime unlimited algorithm rsasha256 4096;
		zsk lifetime P90D algorithm 8 2048;
		csk lifetime unlimited algorithm ed25519;
		ksk key-store "hsm" lifetime P1Y algorithm ecdsa256 tag-range 0 32767;
	};`)
	require.NoError(t, err)
	keys := PolicyKeys(stmts)
	require.Len(t, keys, 4)

	assert.Equal(t, PolicyKey{Role: "ksk", Lifetime: "unlimited", AlgorithmName: "rsasha256", Algorithm: 8, Length: 4096}, keys[0])
	assert.Equal(t, PolicyKey{Role: "zsk", Lifetime: "P90D", AlgorithmName: "8", Algorithm: 8, Length: 2048}, keys[1])
	assert.Equal(t, PolicyKey{Role: "csk", Lifetime: "unlimited", AlgorithmName: "ed25519", Algorithm: 15}, keys[2])
	// The tag-range bounds are not a key length.
	assert.Equal(t, PolicyKey{Role: "ksk", Lifetime: "P1Y", AlgorithmName: "ecdsa256", Algorithm: 13, KeyStore: "hsm"}, keys[3])
}

func TestPolicyKeysAbsentAndEmpty(t *testing.T) {
	// Synthetic: a policy with no keys statement, and the insecure shape.
	stmts, err := Parse(`signatures-validity 14d;`)
	require.NoError(t, err)
	assert.Nil(t, PolicyKeys(stmts))

	stmts, err = Parse(`keys { };`)
	require.NoError(t, err)
	keys := PolicyKeys(stmts)
	assert.NotNil(t, keys)
	assert.Empty(t, keys)
}

func TestBuiltinPolicyKeys(t *testing.T) {
	// Measured: `named -C` on BIND 9.18.39 and 9.20.30 prints the default
	// policy as one csk, lifetime unlimited, algorithm 13, and the insecure
	// policy with an empty keys block.
	assert.Equal(t, []PolicyKey{{Role: "csk", Lifetime: "unlimited", AlgorithmName: "13", Algorithm: 13}}, BuiltinPolicyKeys("default"))
	insecure := BuiltinPolicyKeys("insecure")
	assert.NotNil(t, insecure)
	assert.Empty(t, insecure)
	assert.Nil(t, BuiltinPolicyKeys("none"))
	assert.Nil(t, BuiltinPolicyKeys("standard"))

	assert.True(t, IsBuiltinPolicy("default"))
	assert.True(t, IsBuiltinPolicy("insecure"))
	assert.False(t, IsBuiltinPolicy("none"))
	assert.False(t, IsBuiltinPolicy("standard"))
}

func TestEffectivePolicy(t *testing.T) {
	// Measured: named-checkconf 9.18.39 and 9.20.30 accepted this layout,
	// where options, a view, and a zone each set the policy.
	stmts, err := Parse(`
dnssec-policy "x" { keys { csk lifetime unlimited algorithm 13; }; };
options { dnssec-policy "x"; };
view "a" { zone "a.test" { type primary; file "/tmp/a"; inline-signing yes; }; };
view "b" { dnssec-policy "insecure"; zone "a.test" { type primary; file "/tmp/b"; inline-signing yes; }; };
view "c" { zone "a.test" { type primary; file "/tmp/c"; dnssec-policy none; }; };
`)
	require.NoError(t, err)
	options := First(stmts, "options").Block
	views := Find(stmts, "view")
	require.Len(t, views, 3)
	zoneOf := func(v Statement) []Statement { return First(v.Block, "zone").Block }

	assert.Equal(t, "x", EffectivePolicy(zoneOf(views[0]), views[0].Block, options), "inherited from options")
	assert.Equal(t, "insecure", EffectivePolicy(zoneOf(views[1]), views[1].Block, options), "view overrides options")
	assert.Equal(t, "none", EffectivePolicy(zoneOf(views[2]), views[2].Block, options), "zone overrides options")

	// Synthetic: nothing sets a policy.
	assert.Equal(t, "", EffectivePolicy(nil, nil, nil))
}
