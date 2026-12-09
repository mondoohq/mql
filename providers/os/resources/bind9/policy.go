// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package bind9

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/utils/dnssec"
)

// PolicyKey is one line of the keys block of a dnssec-policy statement:
//
//	ksk key-directory lifetime unlimited algorithm rsasha256 4096;
//	zsk key-store "hsm" lifetime P90D algorithm 13 tag-range 0 32767;
//
// It describes the keys named generates for a zone that uses the policy,
// which is why it, and not the key files already on disk, says which
// algorithm the next rollover moves a zone to.
type PolicyKey struct {
	// Role is "ksk", "zsk" or "csk".
	Role string
	// Lifetime is the lifetime as written: "unlimited", an ISO 8601 duration
	// such as "P90D", or a TTL-style value such as "30d".
	Lifetime string
	// AlgorithmName is the algorithm as written, a mnemonic or a number.
	AlgorithmName string
	// Algorithm is the DNSSEC algorithm number, 0 when AlgorithmName is not
	// one this parser knows.
	Algorithm int
	// Length is the key size in bits, 0 when the line leaves it to the
	// algorithm's default.
	Length int
	// KeyStore is the key-store the key is kept in (BIND 9.20 and later),
	// empty when the line uses key-directory or says nothing.
	KeyStore string
}

// bindAlgorithmAliases are the spellings named accepts besides the IANA
// mnemonics of utils/dnssec (lib/dns/rcode.c in BIND 9.18 and 9.20).
var bindAlgorithmAliases = map[string]int{
	"ECDSA256":     13,
	"ECDSA384":     14,
	"NSEC3RSASHA1": 7,
	"NSEC3DSA":     6,
}

// DNSSECAlgorithm returns the algorithm number of a dnssec-policy algorithm
// value, which named accepts as a number or a case-insensitive mnemonic. 0
// means the value is neither.
func DNSSECAlgorithm(v string) int {
	v = strings.TrimSpace(v)
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n > 255 {
			return 0
		}
		return n
	}
	upper := strings.ToUpper(v)
	if n, ok := bindAlgorithmAliases[upper]; ok {
		return n
	}
	for n := 1; n <= 255; n++ {
		if name := dnssec.AlgorithmName(n); name != "" && name == upper {
			return n
		}
	}
	return 0
}

// ParsePolicyKey reads one statement of a keys block. The role is the
// statement name and the rest are keyword/value pairs in any order, followed
// by an optional bare key length.
func ParsePolicyKey(s Statement) PolicyKey {
	k := PolicyKey{Role: strings.ToLower(s.Name)}
	for i := 0; i < len(s.Args); i++ {
		switch strings.ToLower(s.Args[i]) {
		case "key-directory":
			// The default location; takes no value.
		case "lifetime":
			if i+1 < len(s.Args) {
				k.Lifetime = s.Args[i+1]
				i++
			}
		case "algorithm":
			if i+1 < len(s.Args) {
				k.AlgorithmName = s.Args[i+1]
				k.Algorithm = DNSSECAlgorithm(s.Args[i+1])
				i++
			}
		case "key-store":
			if i+1 < len(s.Args) {
				k.KeyStore = s.Args[i+1]
				i++
			}
		case "tag-range":
			i += 2
		default:
			if n, err := strconv.Atoi(s.Args[i]); err == nil && n > 0 {
				k.Length = n
			}
		}
	}
	return k
}

// PolicyKeys returns the keys of a dnssec-policy block, in the order written.
// A policy without a keys statement returns nil; `keys { };` returns an empty,
// non-nil list.
func PolicyKeys(policy []Statement) []PolicyKey {
	keys := First(policy, "keys")
	if keys == nil || !keys.IsBlock() {
		return nil
	}
	out := make([]PolicyKey, 0, len(keys.Block))
	for i := range keys.Block {
		out = append(out, ParsePolicyKey(keys.Block[i]))
	}
	return out
}

// Built-in dnssec-policy names. named refuses a dnssec-policy statement that
// declares any of them.
const (
	PolicyDefault  = "default"
	PolicyInsecure = "insecure"
	PolicyNone     = "none"
)

// builtinPolicyKeys are the keys blocks of the built-in policies, as `named -C`
// prints them in BIND 9.18 and 9.20. Only the keys are reproduced: the timing
// settings of the built-ins differ between releases.
var builtinPolicyKeys = map[string]string{
	PolicyDefault:  `keys { csk key-directory lifetime unlimited algorithm 13; };`,
	PolicyInsecure: `keys { };`,
}

// IsBuiltinPolicy reports whether name is a built-in policy that signs or
// unsigns a zone. "none" is not one: it means no policy.
func IsBuiltinPolicy(name string) bool {
	_, ok := builtinPolicyKeys[strings.ToLower(name)]
	return ok
}

// BuiltinPolicyKeys returns the keys of a built-in policy, nil for any other
// name.
func BuiltinPolicyKeys(name string) []PolicyKey {
	text, ok := builtinPolicyKeys[strings.ToLower(name)]
	if !ok {
		return nil
	}
	stmts, _ := Parse(text)
	return PolicyKeys(stmts)
}

// EffectivePolicy returns the dnssec-policy that applies to a zone: the
// zone's own statement, else its view's, else the options block's. It returns
// "" when none of them sets one, which named treats as "none".
func EffectivePolicy(zone, view, options []Statement) string {
	for _, block := range [][]Statement{zone, view, options} {
		if s := First(block, "dnssec-policy"); s != nil && !s.IsBlock() {
			return s.Arg(0)
		}
	}
	return ""
}
