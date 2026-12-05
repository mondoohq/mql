// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshutil

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ed25519Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATxrDDkLHMi0EMdsCES8icnsrbj+2ra3lsm2cjefUA7 alice@laptop"
	rsa2048Key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCzWUJ5o5nE8AvOzLTV45xJ7b7U3vcH3idgxSQRGumbgXR0JY2O36R6Da6reu+sy1Nio3QjHNX/0prUscJli/N1F8g512wDFwhbFtIUW5J3J4Np2PuGJftxjD119w4uanp47E7kj76IX1TuS86RyZXAAlOJ3BWIrDR/TCoCEdYfCl8yydaIv8Ook5ip1qjZi7JP/RtXagiFOTtvbOmUBeTFz2hDalk6un+l0V4sOE3taULMfaFRwhBi+XeNlnfSmsl1+Bp/T3qJMxLsgRV1AEhwg6hestMGN49TB/YIogiMhAcM8ACF47HIxDMeoNxZJmuRg2tTkDLh4DAG02czba0l"
	ecdsaKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHoiyNRU8Tk5rBs6ve4wExUzriltXZ/bl8YiuPfd7nF1kC894F306jKgJE0/0JIWSIcMWKeu1o6+e6fa64TwYig= test"
)

func TestParsePublicKey(t *testing.T) {
	tests := []struct {
		name          string
		publicKey     string
		wantAlgorithm string
		wantBits      int64
	}{
		{"ed25519", ed25519Key, "ssh-ed25519", 256},
		{"rsa 2048", rsa2048Key, "ssh-rsa", 2048},
		{"ecdsa nistp256", ecdsaKey, "ecdsa-sha2-nistp256", 256},
		{"unparseable", "not a valid key", "", 0},
		{"empty", "", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			algorithm, bits := ParsePublicKey(tt.publicKey)
			assert.Equal(t, tt.wantAlgorithm, algorithm)
			assert.Equal(t, tt.wantBits, bits)
		})
	}
}

func TestParseAuthorizedKey(t *testing.T) {
	t.Run("returns comment and ok for a valid key", func(t *testing.T) {
		algorithm, bits, comment, ok := ParseAuthorizedKey(ed25519Key)
		assert.True(t, ok)
		assert.Equal(t, "ssh-ed25519", algorithm)
		assert.Equal(t, int64(256), bits)
		assert.Equal(t, "alice@laptop", comment)
	})

	t.Run("ok is false for an unparseable line", func(t *testing.T) {
		_, _, _, ok := ParseAuthorizedKey("garbage")
		assert.False(t, ok)
	})
}

// Host keys measured on debian:bookworm (OpenSSH_9.2, OpenSSL 3.0.22),
// 2026-12-03. The expected bits and fingerprints are what `ssh-keygen -lf`
// printed for each .pub file.
const (
	measuredRSA1024 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCoLD6eZsS1yipKcW0K/hNtCHoMwz6F6F1s0D/SVyukaruGeHX6QJgmEBfk9HPONBd0kWec1IRhgV8QoqfCswf7M2XhzocBnaxJI+7PjbemY4IwUNtUVsmqkdVz41xFJX8C2toXToI+W1VrUDXe3p4fx/peKvCMQJZR7t6nuZw2YQ== weak-rsa"
	measuredDSA     = "ssh-dss AAAAB3NzaC1kc3MAAACBAPuTleleKhXtqBRQruoculDZJO0bvfw1TDFxioOpVndudMTWetqIiFNscIwo5KNrO4bxiWXvoNV6qfB8tq3KuQGQ9AnXlHljeQ4I2p8GdlX2VuVUGjuFeTX/G05T0wReRo483KqkL9PgamUo5XBGdCCA58D9xJ/rSsCmzfCiZKi1AAAAFQCPRmVTFta7EncfwT7NA2+6SQjHSQAAAIBPsXodZypuNEeKu84/0QKCkzGYqUC3VMKeVs8fr4pgUcpeF1K1ju8ujyJDCeNDP1yIWCgYLx7YZfWWrVyLkxaJHA+psAoyeoRzHvi37XJN+L+3v8aQvqrF+Tjs/AsOTXMyxz0o6LUC+gkKSTcxa6iBmNTtkoxzeuPeO4JjkPsHRQAAAIEA2vNxW9jpeFQidwx31HsotmP5rZWP9tpEwiX16Ngub2zdZ2fCHp60HenkTA7dGVnkDcUb8grYdr1T5kwheV5GVHUbn8kiqV64Z2MJHHj2MYrEyjlFHcB5DJQudPOgr6TW3DZLb6uCoqiYjoq7wXY8Nt6wPufuFSD1wkTNvRdww3k= legacy-dsa"
	measuredP384    = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJ2W5872Wb5ieaAp2Rs1YDolGpsfBGy/Sr+NPG6ZSnAq0z49iS2x6+kIKrB+rpHCCeUkFsQGarJCtcn1Oox/HPmv+jehs94UU/uFOKt64RZ1GkqqGSajRR0zyQuxffXyrw== p384"
	measuredEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml+XjvGXHP8q/YANM+h0rFAeiq8A4eZnk0PBib root@f42c73bfde5f"
)

func TestParsePublicKeyLine(t *testing.T) {
	tests := []struct {
		name string
		line string
		want PublicKey
	}{
		// Measured: debian:bookworm, ssh-keygen -t rsa -b 1024, 2026-12-03.
		{"rsa 1024", measuredRSA1024, PublicKey{"ssh-rsa", 1024, "weak-rsa", "SHA256:JJGl7liFQRf5I36UpKbtu96W5vowQNFcr+g9tYFc2n8"}},
		// Measured: debian:bookworm, ssh-keygen -t dsa, 2026-12-03.
		{"dsa", measuredDSA, PublicKey{"ssh-dss", 1024, "legacy-dsa", "SHA256:VaHgCfSUP/SAu87yY6WwM3yAufyF6RnXtBBjooZYaoM"}},
		// Measured: debian:bookworm, ssh-keygen -t ecdsa -b 384, 2026-12-03.
		{"ecdsa p384", measuredP384, PublicKey{"ecdsa-sha2-nistp384", 384, "p384", "SHA256:VOIqqDwBsUukDZid4eiMIy7R+ThcTRqNXWBXQ9qP/LE"}},
		// Measured: debian:bookworm, the ed25519 host key the package generated, 2026-12-03.
		{"ed25519", measuredEd25519, PublicKey{"ssh-ed25519", 256, "root@f42c73bfde5f", "SHA256:hUnfzhgr11g8oIqdyC1Mqpai0g/YZprB3dow64h92/8"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParsePublicKeyLine(tt.line)
			assert.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}

	// Synthetic: unreadable input, including an ssh-dss label on a truncated
	// RSA blob; no target showed this.
	for _, line := range []string{"", "garbage", "ssh-dss !!!notbase64", "ssh-dss AAAAB3NzaC1yc2EAAAADAQABAAAAgQCo"} {
		_, ok := ParsePublicKeyLine(line)
		assert.False(t, ok, line)
	}
}

// The DSA path must not depend on golang.org/x/crypto/ssh, which refuses
// ssh-dss from v0.59 on.
func TestParseDSALine(t *testing.T) {
	// Measured: debian:bookworm, ssh-keygen -t dsa, 2026-12-03.
	got, ok := parseDSALine(measuredDSA)
	assert.True(t, ok)
	assert.Equal(t, PublicKey{"ssh-dss", 1024, "legacy-dsa", "SHA256:VaHgCfSUP/SAu87yY6WwM3yAufyF6RnXtBBjooZYaoM"}, got)

	// Synthetic: an RSA key is not read as DSA; no target showed this.
	_, ok = parseDSALine(measuredRSA1024)
	assert.False(t, ok)
}

func TestDSABits(t *testing.T) {
	// Measured: debian:bookworm, ssh-keygen -t dsa, 2026-12-03.
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(measuredDSA)[1])
	require.NoError(t, err)
	bits, ok := dsaBits(blob)
	assert.True(t, ok)
	assert.Equal(t, int64(1024), bits)

	// Synthetic: the measured blob cut short, and with a trailing byte; no target showed this.
	_, ok = dsaBits(blob[:len(blob)-1])
	assert.False(t, ok)
	_, ok = dsaBits(append(append([]byte{}, blob...), 0))
	assert.False(t, ok)
}

func TestParseAuthorizedKeyDSABits(t *testing.T) {
	// Measured: debian:bookworm, ssh-keygen -t dsa, 2026-12-03.
	algorithm, bits, comment, ok := ParseAuthorizedKey(measuredDSA)
	assert.True(t, ok)
	assert.Equal(t, "ssh-dss", algorithm)
	assert.Equal(t, int64(1024), bits)
	assert.Equal(t, "legacy-dsa", comment)
}
