// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshutil

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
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
		{"mldsa44-ed25519, type unknown to x/crypto", measuredMLDSA44Ed25519, "ssh-mldsa44-ed25519@openssh.com", 256},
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

// measuredMLDSA44Ed25519 is /etc/ssh/ssh_host_mldsa44_ed25519_key.pub as the
// openssh-server package generated it on ubuntu:26.10 (OpenSSH_10.5p1),
// 2026-12-04. golang.org/x/crypto/ssh does not know this type. `ssh-keygen
// -lf` printed SHA256:fmCqeH01Zjd4ceM/1OThpmt7Py5edBEd6Ok+L27BtyY for it.
const measuredMLDSA44Ed25519 = "ssh-mldsa44-ed25519@openssh.com AAAAH3NzaC1tbGRzYTQ0LWVkMjU1MTlAb3BlbnNzaC5jb20AAAVAYGNKE2aZmNWxaA9YU2+a9Sp4UfvSye9uAD0jr0G8bws1EH1Mq+WLE+bOS68Hw4WMnL1a9007ItNSsZrVWB4UD6Hl4Yk5iljJNXv82at3TrPRfJWfOmCWyJUeP0bpMWCbeeXuyYesW7wPzV+7aRWD7TrP0ILfzHHdJ5wjUSrPf0sy9AS0piS28SvqipL43rMad0RoKBdRT3RAknn7xssZyrQFIPVS1tKYCbSs0iOklJlrbDijRpJ+EUXVrh7YjfF3w+kzLVNB1/RfS3MolTm3XJZ46O2k+0RFVFanr35NT/Vd5x5WNgJyMbQ+CJxpoU18FSYP6kF+NvRNNAK1LWa24iqJPNsBwH3mBROZTppZHMh9ifpALWaOf5XjWqR+tHxH9CGw1Fp0dIEI+efopL+2xBtEcpTrosnY1twOBK6kjLufNgVDe3Da8352lvLlxdRoIAJ3SN0LCPn8IKRbxHjn7emPtxWoGD08xqyH08Lai2BHxsBd6r/Vbe1r5qy4JXTilZGtgBAPhkNTwZgL0yovg4jGWuf05C+AqqNkZHT2IsK7nyXW2bhk0cMgv0DiOcpmSZlOyRtAOIzrqFvlh//fJPej3WrF8p47cW6l/2NWwSLYdDIGtQjlvOXlU1DUjpeybF1QFk5NIYP7kYIVpndOn5qIWnf9kbd0mZuClZC9SeCr/w1lvpvgI4Ja8pgSNDuVeRdLWr9A/lF99tx40aJ82+X2Rv0mPRzF9rYGI0WJIlPX2AsvEO0GinhOC2vQlhWpIBz9HEf0ddVqpBe3AcryFUbxxzRw1L+b6F+slXNcaat6QaWyYEZlDbk/kkH/G09Y5eIItDMrcMneUHX67i10uRB7VbOwMaV3wYpdAK5QpkJvWYsQJJk+GTjw0sINoK+jJ8VEvRdJUPsSVxe2eTMTMMWiVZNItmxG+PYUTuFtLE0KFgJ1DV2qkPyi5082zVaOjW4TrGePC63yPXVknY2pmTDqLTLBEWeQ+m+meT29q/LHH8vaqVZK6S8gw1OfoxZpzcT3nmCN9U83sx66budfDXI0mTVcxPpu6XscogD7zcAvr7h9H/E7oF9CykcQYPT6AIDnTizkIprVH7ilBEkedkpNdZnuDnMb9xZGwZiQ6eIDLG562hpffDyvxOBnFGegBl7HkqifVT7VEdcrOjxqi6Sil7qI/rYDOcKh61DtpNaX74FRPEIQrwEnk3RKiFouWFC/fl+uhyXbXFCEGwwk71ulO6q5ifM6P6HmBHAfOsU6KqYI90D3plmKd0eFzs7Cf2XzIG5+15W9EeJMUIXR7C/cFHmrsFh54LRPhr6OtB0fEbhEuBcSbxeK6UI6W7mpTJLeLJ7NxlebIgOczUAzpd3A5jzSu0sV+ZFvy1Vr8sF5mDoYQKHqhJM4dHzFBI/G9TU+4XQMxvTRcx0Gd3gIzfKGdCEWHHb/isRguFkot/t29Jrr8DN63STJufycphQNi6jEjJYEOuzxQCaiFRcz4d+gk9Vjw6XTbPk8A+6ttn7bs3jiHJ+OA57Qn8ArYkyffqt5sj8KLOsfoI4ejy/P50ctcFyoX2JO9eYr5+rvmc7+X+/ExmNHPWR2O9xy/bWsg3gMA1gV0WKm0zeoJ+RrSVapVNwGIQpBj/693SIpOcYo+D7iEFw4MC4P0BJsH0FQF/144BeuD39vQx1T16iEPfruwvUBeUjMXj0k5mpsoQ3QfnsP9jiHrwwlpuNpnHYOCUoh8QMze7qnNPjn4i/DRvkb+rYrcl9IErpacNqUzly4WhfSt8SaNDqJIGRgxZC8 root@buildkitsandbox"

// measuredMLDSA44Ed25519Bare is /etc/ssh/ssh_host_mldsa44_ed25519_key.pub as
// ssh-keygen -A generated it on alpine:3.25 (OpenSSH_10.6p2), 2026-12-05.
// OpenSSH 10.6 names the type without the @openssh.com suffix. `ssh-keygen
// -lf` printed SHA256:8dKCt/UjXiQeVRHX5aLRfYc9rGJhSA3zCEmI7+Hb0+Y for it.
const measuredMLDSA44Ed25519Bare = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVACuGFB9huEC+9suPn2vf3sJ3pQ9kzSiK7+KGHZDZ/Ao8He97ZkmGjLJKAYi9PigQA45Odx8es4Ex5EBwZtki0rznftcIfDktNP2fQ5vsS1JQIyhkpmxnsuM1nLVlOkaRssnaNbh4GgWfwrOqmRRiESMDKIzTR28qhGGEXm3lB50SVR2AhQNdUFHuHassoEyI7UFPmMPPGK58t9DW+28+6a/VsB7Yf2qeIddrhAKha6i8qatwym3S7FRfimtYYFPxuDIkihg5iJzQeIUoGNK60XoxZH+RkG1shy7fe0W4rJZSS8Ck+VOEJ26+6sB4/ZtPw6xONYhyzXcJ/PitG20aXR6Hrkc7BzVhyzfLHE3DyhSwFhVWu/WI95HjapTHkVslA0V/nYduoh3hjBc5ViBM5z/eyXEhU1SWXaDhUqOA+/0D5xwJFy5jlfp4ekkzrdXpkpD9E0cAmJXttNqXCwTxuQCAm8nVwrb3tMGjgpLT23kkTVWemeFmLroxjm6RU4oJt0Jtz4i4RFhJvPXsI3EXFqGmojazNue61gHMWa44PKoOXgkSAHCuZMbNm9gyKpO6AtyKcoAoG2AT/K4WTFy6EHJB5wlz8hLPWTmhtetR13t307kg3ef/f3WHcfw37oYXsOU0wxYnJe7vGTCNy6Oa0zuDXKOIEToYdZ0cg934bIeyCZnyOdB8BFH/leFLfbbXOdCXNL9dgWsgD93Xap3ZOTui2GoIszPieM68slN5qp9nFaJ29nmVWVOkAr4+jADjDe4gFrvwRDijZ5ClAC93TOL8YSzOCPLZpUd5TKwk4+ejOwf9Y9inY6pbz8uhLkBdrvfckJbob3UBy3q6OE8QZL60QIEe6QgHgH4IbitqbJSNgu+ViMVLGnA4FMDww8b5xUhlfTvdGuJHbzvbKi/l9pTVGgW3Mzr0KRPXhZEqWZuHbsi9uR3QW8WUy25GUeHl5ckK9y0ZpJVbF0YJcXIe2vgFwpkMrG3NjBhPGMr3sT43iu3bUJkkcHzFQiqPGRFVW30S0sbOyuKMzihfXemctD8902PH00dZoOKHrP3C4lV/3Aj7Yd+o62l3jKFKsFrA/5umagCRSIFzplHnM0dsoK+Vujpf9DhUokJWeoZF/Iv/qhD7xlUr2o/umv0gBlF+fF2qpFXxzUUVaglpq0Y9OmU0MBOhgypdrBbR50QYUnd4T8d1wE2wUXBBQ4vqrLo1/dXO706L8NCrcB162aCHUIUO4cT8Dclm92sgtDYDHWV6/mgmaPS31BkLf49YW4DaGUdPkpUczuVxzlHAfIJCqPnAtfWjVmnDCKx49Cpyf86pSCl4PQpDeC60LckGn+Brq9fDJVGtkrL4SQRmRRQbrTyh+hlat4tD7knZy13ocaRN8Y+dtSE3jUCmDaNUE3R24qvgEiWRjO/buBPjppBiui+pOa0D+Gusp+RHrvGPrvJes7PIiUlArzdvnPzbU6NGsB+jI1Roi8fuDrrZqPOohbGYh2W0YnYJO1U7YzJLapSxxiE1qIlxD6BcT+ClxUA6FgS4gJWNuUg72fdUffrRcxWkVujHdfKoihL53KhsOJdx1U36dbhlcND6rNoBKJOmOO5BI9xhiAxfbekL6uMWFQGsQHOCkgWzEcIZDCe33UnGXFJgI/FwzLB2O3vUSZnsCs046n3Xb/VB9BzXUtWyMi9inAxijaFmdw0Ok5WS/cNmD2ejQ6RMDrr8UwDDg84++vg6qWZvABtCRNRUpP1NLYEncUm0KDMk80bA9r2h8a5hzcrDI3fEjQ1lWg+FGL73J root@08fb982450f8"

// measuredMLDSA44Ed25519Cert is a user certificate that ssh-keygen -s
// issued for an ssh-keygen -t mldsa44-ed25519 key on ubuntu 27.04
// (OpenSSH_10.6p2), 2026-12-10. OpenSSH 10.6 names the certificate type
// ssh-mldsa44-ed25519-cert. `ssh-keygen -lf` printed
// 512 SHA256:SrUVzMn76MJnan659JZC5w1fmYi2cE4vXYl1JSFGMl0 (MLDSA44-ED25519-CERT).
const measuredMLDSA44Ed25519Cert = "ssh-mldsa44-ed25519-cert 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 fixmldsa-plain"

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
		// Measured: ubuntu:26.10, OpenSSH_10.5p1, the ML-DSA hybrid host key, 2026-12-04.
		// The 256 bits are the keybits OpenSSH 10.5p1 gives this type in
		// ssh-mldsa-eddsa.c; no ssh-keygen -l output was captured for it.
		{"mldsa44-ed25519", measuredMLDSA44Ed25519, PublicKey{"ssh-mldsa44-ed25519@openssh.com", 256, "root@buildkitsandbox", "SHA256:fmCqeH01Zjd4ceM/1OThpmt7Py5edBEd6Ok+L27BtyY"}},
		// Measured: alpine:3.25, OpenSSH_10.6p2, the ML-DSA hybrid host key, 2026-12-05.
		// ssh-keygen -lf printed 512 bits for it.
		{"mldsa44-ed25519 without suffix", measuredMLDSA44Ed25519Bare, PublicKey{"ssh-mldsa44-ed25519", 512, "root@08fb982450f8", "SHA256:8dKCt/UjXiQeVRHX5aLRfYc9rGJhSA3zCEmI7+Hb0+Y"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParsePublicKeyLine(tt.line)
			assert.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}

	// Synthetic: unreadable input, including an ssh-dss label on a truncated
	// RSA blob, an unknown type label on an Ed25519 blob, an unknown type
	// whose blob names another type, and a known type cut short; no target
	// showed this.
	mldsaFields := strings.Fields(measuredMLDSA44Ed25519)
	for _, line := range []string{
		"", "garbage", "ssh-dss !!!notbase64", "ssh-dss AAAAB3NzaC1yc2EAAAADAQABAAAAgQCo",
		"ssh-future@example.com " + strings.Fields(measuredEd25519)[1],
		"ssh-future@example.com " + mldsaFields[1],
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml",
		"ssh-mldsa44-ed25519@openssh.com AAAA",
	} {
		_, ok := ParsePublicKeyLine(line)
		assert.False(t, ok, line)
	}
}

// The DSA path must not depend on golang.org/x/crypto/ssh, which refuses
// ssh-dss from v0.59 on.
func TestParsePublicKeyLineMLDSACertificateBits(t *testing.T) {
	// Measured: ubuntu 27.04, OpenSSH_10.6p2, 2026-12-10.
	got, ok := ParsePublicKeyLine(measuredMLDSA44Ed25519Cert)
	require.True(t, ok)
	assert.Equal(t, "ssh-mldsa44-ed25519-cert", got.Algorithm)
	assert.Equal(t, int64(512), got.Bits)
}

func TestOpenSSHKeyType(t *testing.T) {
	// Measured: ubuntu 27.04, OpenSSH_10.6p2, 2026-12-10: ssh-keygen -lf
	// printed "512 ... (MLDSA44-ED25519)" for an ssh-keygen -t
	// mldsa44-ed25519 key.
	got, ok := OpenSSHKeyType("ssh-mldsa44-ed25519")
	assert.True(t, ok)
	assert.Equal(t, KeyType{"MLDSA44-ED25519", 512}, got)
	// Synthetic: a type no OpenSSH release defines; no target showed this.
	_, ok = OpenSSHKeyType("ssh-future@example.com")
	assert.False(t, ok)
}

func TestParseRawKeyLine(t *testing.T) {
	// Measured: debian:bookworm, ssh-keygen -t dsa, 2026-12-03.
	got, ok := parseRawKeyLine(measuredDSA)
	assert.True(t, ok)
	assert.Equal(t, PublicKey{"ssh-dss", 1024, "legacy-dsa", "SHA256:VaHgCfSUP/SAu87yY6WwM3yAufyF6RnXtBBjooZYaoM"}, got)

	// Synthetic: an RSA key is not read here, since golang.org/x/crypto/ssh
	// knows its type; no target showed this.
	_, ok = parseRawKeyLine(measuredRSA1024)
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

// parseRawKeyLine tells a new key type from a broken known one by the error
// text of golang.org/x/crypto/ssh, which is not API. This fails if an
// upgrade changes it.
func TestUnknownKeyAlgorithmError(t *testing.T) {
	// Synthetic: a blob whose type string no implementation knows.
	blob := ssh.Marshal(struct{ Type string }{"ssh-future@example.com"})
	_, err := ssh.ParsePublicKey(blob)
	require.Error(t, err)
	assert.Contains(t, err.Error(), errUnknownKeyAlgorithm)
}
