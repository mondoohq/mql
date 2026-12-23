// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// testdata/openpgp holds /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release from a
// RHEL 9 host, an armored file with two key blocks (gpg --show-keys lists
// both fingerprints below), and the same keys after gpg --dearmor.
var rhelReleaseFingerprints = []string{
	"567e347ad0044ade55ba8a5f199e2f91fd431d51",
	"7e4624258c406535d56d6f135054e4a45a6340b3",
}

func readOpenpgpTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/openpgp/" + name)
	require.NoError(t, err)
	return string(data)
}

func fingerprints(entities openpgp.EntityList) []string {
	res := []string{}
	for _, e := range entities {
		res = append(res, hex.EncodeToString(e.PrimaryKey.Fingerprint))
	}
	return res
}

func TestReadKeyRingReadsEveryArmoredBlock(t *testing.T) {
	entities, err := readKeyRing(readOpenpgpTestdata(t, "rhel9-redhat-release.asc"))
	require.NoError(t, err)
	assert.Equal(t, rhelReleaseFingerprints, fingerprints(entities))
}

func TestReadKeyRingIgnoresMarkerTextBetweenBlocks(t *testing.T) {
	asc := readOpenpgpTestdata(t, "rhel9-redhat-release.asc")
	end := strings.Index(asc, "-----END PGP PUBLIC KEY BLOCK-----") + len("-----END PGP PUBLIC KEY BLOCK-----\n")
	content := asc[:end] + "\nThe next key starts at -----BEGIN PGP PUBLIC KEY BLOCK----- below.\n-----BEGIN PGP stray\n" + asc[end:]

	entities, err := readKeyRing(content)
	require.NoError(t, err)
	assert.Equal(t, rhelReleaseFingerprints, fingerprints(entities))
}

func TestReadKeyRingReadsBinaryKeyring(t *testing.T) {
	entities, err := readKeyRing(readOpenpgpTestdata(t, "rhel9-redhat-release.gpg"))
	require.NoError(t, err)
	assert.Equal(t, rhelReleaseFingerprints, fingerprints(entities))
}

func TestReadKeyRingSkipsNonKeyBlocks(t *testing.T) {
	asc := readOpenpgpTestdata(t, "rhel9-redhat-release.asc")
	first := asc[:strings.Index(asc, "-----END PGP PUBLIC KEY BLOCK-----")+len("-----END PGP PUBLIC KEY BLOCK-----\n")]
	sig := "-----BEGIN PGP SIGNATURE-----\n\nwsBcBAABCAAQBQJn\n=AAAA\n-----END PGP SIGNATURE-----\n"

	entities, err := readKeyRing("some text before\n" + sig + first)
	require.NoError(t, err)
	assert.Equal(t, rhelReleaseFingerprints[:1], fingerprints(entities))

	_, err = readKeyRing(sig)
	assert.EqualError(t, err, "expected public or private key block, got: PGP SIGNATURE")
}

func TestReadKeyRingRejectsOtherContent(t *testing.T) {
	for _, content := range []string{"", "garbage\n", "-----BEGIN PGP but no header line"} {
		_, err := readKeyRing(content)
		assert.Error(t, err, "content %q", content)
	}
}

func TestPgpAlgoString(t *testing.T) {
	cases := map[packet.PublicKeyAlgorithm]string{
		packet.PubKeyAlgoRSA:     "rsa",
		packet.PubKeyAlgoDSA:     "dsa",
		packet.PubKeyAlgoECDSA:   "ecdsa",
		packet.PubKeyAlgoEdDSA:   "eddsa",
		packet.PubKeyAlgoX25519:  "x25519",
		packet.PubKeyAlgoX448:    "x448",
		packet.PubKeyAlgoEd25519: "ed25519",
		packet.PubKeyAlgoEd448:   "ed448",
		// Synthetic: the PQC algorithm IDs of draft-ietf-openpgp-pqc as
		// go-crypto v1.5.2 names them; no target showed these.
		packet.PubKeyAlgoMldsa65Ed25519:  "mldsa65_ed25519",
		packet.PubKeyAlgoMldsa87Ed448:    "mldsa87_ed448",
		packet.PubKeyAlgoSlhdsaShake128s: "slhdsa_shake128s",
		packet.PubKeyAlgoSlhdsaShake128f: "slhdsa_shake128f",
		packet.PubKeyAlgoSlhdsaShake256s: "slhdsa_shake256s",
		packet.PubKeyAlgoMlkem768X25519:  "mlkem768_x25519",
		packet.PubKeyAlgoMlkem1024X448:   "mlkem1024_x448",
	}
	for algo, want := range cases {
		assert.Equal(t, want, pgpAlgoString(algo), "algorithm %d", algo)
	}
}

func TestPgpAlgoStringNamesV6Keys(t *testing.T) {
	// Synthetic: v6 keys generated with go-crypto, the way an RFC 9580
	// implementation writes them; no target showed these.
	cases := []struct {
		algo            packet.PublicKeyAlgorithm
		primary, subkey string
	}{
		{packet.PubKeyAlgoEd25519, "ed25519", "x25519"},
		{packet.PubKeyAlgoMldsa65Ed25519, "mldsa65_ed25519", "mlkem768_x25519"},
	}
	for _, tc := range cases {
		e, err := openpgp.NewEntity("test", "", "test@example.com", &packet.Config{V6Keys: true, Algorithm: tc.algo})
		require.NoError(t, err)
		var armored strings.Builder
		w, err := armor.Encode(&armored, openpgp.PublicKeyType, nil)
		require.NoError(t, err)
		require.NoError(t, e.Serialize(w))
		require.NoError(t, w.Close())

		entities, err := readKeyRing(armored.String())
		require.NoError(t, err)
		require.Len(t, entities, 1)
		assert.Equal(t, tc.primary, pgpAlgoString(entities[0].PrimaryKey.PubKeyAlgo))
		require.Len(t, entities[0].Subkeys, 1)
		assert.Equal(t, tc.subkey, pgpAlgoString(entities[0].Subkeys[0].PublicKey.PubKeyAlgo))
		for _, ident := range entities[0].Identities {
			for _, sig := range ident.Signatures {
				assert.Equal(t, tc.primary, pgpAlgoString(sig.PubKeyAlgo))
			}
		}
	}
}

// Synthetic: a key extended by a new self-signature six years after it was
// created. gpg shows the expiry as key creation plus lifetime.
func TestRemainingLifetime(t *testing.T) {
	created := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	lifetime := uint32(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC).Sub(created).Seconds())

	want := llx.DurationToTime(int64(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC).Sub(now).Seconds()))
	assert.Equal(t, &want, remainingLifetime(created, &lifetime, now).Value)

	zero := uint32(0)
	assert.Nil(t, remainingLifetime(created, &zero, now).Value)
	assert.Nil(t, remainingLifetime(created, nil, now).Value)
	// Synthetic: a key without a creation time; no target showed this.
	assert.Nil(t, remainingLifetime(time.Time{}, &lifetime, now).Value)
}
